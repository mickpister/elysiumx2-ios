import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Live DNIS gateway client for the local DNIS router on 127.0.0.1:17777 (and the separate
/// isolated IRC container on 127.0.0.1:17780).
///
/// Three-layer identity model (never conflated):
/// 1. Network ID: PCHMessageStart + Genesis anchor (immutable across the whole network).
/// 2. Node address: dnis://<label>.<nodeId> / elysium-irc://<label>.<hostId> (persistent per key).
/// 3. Session / ZK liveness token: temporary, renewed per window.
///
/// Fail-closed state is kept PER node address: one failing node address never affects another.
final class DnisGateway {
    static let routerPort = 17777
    static let peerPort = 17778
    static let ircPort = 17780
    static let discoverabilityWikiUrl =
        "https://github.com/mickpister/elysiumx2-dnis-container/wiki/Zero-Knowledge-Discoverability-and-Gossip"
    static let discoverabilityToggleLabel =
        "Approve Network Discoverability over Zero-Knowledge: Yes / No"
    static let vpnWarningText =
        "If a VPN, proxy or web forwarding is active, the daemon may not configure or sync with your container (Termux, iSH or local). Pause it, or exclude Termux and ElysiumX² from it (split tunneling), then press Confirm Daemon again."

    static var routerBaseOverride: String?
    static var ircBaseOverride: String?

    static func routerBase() -> String { routerBaseOverride ?? "http://127.0.0.1:\(routerPort)" }
    static func ircBase() -> String { ircBaseOverride ?? "http://127.0.0.1:\(ircPort)" }

    struct GatewayResponse {
        let status: Int
        let headers: [String: String]
        let body: Data

        func header(_ name: String) -> String? {
            headers.first(where: { $0.key.lowercased() == name.lowercased() })?.value
        }

        func text() -> String { String(data: body, encoding: .utf8) ?? "" }

        var dnisHeaders: [String: String] {
            headers.filter { $0.key.lowercased().hasPrefix("x-elysium-dnis-") }
        }

        var viewOnly: Bool {
            header("x-elysium-dnis-view-only")?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "true"
        }
    }

    struct HealthResult {
        let ok: Bool
        let status: Int?
        let service: String
        let payload: [String: Any]?
        let error: String?
        let checkedAtMs: Int64
    }

    enum TargetState: String {
        case live = "LIVE"
        case viewOnly = "VIEW_ONLY"
        case failClosed = "FAIL_CLOSED"
    }

    struct TargetStatus {
        let state: TargetState
        let reason: String
        let atMs: Int64
    }

    struct LiveLoad {
        let parsed: DnisParsedAddress
        let gatewayUrl: String
        let response: GatewayResponse?
        let state: TargetState
        let reason: String
    }

    struct RouterChecks {
        let registration: [String: Any]?
        let gossip: [String: Any]?
        let replacementTable: [String: Any]?
    }

    struct IrcStatus {
        let service: [String: Any]?
        let router: [String: Any]?
        let health: HealthResult?
        var running: Bool { (health?.ok == true) || service != nil }
    }

    typealias TransportFn = (_ method: String, _ url: String, _ body: String?) -> GatewayResponse?
    static var transport: TransportFn?

    private static let lock = NSLock()
    private static var targetStatus: [String: TargetStatus] = [:]

    static func targetKey(service: String, canonical: String) -> String {
        let normalized = DnisAddress.normalizeDistributedId(canonical) ?? canonical
        return "\(service):\(normalized)"
    }

    static func statusFor(service: String, canonical: String) -> TargetStatus? {
        lock.lock(); defer { lock.unlock() }
        return targetStatus[targetKey(service: service, canonical: canonical)]
    }

    static func recordStatus(service: String, canonical: String, state: TargetState, reason: String) {
        lock.lock(); defer { lock.unlock() }
        targetStatus[targetKey(service: service, canonical: canonical)] = TargetStatus(
            state: state, reason: reason, atMs: Int64(Date().timeIntervalSince1970 * 1000)
        )
    }

    static func clearStatuses() {
        lock.lock(); defer { lock.unlock() }
        targetStatus.removeAll()
    }

    static func failedTargets() -> [String] {
        lock.lock(); defer { lock.unlock() }
        return targetStatus.filter { $0.value.state == .failClosed }.keys.sorted()
    }

    private static func defaultTransport(_ method: String, _ urlString: String, _ body: String?) -> GatewayResponse? {
        guard let url = URL(string: urlString),
              let host = url.host?.lowercased(),
              host == "127.0.0.1" || host == "localhost" else { return nil }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 6.0)
        req.httpMethod = method
        req.setValue("*/*", forHTTPHeaderField: "Accept")
        if let body {
            req.httpBody = Data(body.utf8)
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        final class Box: @unchecked Sendable { var value: GatewayResponse? }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 6.0
        cfg.timeoutIntervalForResource = 10.0
        let session = URLSession(configuration: cfg)
        session.dataTask(with: req) { data, resp, _ in
            defer { sem.signal() }
            guard let http = resp as? HTTPURLResponse else { return }
            var hdrs: [String: String] = [:]
            for (k, v) in http.allHeaderFields {
                hdrs[String(describing: k)] = String(describing: v)
            }
            box.value = GatewayResponse(status: http.statusCode, headers: hdrs, body: data ?? Data())
        }.resume()
        _ = sem.wait(timeout: .now() + 8.0)
        session.invalidateAndCancel()
        return box.value
    }

    static func request(_ method: String, _ url: String, body: String? = nil) -> GatewayResponse? {
        (transport ?? defaultTransport)(method, url, body)
    }

    private static func enc(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? s
    }

    static func serviceFor(_ parsed: DnisParsedAddress) -> String {
        if parsed.scheme == "elysium-irc" || parsed.plane == "irc" { return "irc" }
        if parsed.scheme == "gopher" || parsed.plane == "gopher" { return "gopher" }
        return "site"
    }

    static func gatewayUrlFor(_ parsed: DnisParsedAddress) -> String {
        let svc = serviceFor(parsed)
        let rawPath = parsed.pathAndRest.isEmpty ? "/" : parsed.pathAndRest
        let path = rawPath.hasPrefix("/") ? rawPath : "/" + rawPath
        let prefix: String
        if svc == "irc" { prefix = "/dnis-irc/" }
        else if svc == "gopher" { prefix = "/dnis-gopher/" }
        else { prefix = "/dnis/" }
        return routerBase() + prefix + enc(parsed.canonical) + path
    }

    static func loadLive(_ parsed: DnisParsedAddress) -> LiveLoad {
        let svc = serviceFor(parsed)
        let url = gatewayUrlFor(parsed)
        let resp = request("GET", url)
        let state: TargetState
        let reason: String
        if let r = resp {
            let verifiedHeader = r.header("x-elysium-dnis-verified")?.lowercased() == "true"
            if (200...299).contains(r.status) {
                if verifiedHeader {
                    state = r.viewOnly ? .viewOnly : .live
                    reason = "Loaded live from the local DNIS router (cryptographically verified)."
                } else {
                    state = .failClosed
                    reason = "DNIS gateway response for \(parsed.canonical) lacked cryptographic verification header; fail-closed for this node only."
                }
            } else if r.status == 403 {
                state = .failClosed
                reason = "Private container — owner only (blocked for \(parsed.canonical) only)."
            } else {
                state = .failClosed
                reason = "DNIS gateway returned HTTP \(r.status) for this node address; fail-closed for this node address only."
            }
        } else {
            state = .failClosed
            reason = "Local DNIS router at 127.0.0.1:17777 is not reachable; this node address fails closed (no clearnet DNS or IP fallback)."
        }
        recordStatus(service: svc, canonical: parsed.canonical, state: state, reason: reason)
        return LiveLoad(parsed: parsed, gatewayUrl: url, response: resp, state: state, reason: reason)
    }

    static func jsonDict(_ resp: GatewayResponse?) -> [String: Any]? {
        guard let resp, let obj = try? JSONSerialization.jsonObject(with: resp.body) as? [String: Any] else { return nil }
        return obj
    }

    static func dnisHealth() -> HealthResult {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        guard let resp = request("GET", routerBase() + "/health") else {
            return HealthResult(ok: false, status: nil, service: "dnis-container", payload: nil, error: "Connection refused or timed out on 127.0.0.1:\(routerPort)", checkedAtMs: now)
        }
        let j = jsonDict(resp)
        let ok = resp.status == 200 && (j?["ok"] as? Bool) == true
        let err = ok ? nil : ((j?["error"] as? String) ?? "HTTP \(resp.status)")
        let svc = (j?["service"] as? String) ?? "dnis-container"
        return HealthResult(ok: ok, status: resp.status, service: svc, payload: j, error: err, checkedAtMs: now)
    }

    static func ircHealth() -> HealthResult {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        guard let resp = request("GET", ircBase() + "/health") else {
            return HealthResult(ok: false, status: nil, service: "dnis-irc", payload: nil, error: "Connection refused or timed out on 127.0.0.1:\(ircPort)", checkedAtMs: now)
        }
        let j = jsonDict(resp)
        let ok = resp.status == 200 && (j?["ok"] as? Bool) == true
        let err = ok ? nil : ((j?["error"] as? String) ?? "HTTP \(resp.status)")
        let svc = (j?["service"] as? String) ?? "dnis-irc"
        return HealthResult(ok: ok, status: resp.status, service: svc, payload: j, error: err, checkedAtMs: now)
    }

    static func routerChecks(canonical: String?) -> RouterChecks {
        let reg = jsonDict(request("GET", routerBase() + "/api/verify-registration"))
        let q = canonical.map { "?address=" + enc($0) } ?? ""
        let gossip = jsonDict(request("GET", routerBase() + "/api/gossip-ping" + q))
        let table = jsonDict(request("GET", routerBase() + "/api/ip-replacement-table"))
        return RouterChecks(registration: reg, gossip: gossip, replacementTable: table)
    }

    static func getDiscoverability() -> Bool? {
        guard let resp = request("GET", routerBase() + "/api/discoverability"), resp.status == 200,
              let j = jsonDict(resp) else { return nil }
        return j["zkDiscoverable"] as? Bool
    }

    static func setDiscoverability(_ approved: Bool) -> Bool? {
        let body = "{\"approved\":\(approved ? "true" : "false")}"
        guard let resp = request("POST", routerBase() + "/api/discoverability", body: body), resp.status == 200,
              let j = jsonDict(resp) else { return nil }
        return (j["zkDiscoverable"] as? Bool) ?? approved
    }

    static func ircContainerStatus() -> IrcStatus {
        let h = ircHealth()
        let svc = jsonDict(request("GET", ircBase() + "/api/dnis-service"))
        let rtr = jsonDict(request("GET", ircBase() + "/api/dnis-router-status"))
        return IrcStatus(service: svc, router: rtr, health: h)
    }
}

/// Isolated volatile BusyBox / in-app IRC container wizard (iOS primary in-app + iSH fallback).
enum IrcWizard {
    static let repoUrl = "https://github.com/mickpister/elysiumx2-dnis-irc.git"
    static let installScriptRawUrl = "https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-irc/main/scripts/install.sh"
    static let containerDirname = ".elysiumx2-dnis-irc-container"
    static let defaultLabel = "elysium-hub"
    static let soleAdminNotice =
        "Sole root-certificate host admin only: only the holder of the IRC host root certificate / private key can administer this IRC container. No subordinate admins exist."
    static let volatileFilesNotice =
        "File sharing is volatile and session-scoped (up to 10 MB per file, 100 MB session cap): shared files live only in RAM for the live IRC session and are lost when the session closes or the connection drops, unless the sole root-certificate host admin saves or exports a signed chat snapshot (or enables Auto-Recovery)."
    static let preparationNotice =
        "Primary mode runs the isolated IRC daemon automatically inside ElysiumX². iSH Shell + install.sh is provided below as the external container fallback."

    static func sanitizeLabel(_ raw: String?) -> String {
        let lower = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let mapped = String(lower.map { ($0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-")) ? $0 : "-" })
        let trimmed = mapped.trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        let clipped = String(trimmed.prefix(32))
        return clipped.isEmpty ? defaultLabel : clipped
    }

    static func normalizePort(_ port: Int?) -> Int {
        if let p = port, (1...65535).contains(p) { return p }
        return DnisGateway.ircPort
    }

    static func hostAddress(_ label: String) -> String {
        "elysium-irc://\(sanitizeLabel(label)).<assigned-on-first-start>"
    }

    static func buildIshScript(label: String?, port: Int? = nil) -> String {
        let l = sanitizeLabel(label)
        let p = normalizePort(port)
        return """
        #!/usr/bin/env sh
        # ============================================================================
        # ElysiumX2 DNIS IRC — Isolated BusyBox Container install.sh (iOS - iSH Fallback)
        # Host address : \(hostAddress(l))
        # Container    : $HOME/\(containerDirname)/\(l)/busybox-root/
        # IRC service  : http://127.0.0.1:\(p)
        # \(soleAdminNotice)
        # \(volatileFilesNotice)
        #
        # Instructions (iSH Shell on iOS):
        #   1. Open iSH Shell (from App Store)
        #   2. Run: vi install.sh   (or: cat > install.sh, paste, Ctrl-D)
        #   3. Run: sh install.sh
        # ============================================================================
        set -eu
        LABEL="\(l)"
        PORT="\(p)"
        ROUTER_URL="${DNIS_ROUTER_URL:-http://127.0.0.1:17777}"
        CONTAINER_ROOT="$HOME/\(containerDirname)/$LABEL"
        mkdir -p "$CONTAINER_ROOT/busybox-root"
        apk add --no-cache curl git nodejs npm busybox >/dev/null 2>&1 || true
        TMP_SCRIPT="$(mktemp)"
        curl -fsSL "\(installScriptRawUrl)" -o "$TMP_SCRIPT"
        sh "$TMP_SCRIPT" --label "$LABEL" --port "$PORT" --router-url "$ROUTER_URL" --data-dir "$CONTAINER_ROOT/busybox-root" --keys-dir "$CONTAINER_ROOT/keys"
        rm -f "$TMP_SCRIPT"
        curl -fsS -X POST "$ROUTER_URL/api/register-service" -H 'content-type: application/json' \
          -d "{\"service\":\"irc\",\"endpoint\":\"http://127.0.0.1:$PORT\",\"protocol\":\"elysium-irc\"}" >/dev/null 2>&1 || true
        echo "IRC daemon ready on http://127.0.0.1:$PORT"
        """
    }

    static func exportInstallScript(label: String?, port: Int? = nil) -> DnisExportFile {
        let l = sanitizeLabel(label)
        return DnisExportFile(
            filename: "elysiumx2-irc-\(l)-install.sh",
            content: buildIshScript(label: l, port: port)
        )
    }

}

extension DnisGateway {
    // MARK: - CONTRACT-v2 §4 /api/verify-node, §5 /api/gopher-search, §6 /api/private-view

    struct VerifyStep {
        let key: String
        let passed: Bool
        let status: String // "pass" | "fail" | "blocked" | "unverified"
        let summary: String
        let evidence: [String: Any]
    }

    struct NodeVerification {
        let ok: Bool
        let inputAddress: String
        let canonicalAddress: String
        let displayAddress: String
        let verified: Bool
        let padlock: String // "green" | "amber" | "red"
        let status: String  // "verified" | "not-verified" | "blocked"
        let containerRole: String?
        let containerMode: String?
        let visibility: String?
        let failClosedScope: String
        let targetScope: String
        let evaluatedAt: Int64
        let steps: [String: VerifyStep]
        let orderedSteps: [VerifyStep]
        let rawPayload: [String: Any]

        var endUserStatusLabel: String {
            switch status {
            case "verified": return "Verified"
            case "blocked": return "Blocked for this node only"
            default: return "Not verified"
            }
        }
    }

    static let verifyStepOrder = [
        "normalization", "networkId", "identityBinding", "mlDsa",
        "zkLiveness", "role", "lease", "garlicPath", "padlock", "failClosedScope"
    ]

    static func verifyNode(address: String) -> NodeVerification? {
        let q = address.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? address
        guard let resp = request("GET", routerBase() + "/api/verify-node?address=\(q)"),
              resp.status == 200,
              let j = jsonDict(resp),
              (j["ok"] as? Bool) == true else { return nil }
        var stepMap: [String: VerifyStep] = [:]
        var ordered: [VerifyStep] = []
        if let stepsDict = j["steps"] as? [String: Any] {
            for key in verifyStepOrder {
                if let s = stepsDict[key] as? [String: Any] {
                    let step = VerifyStep(
                        key: key,
                        passed: (s["passed"] as? Bool) == true,
                        status: (s["status"] as? String) ?? "unverified",
                        summary: (s["summary"] as? String) ?? "",
                        evidence: (s["evidence"] as? [String: Any]) ?? [:]
                    )
                    stepMap[key] = step
                    ordered.append(step)
                }
            }
        }
        let canonOut = (j["canonicalAddress"] as? String) ?? ""
        let scopeOut = (j["failClosedScope"] as? String) ?? ""
        let srvVerified = (j["verified"] as? Bool) == true
        let srvPadlock = (j["padlock"] as? String) ?? "amber"
        let reqResolved = DnisAddress.resolve(address)
        let all10Passed = ordered.count == verifyStepOrder.count && ordered.allSatisfy { $0.passed }
        let targetMatches = (reqResolved.kind != .node) || (canonOut == reqResolved.canonicalAddress)
        let clientGreen = srvVerified && srvPadlock == "green" && all10Passed && scopeOut == "target-only" && targetMatches
        let effPadlock = clientGreen ? "green" : (srvPadlock == "red" ? "red" : "amber")
        let effStatus = clientGreen ? "verified" : (effPadlock == "red" ? "blocked" : "not-verified")
        return NodeVerification(
            ok: true,
            inputAddress: (j["inputAddress"] as? String) ?? address,
            canonicalAddress: canonOut,
            displayAddress: (j["displayAddress"] as? String) ?? address,
            verified: clientGreen,
            padlock: effPadlock,
            status: effStatus,
            containerRole: j["containerRole"] as? String,
            containerMode: j["containerMode"] as? String,
            visibility: j["visibility"] as? String,
            failClosedScope: scopeOut.isEmpty ? "target-only" : scopeOut,
            targetScope: (j["targetScope"] as? String) ?? "",
            evaluatedAt: DnisJson.int64(j["evaluatedAt"]) ?? Int64(Date().timeIntervalSince1970 * 1000),
            steps: stepMap,
            orderedSteps: ordered,
            rawPayload: j
        )
    }

    static func gopherSearch(query: String, maxPeers: Int = 8, timeoutMs: Int = 4000) -> [String: Any]? {
        let q = query.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? query
        guard let resp = request("GET", routerBase() + "/api/gopher-search?q=\(q)&maxPeers=\(maxPeers)&timeoutMs=\(timeoutMs)"),
              resp.status == 200,
              let j = jsonDict(resp),
              (j["ok"] as? Bool) == true else { return nil }
        return j
    }

    static func privateViewChallenge(address: String) -> [String: Any]? {
        guard let bodyData = try? JSONSerialization.data(withJSONObject: ["address": address]),
              let bodyStr = String(data: bodyData, encoding: .utf8),
              let resp = request("POST", routerBase() + "/api/private-view/challenge", body: bodyStr),
              resp.status == 200,
              let j = jsonDict(resp),
              (j["ok"] as? Bool) == true else { return nil }
        return j
    }

    static func privateViewSession(payload: [String: Any]) -> [String: Any]? {
        guard let bodyData = try? JSONSerialization.data(withJSONObject: payload),
              let bodyStr = String(data: bodyData, encoding: .utf8),
              let resp = request("POST", routerBase() + "/api/private-view/session", body: bodyStr),
              resp.status == 200,
              let j = jsonDict(resp),
              (j["ok"] as? Bool) == true else { return nil }
        return j
    }
}
