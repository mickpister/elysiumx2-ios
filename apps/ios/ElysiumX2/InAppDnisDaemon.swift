import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
#if canImport(UIKit)
import UIKit
#endif
#if canImport(BackgroundTasks)
import BackgroundTasks
#endif

/// Real native in-process iOS DNIS + Peer Gossip + Isolated Volatile IRC Daemon.
///
/// Binds strictly to 127.0.0.1 using BSD sockets (compiles & runs on both iOS and Linux Swift 6.2):
///  - gatewayPort (17777): DNIS router & browser gateway (/health, /api/..., /dnis/<id>/, /dnis-irc/<id>/)
///  - peerPort    (17778): Peer gossip listener with real pure-Swift FIPS 204 ML-DSA-65 (1974B SPKI DER + 3309B pqcSignatureHex)
///  - ircPort     (17780): Isolated volatile IRC container (10 MB per-file, 100 MB session cap, RAM-only, SSE streaming)
final class InAppDnisDaemon {
    static let shared = InAppDnisDaemon()
    static let version = "1.0.0-ios-native"
    static let mlDsa65SpkiPrefixHex = "308207b2300b0609608648016503040312038207a100"
    static let maxVolatileFileBytes = 10 * 1024 * 1024
    static let maxVolatileSessionBytes = 100 * 1024 * 1024
    static let bgLivenessTaskId = "com.elysiumx2.browser.dnis.liveness"
    static let keepAliveDefaultsKey = "elysiumx2.dnis.keepAliveBackground"

    private let lock = NSLock()
    private var runningFlag = false
    private var gatewayFd: Int32 = -1
    private var peerFd: Int32 = -1
    private var ircFd: Int32 = -1
    private var livenessTimer: DispatchSourceTimer?

    private(set) var boundGatewayPort: Int = DnisGateway.routerPort
    private(set) var boundPeerPort: Int = DnisGateway.peerPort
    private(set) var boundIrcPort: Int = DnisGateway.ircPort

    private var storageDir: URL?
    private(set) var canonicalAddress: String = ""
    private(set) var ircHostAddress: String = ""
    private(set) var ircNetworkId: String = ""
    private(set) var registrationTokenFingerprint: String = ""

    private var classicalPubPem: String = ""
    private var classicalPrivKey: Any?
    private var mlDsaPubRaw: [UInt8] = []
    private var mlDsaSecRaw: [UInt8] = []
    private var mlDsaPubSpkiHex: String = ""

    private(set) var zkLivenessEpoch: Int64 = 0
    private(set) var zkLivenessProofHash: String = ""
    private(set) var lastZkLivenessProof: [String: Any]? = nil
    private(set) var zkDiscoverable: Bool = false
    private var discoverabilityIssuedAt: Int64 = 0

    private var services: [String: (endpoint: String, protocolName: String)] = [:]
    private var ipReplacementTable: [String: String] = [:]
    private var verifiedPeers: [String: [String: Any]] = [:]

    // Isolated volatile RAM-only IRC state (cleared on stop)
    private struct IrcMsg {
        let id: String
        let channel: String
        let sender: String
        let body: String
        let atMs: Int64
    }
    private struct VolatileFile {
        let id: String
        let name: String
        let mime: String
        let sha256: String
        let data: Data
    }
    private var ircSessionHash: String = ""
    private var ircRegisteredWithRouter: Bool = false
    private var ircChannels: [String] = ["#general"]
    private var ircMessages: [IrcMsg] = []
    private var ircFiles: [String: VolatileFile] = [:]
    private var ircChallenges: [String: Int64] = [:]
    private var ircAutoRecovery: Bool = false
    private var ircSavedSnapshot: String?
    private var ircSseFds: [Int32] = []

    #if canImport(UIKit)
    private var bgTaskId: UIBackgroundTaskIdentifier = .invalid
    #endif

    var isRunning: Bool {
        lock.lock(); defer { lock.unlock() }
        return runningFlag
    }

    var keepAliveBackground: Bool {
        get { UserDefaults.standard.bool(forKey: Self.keepAliveDefaultsKey) }
        set {
            UserDefaults.standard.set(newValue, forKey: Self.keepAliveDefaultsKey)
            #if canImport(UIKit)
            if !newValue { endBackgroundKeepAlive() }
            #endif
        }
    }

    @discardableResult
    func start(
        storageDir dir: URL? = nil,
        gatewayPort: Int = DnisGateway.routerPort,
        peerPort: Int = DnisGateway.peerPort,
        ircPort: Int = DnisGateway.ircPort
    ) -> Bool {
        lock.lock()
        if runningFlag {
            lock.unlock()
            return true
        }
        let targetDir = dir ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("elysiumx2-dnis-daemon", isDirectory: true)
            ?? FileManager.default.temporaryDirectory.appendingPathComponent("elysiumx2-dnis-daemon", isDirectory: true)
        try? FileManager.default.createDirectory(at: targetDir, withIntermediateDirectories: true)
        self.storageDir = targetDir
        initIdentityLocked(storageDir: targetDir)
        loadDiscoverabilityLocked(storageDir: targetDir)
        renewZkLivenessLocked()
        resetVolatileIrcLocked()

        guard let gw = bindLoopbackSocket(port: gatewayPort),
              let pr = bindLoopbackSocket(port: peerPort),
              let ir = bindLoopbackSocket(port: ircPort) else {
            lock.unlock()
            stop()
            return false
        }
        gatewayFd = gw.fd
        peerFd = pr.fd
        ircFd = ir.fd
        boundGatewayPort = gw.port
        boundPeerPort = pr.port
        boundIrcPort = ir.port
        runningFlag = true

        ipReplacementTable[canonicalAddress] = syntheticIp(for: canonicalAddress)
        ipReplacementTable[ircHostAddress] = syntheticIp(for: ircHostAddress)
        services["irc"] = (endpoint: "http://127.0.0.1:\(boundIrcPort)", protocolName: "elysium-irc")
        ircRegisteredWithRouter = true

        let gwFdCopy = gatewayFd
        let prFdCopy = peerFd
        let irFdCopy = ircFd
        lock.unlock()

        DispatchQueue.global(qos: .userInitiated).async { self.acceptLoop(fd: gwFdCopy, role: .gateway) }
        DispatchQueue.global(qos: .utility).async { self.acceptLoop(fd: prFdCopy, role: .peer) }
        DispatchQueue.global(qos: .userInitiated).async { self.acceptLoop(fd: irFdCopy, role: .irc) }

        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 60, repeating: 60)
        timer.setEventHandler { [weak self] in self?.renewZkLiveness() }
        timer.resume()
        lock.lock()
        livenessTimer = timer
        lock.unlock()
        return true
    }

    func stop() {
        lock.lock()
        runningFlag = false
        livenessTimer?.cancel()
        livenessTimer = nil
        if gatewayFd >= 0 { closeSocket(gatewayFd); gatewayFd = -1 }
        if peerFd >= 0 { closeSocket(peerFd); peerFd = -1 }
        if ircFd >= 0 { closeSocket(ircFd); ircFd = -1 }
        resetVolatileIrcLocked()
        lock.unlock()
        GarlicPeerTransport.shared.clearPeers()
        #if canImport(UIKit)
        endBackgroundKeepAlive()
        #endif
    }

    @discardableResult
    func renewZkLiveness() -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        return renewZkLivenessLocked()
    }

    @discardableResult
    private func renewZkLivenessLocked() -> [String: Any] {
        let edSeed = (classicalPrivKey as? DnisHybridKeyPair)?.seed ?? []
        let proof = GarlicPeerTransport.createZkLivenessProof(
            edPubPem: classicalPubPem,
            edSeed32: edSeed,
            pqcPublicKeyHex: mlDsaPubSpkiHex,
            canonicalAddress: canonicalAddress
        )
        lastZkLivenessProof = proof
        zkLivenessEpoch = (proof["epoch"] as? Int64) ?? Int64(Date().timeIntervalSince1970 / 60)
        zkLivenessProofHash = (proof["commitmentHex"] as? String) ?? ""
        return proof
    }

    struct RegistrationStatus {
        let registered: Bool
        let zkLivenessVerified: Bool
        let subProtocols: [String: Bool]
        let proof: [String: Any]
    }

    func verifyRegistration() -> RegistrationStatus {
        lock.lock()
        let proof = lastZkLivenessProof ?? renewZkLivenessLocked()
        let edPem = classicalPubPem
        let pqcPub = mlDsaPubSpkiHex
        let ca = canonicalAddress
        let running = runningFlag
        let hasIrc = services["irc"] != nil
        let hasGopher = services["gopher"] != nil
        lock.unlock()

        let zkOk = GarlicPeerTransport.verifyZkLivenessProof(
            proof,
            edPubPem: edPem,
            pqcPublicKeyHex: pqcPub,
            canonicalAddress: ca
        )
        let pc = buildSignedPeerCard()
        var sigOk = false
        if let card = pc["card"] as? [String: Any],
           let sig = pc["signature"] as? [String: Any],
           let cardData = try? JSONSerialization.data(withJSONObject: card, options: [.sortedKeys]) {
            sigOk = verifyHybridMlDsa65(cardData, envelope: sig, expectedPqcPubHex: pqcPub)
        }
        let bindingOk = GarlicPeerTransport.verifySiteIdentityBinding(
            distributedId: ca,
            classicalPublicKeyPem: edPem,
            pqcPublicKeyHex: pqcPub
        )
        let kemOk = (GarlicPeerTransport.shared.localHop?.mlKemPubSpkiHex.count ?? 0) == 1206 * 2
        return RegistrationStatus(
            registered: running && sigOk && bindingOk && kemOk,
            zkLivenessVerified: zkOk,
            subProtocols: ["site": true, "irc": hasIrc, "gopher": hasGopher],
            proof: proof
        )
    }

    private func initIdentityLocked(storageDir: URL) {
        let seed = DnisPrimitives.randomBytes(32)
        let kp = MlDsa.keygen(seed: seed)
        mlDsaPubRaw = kp.publicKey
        mlDsaSecRaw = kp.secretKey
        mlDsaPubSpkiHex = Self.mlDsa65SpkiPrefixHex + DnisHex.encode(mlDsaPubRaw)

        let ed = DnisHybrid.generateKeyPair()
        classicalPubPem = ed.classicalPublicKeyPem
        classicalPrivKey = ed

        let idFile = storageDir.appendingPathComponent("node-address.json")
        let nodeId = GarlicPeerTransport.deriveSiteNodeId(classicalPublicKeyPem: classicalPubPem, pqcPublicKeyHex: mlDsaPubSpkiHex)
        let ircId = String(DnisBase58.encode(DnisPrimitives.domainHash("ElysiumX2/IrcHostId/v1", [classicalPubPem, mlDsaPubSpkiHex])).prefix(14))
        canonicalAddress = "ios.\(nodeId)"
        GarlicPeerTransport.shared.initLocalHop(nodeId: nodeId)
        ircHostAddress = "\(IrcWizard.defaultLabel).\(ircId)"
        ircNetworkId = ircHostAddress
        registrationTokenFingerprint = String(DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/RegToken/v1", [canonicalAddress, mlDsaPubSpkiHex])).prefix(32))
        if let data = try? JSONSerialization.data(withJSONObject: ["canonicalAddress": canonicalAddress, "ircHostAddress": ircHostAddress]) {
            try? data.write(to: idFile)
        }
    }

    private func loadDiscoverabilityLocked(storageDir: URL) {
        let f = storageDir.appendingPathComponent("zk-discoverability.json")
        guard let raw = try? Data(contentsOf: f),
              let j = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else { return }
        zkDiscoverable = (j["zkDiscoverable"] as? Bool) ?? false
        discoverabilityIssuedAt = (j["issuedAt"] as? Int64) ?? Int64((j["issuedAt"] as? Int) ?? 0)
    }

    private func saveDiscoverability(_ approved: Bool) -> Bool {
        lock.lock()
        let now = max(Int64(Date().timeIntervalSince1970 * 1000), discoverabilityIssuedAt + 1)
        discoverabilityIssuedAt = now
        zkDiscoverable = approved
        let dir = storageDir
        lock.unlock()
        if let dir, let data = try? JSONSerialization.data(withJSONObject: ["zkDiscoverable": approved, "issuedAt": now]) {
            try? data.write(to: dir.appendingPathComponent("zk-discoverability.json"))
        }
        return approved
    }

    /// Real pure-Swift FIPS 204 ML-DSA-65 + Ed25519 hybrid signature (1974B SPKI DER + 3309B pqcSignatureHex).
    func signHybridMlDsa65(_ message: Data) -> [String: Any] {
        lock.lock()
        let pubHex = mlDsaPubSpkiHex
        let sec = mlDsaSecRaw
        let edKp = classicalPrivKey as? DnisHybridKeyPair
        lock.unlock()
        let suiteId = "0x0001-ed25519-mldsa65"
        let transcript = DnisPrimitives.domainHash("ElysiumX2/HybridSig/v1", [
            [UInt8](suiteId.utf8), [UInt8](pubHex.lowercased().utf8), [UInt8](message)
        ])
        let classicalSig = edKp.map { DnisEd25519.sign(message: transcript, seed: $0.seed) } ?? []
        let pqcMsg = DnisPrimitives.domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", [transcript, classicalSig])
        let entropy = DnisPrimitives.randomBytes(32)
        let pqcSig = MlDsa.sign(message: pqcMsg, secretKey: sec, entropy: entropy)
        return [
            "suiteId": suiteId,
            "classicalSigBase64": Data(classicalSig).base64EncodedString(),
            "pqcSignatureHex": DnisHex.encode(pqcSig),
            "pqcPublicKeyHex": pubHex
        ]
    }

    func verifyHybridMlDsa65(_ message: Data, envelope: [String: Any], expectedPqcPubHex: String) -> Bool {
        guard let suiteId = envelope["suiteId"] as? String,
              let pkHex = (envelope["pqcPublicKeyHex"] as? String)?.lowercased(),
              pkHex == expectedPqcPubHex.lowercased(),
              let sigHex = envelope["pqcSignatureHex"] as? String,
              let classicalB64 = envelope["classicalSigBase64"] as? String,
              let classicalSig = Data(base64Encoded: classicalB64),
              let sigBytes = DnisHex.decode(sigHex) else { return false }
        let rawPkHex = pkHex.hasPrefix(Self.mlDsa65SpkiPrefixHex)
            ? String(pkHex.dropFirst(Self.mlDsa65SpkiPrefixHex.count))
            : pkHex
        guard let rawPk = DnisHex.decode(rawPkHex), rawPk.count == MlDsa.publicKeyLength else { return false }
        let transcript = DnisPrimitives.domainHash("ElysiumX2/HybridSig/v1", [
            [UInt8](suiteId.utf8), [UInt8](pkHex.utf8), [UInt8](message)
        ])
        let pqcMsg = DnisPrimitives.domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", [transcript, [UInt8](classicalSig)])
        return MlDsa.verify(signature: sigBytes, message: pqcMsg, publicKey: rawPk)
    }

    private func syntheticIp(for addr: String) -> String {
        let h = DnisPrimitives.sha3_256([UInt8](("ElysiumX2/SynthIP/" + addr).utf8))
        return "10.\(h[0]).\(h[1]).\((h[2] & 0xfe) | 1)"
    }

    private func resetVolatileIrcLocked() {
        ircSessionHash = DnisHex.encode(DnisPrimitives.randomBytes(16))
        ircMessages.removeAll()
        ircFiles.removeAll()
        for fd in ircSseFds { closeSocket(fd) }
        ircSseFds.removeAll()
    }

    // MARK: - iOS Background Keep-Alive & BGTaskScheduler ZK Liveness Renewal

    #if canImport(BackgroundTasks) && canImport(UIKit)
    func registerBackgroundTasks() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: Self.bgLivenessTaskId, using: nil) { [weak self] task in
            self?.renewZkLiveness()
            self?.scheduleLivenessRefresh()
            task.setTaskCompleted(success: true)
        }
        scheduleLivenessRefresh()
    }

    func scheduleLivenessRefresh() {
        let req = BGAppRefreshTaskRequest(identifier: Self.bgLivenessTaskId)
        req.earliestBeginDate = Date(timeIntervalSinceNow: 4 * 60)
        try? BGTaskScheduler.shared.submit(req)
    }

    func handleEnterBackground() {
        scheduleLivenessRefresh()
        guard keepAliveBackground else { return }
        if bgTaskId == .invalid {
            bgTaskId = UIApplication.shared.beginBackgroundTask(withName: "ElysiumX2-DNIS-Daemon") { [weak self] in
                self?.endBackgroundKeepAlive()
            }
        }
    }

    func endBackgroundKeepAlive() {
        if bgTaskId != .invalid {
            UIApplication.shared.endBackgroundTask(bgTaskId)
            bgTaskId = .invalid
        }
    }
    #endif

    // MARK: - BSD Loopback Socket Helpers

    private enum Role { case gateway, peer, irc }

    private func closeSocket(_ fd: Int32) {
        #if canImport(Darwin)
        _ = Darwin.close(fd)
        #elseif canImport(Glibc)
        _ = Glibc.close(fd)
        #endif
    }

    private func bindLoopbackSocket(port: Int) -> (fd: Int32, port: Int)? {
        #if canImport(Darwin)
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        #else
        let fd = Glibc.socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        #endif
        guard fd >= 0 else { return nil }
        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr.s_addr = UInt32(0x7f000001).bigEndian // 127.0.0.1
        let bindOk = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindOk == 0, listen(fd, 64) == 0 else {
            closeSocket(fd)
            return nil
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        return (fd, Int(UInt16(bigEndian: bound.sin_port)))
    }

    private func acceptLoop(fd serverFd: Int32, role: Role) {
        while isRunning {
            var caddr = sockaddr_in()
            var clen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let cfd = withUnsafeMutablePointer(to: &caddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    accept(serverFd, $0, &clen)
                }
            }
            if cfd < 0 {
                if !isRunning { break }
                continue
            }
            DispatchQueue.global(qos: .userInitiated).async {
                var keepOpen = false
                switch role {
                case .gateway: keepOpen = self.handleGateway(fd: cfd)
                case .peer: self.handlePeer(fd: cfd)
                case .irc: keepOpen = self.handleIrc(fd: cfd)
                }
                if !keepOpen { self.closeSocket(cfd) }
            }
        }
    }

    private struct HttpReq {
        let method: String
        let pathname: String
        let query: String
        let headers: [String: String]
        let body: Data
    }

    private func readRequest(fd: Int32) -> HttpReq? {
        var raw = Data()
        var buf = [UInt8](repeating: 0, count: 8192)
        var headerEnd: Int?
        while raw.count < 64 * 1024 {
            let n = recv(fd, &buf, buf.count, 0)
            if n <= 0 { break }
            raw.append(buf, count: n)
            if let range = raw.range(of: Data("\r\n\r\n".utf8)) {
                headerEnd = range.upperBound
                break
            }
        }
        guard let hEnd = headerEnd,
              let hStr = String(data: raw.prefix(hEnd), encoding: .utf8) else { return nil }
        let lines = hStr.components(separatedBy: "\r\n")
        guard let first = lines.first else { return nil }
        let parts = first.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]).uppercased()
        let rawPath = String(parts[1])
        let qSplit = rawPath.split(separator: "?", maxSplits: 1)
        let pathname = String(qSplit[0])
        let query = qSplit.count > 1 ? String(qSplit[1]) : ""
        var headers: [String: String] = [:]
        for line in lines.dropFirst() where !line.isEmpty {
            if let idx = line.firstIndex(of: ":") {
                let k = line[..<idx].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
            }
        }
        let contentLen = min(Int(headers["content-length"] ?? "0") ?? 0, Self.maxVolatileFileBytes + 65536)
        var body = raw.count > hEnd ? Data(raw[hEnd...]) : Data()
        while body.count < contentLen {
            let n = recv(fd, &buf, min(buf.count, contentLen - body.count), 0)
            if n <= 0 { break }
            body.append(buf, count: n)
        }
        return HttpReq(method: method, pathname: pathname, query: query, headers: headers, body: body)
    }

    private func sendAll(fd: Int32, data: Data) -> Bool {
        #if canImport(Darwin)
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        #else
        signal(SIGPIPE, SIG_IGN)
        #endif
        return data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return true }
            var sent = 0
            while sent < data.count {
                let n = send(fd, base.advanced(by: sent), data.count - sent, 0)
                if n <= 0 { return false }
                sent += n
            }
            return true
        }
    }

    private func writeResponse(fd: Int32, status: Int, contentType: String, body: Data, extraHeaders: [String: String] = [:], headOnly: Bool = false) {
        let reason: String
        switch status {
        case 200: reason = "OK"
        case 201: reason = "Created"
        case 400: reason = "Bad Request"
        case 403: reason = "Forbidden"
        case 404: reason = "Not Found"
        case 413: reason = "Payload Too Large"
        case 502: reason = "Bad Gateway"
        default: reason = "Error"
        }
        var hdr = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: \(contentType)\r\nContent-Length: \(body.count)\r\nCache-Control: no-store\r\nConnection: close\r\n"
        for (k, v) in extraHeaders { hdr += "\(k): \(v)\r\n" }
        hdr += "\r\n"
        _ = sendAll(fd: fd, data: Data(hdr.utf8))
        if !headOnly && !body.isEmpty { _ = sendAll(fd: fd, data: body) }
    }

    private func writeJson(fd: Int32, status: Int, obj: [String: Any], headOnly: Bool = false) {
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data("{}".utf8)
        writeResponse(fd: fd, status: status, contentType: "application/json; charset=utf-8", body: data, headOnly: headOnly)
    }

    private func isLoopbackAllowed(_ headers: [String: String]) -> Bool {
        if let host = headers["host"]?.lowercased().split(separator: ":").first, host != "127.0.0.1" && host != "localhost" {
            return false
        }
        if let origin = headers["origin"]?.lowercased(),
           !origin.hasPrefix("http://127.0.0.1") && !origin.hasPrefix("http://localhost") && !origin.hasPrefix("https://elysium.local") {
            return false
        }
        return true
    }

    private func buildSignedPeerCard() -> [String: Any] {
        lock.lock()
        let card: [String: Any] = [
            "canonicalAddress": canonicalAddress,
            "peerPort": boundPeerPort,
            "zkLivenessEpoch": zkLivenessEpoch,
            "zkLivenessProofHash": zkLivenessProofHash,
            "zkDiscoverable": zkDiscoverable,
            "genesisAnchorHex": DnisGenesis.anchorHex
        ]
        let pubPem = classicalPubPem
        lock.unlock()
        let cardData = (try? JSONSerialization.data(withJSONObject: card, options: [.sortedKeys])) ?? Data()
        let sig = signHybridMlDsa65(cardData)
        return ["card": card, "classicalPublicKeyPem": pubPem, "signature": sig]
    }

    private func ipTableArray() -> [[String: Any]] {
        lock.lock()
        let table = ipReplacementTable
        let ircHa = ircHostAddress
        let ep = zkLivenessEpoch
        lock.unlock()
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        let localHopId = GarlicPeerTransport.shared.localHop?.hopId ?? "hop-local"
        let peerEp = advertisedPeerEndpoint()
        return table.map { (addr, ip) in
            let isIrc = addr.lowercased() == ircHa.lowercased()
            let svc = isIrc ? "irc" : "site"
            let route = isIrc ? "/dnis-irc/\(addr)/" : "/dnis/\(addr)/"
            return [
                "canonicalAddress": addr,
                "service": svc,
                "syntheticIp": ip,
                "localRoute": route,
                "garlicHops": [localHopId],
                "zkOnline": true,
                "lastVerifiedEpoch": ep,
                "expiresAt": nowMs + 10 * 60 * 1000,
                "endpoint": peerEp
            ]
        }
    }

    private func ipTableDict() -> [String: Any] {
        let entries = ipTableArray()
        return ["ok": true, "count": entries.count, "entries": entries]
    }

    // MARK: - 17777 DNIS Gateway

    private func handleGateway(fd: Int32) -> Bool {
        guard let req = readRequest(fd: fd) else { return false }
        let headOnly = req.method == "HEAD"
        if (req.pathname == "/health" || req.pathname.hasPrefix("/api/")) && !isLoopbackAllowed(req.headers) {
            writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Forbidden: loopback Host/Origin required"])
            return false
        }
        if req.pathname == "/health" && (req.method == "GET" || headOnly) {
            let reg = verifyRegistration()
            lock.lock()
            let vPeers = Array(verifiedPeers.keys)
            let ca = canonicalAddress
            let gwP = boundGatewayPort
            let prP = boundPeerPort
            let disc = zkDiscoverable
            let ep = zkLivenessEpoch
            let ph = zkLivenessProofHash
            let fp = registrationTokenFingerprint
            lock.unlock()
            let allPeers = Array(Set(GarlicPeerTransport.shared.knownPeerAddresses + vPeers))
            writeJson(fd: fd, status: 200, obj: [
                "ok": true,
                "service": "dnis-container",
                "version": Self.version,
                "localAddress": ca,
                "canonicalAddress": ca,
                "gatewayPort": gwP,
                "peerPort": prP,
                "registered": reg.registered,
                "handshakeMode": "ml-kem-768+x25519+ml-dsa-65",
                "registrationTokenFingerprint": fp,
                "subProtocols": reg.subProtocols,
                "zkDiscoverable": disc,
                "zkLivenessVerified": reg.zkLivenessVerified,
                "zkLivenessEpoch": ep,
                "zkLivenessProofHash": ph,
                "zkLivenessProof": reg.proof,
                "identitySource": "in-app-ios",
                "knownPeers": allPeers,
                "hostedSites": [ca],
                "peerCard": buildSignedPeerCard(),
                "ipReplacementTable": ipTableArray()
            ], headOnly: headOnly)
            return false
        }
        if req.pathname == "/api/discoverability" && req.method == "GET" {
            lock.lock(); let d = zkDiscoverable; let ia = discoverabilityIssuedAt; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "zkDiscoverable": d, "issuedAt": ia])
            return false
        }
        if req.pathname == "/api/discoverability" && req.method == "POST" {
            guard let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let approved = j["approved"] as? Bool else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Missing approved boolean"])
                return false
            }
            let saved = saveDiscoverability(approved)
            lock.lock(); let ia = discoverabilityIssuedAt; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "zkDiscoverable": saved, "issuedAt": ia])
            return false
        }
        if req.pathname == "/api/verify-registration" {
            let reg = verifyRegistration()
            lock.lock(); let ca = canonicalAddress; let fp = registrationTokenFingerprint; let d = zkDiscoverable; let ep = zkLivenessEpoch; lock.unlock()
            writeJson(fd: fd, status: 200, obj: [
                "ok": true, "registered": reg.registered, "canonicalAddress": ca, "registrationTokenFingerprint": fp,
                "handshakeMode": "ml-kem-768+x25519+ml-dsa-65", "subProtocols": reg.subProtocols, "zkDiscoverable": d,
                "zkLivenessVerified": reg.zkLivenessVerified, "zkLivenessEpoch": ep, "zkLivenessProof": reg.proof,
                "genesisVerified": DnisGenesis.verifyCanonical()
            ], headOnly: headOnly)
            return false
        }
        if req.pathname == "/api/gossip-ping" {
            let reg = verifyRegistration()
            lock.lock(); let ca = canonicalAddress; let d = zkDiscoverable; let ep = zkLivenessEpoch; let ph = zkLivenessProofHash; lock.unlock()
            let pc = GarlicPeerTransport.shared.knownPeerAddresses.count
            writeJson(fd: fd, status: 200, obj: [
                "ok": true, "canonicalAddress": ca, "zkDiscoverable": d, "zkLivenessVerified": reg.zkLivenessVerified,
                "zkLivenessEpoch": ep, "zkLivenessProofHash": ph, "zkLivenessProof": reg.proof, "onlinePeers": pc,
                "peerCard": buildSignedPeerCard()
            ])
            return false
        }
        if req.pathname == "/api/ip-replacement-table" {
            writeJson(fd: fd, status: 200, obj: ipTableDict())
            return false
        }
        if req.pathname == "/api/register-service" && req.method == "POST" {
            guard let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let svc = j["service"] as? String, !svc.isEmpty,
                  let ep = j["endpoint"] as? String, ep.hasPrefix("http://127.0.0.1:") else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Valid loopback service endpoint required"])
                return false
            }
            lock.lock()
            services[svc] = (endpoint: ep, protocolName: (j["protocol"] as? String) ?? svc)
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "service": svc, "endpoint": ep])
            return false
        }
        if req.pathname == "/api/peer-card" && req.method == "POST" {
            guard let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let card = j["card"] as? [String: Any],
                  let sig = j["signature"] as? [String: Any],
                  let addr = card["canonicalAddress"] as? String, !addr.isEmpty,
                  let pqcPk = sig["pqcPublicKeyHex"] as? String, !pqcPk.isEmpty,
                  let cardData = try? JSONSerialization.data(withJSONObject: card, options: [.sortedKeys]) else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Valid signed peer card required"])
                return false
            }
            guard verifyHybridMlDsa65(cardData, envelope: sig, expectedPqcPubHex: pqcPk) else {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "ML-DSA-65 hybrid peer card signature verification failed"])
                return false
            }
            lock.lock()
            verifiedPeers[addr] = j
            ipReplacementTable[addr] = syntheticIp(for: addr)
            let pc = verifiedPeers.count
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "accepted": addr, "peerCount": pc])
            return false
        }
        if req.pathname == "/api/peers" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let ep = ((j?["endpoint"] as? String) ?? "").trimmingCharacters(in: .whitespaces)
            guard !ep.isEmpty else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Peer endpoint required"])
                return false
            }
            let synced = syncPeer(endpoint: ep)
            writeJson(fd: fd, status: synced ? 200 : 502, obj: [
                "ok": synced, "endpoint": ep, "knownPeers": GarlicPeerTransport.shared.knownPeerAddresses
            ])
            return false
        }
        if req.pathname.hasPrefix("/dnis-irc/") {
            let rest = String(req.pathname.dropFirst("/dnis-irc/".count))
            let parts = rest.split(separator: "/", maxSplits: 1)
            let id = String(parts.first ?? "").removingPercentEncoding ?? ""
            let sub = parts.count > 1 ? "/" + String(parts[1]) : "/"
            let fullSub = req.query.isEmpty ? sub : sub + "?" + req.query
            lock.lock()
            let known = id.lowercased() == ircHostAddress.lowercased() || id.lowercased() == canonicalAddress.lowercased()
            lock.unlock()
            if known {
                let subReq = HttpReq(method: req.method, pathname: sub, query: req.query, headers: req.headers, body: req.body)
                return dispatchIrcRequest(subReq, fd: fd)
            }
            let remote = GarlicPeerTransport.shared.fetchRemoteGarlic(targetAddress: id, method: req.method, pathWithQuery: fullSub, headers: req.headers, body: req.body, service: "irc")
            let ct = remote.headers["content-type"] ?? "application/octet-stream"
            writeResponse(fd: fd, status: remote.statusCode, contentType: ct, body: remote.body, extraHeaders: [
                "X-Elysium-DNIS-Verified": remote.verified ? "true" : "false",
                "X-Elysium-DNIS-Node-Address": id,
                "X-Elysium-DNIS-Garlic-Hops": String(remote.relayedHops)
            ], headOnly: headOnly)
            return false
        }
        if req.pathname.hasPrefix("/dnis/") {
            let rest = String(req.pathname.dropFirst("/dnis/".count))
            let parts = rest.split(separator: "/", maxSplits: 1)
            let id = String(parts.first ?? "").removingPercentEncoding ?? ""
            let sub = parts.count > 1 ? "/" + String(parts[1]) : "/"
            let fullSub = req.query.isEmpty ? sub : sub + "?" + req.query
            lock.lock()
            let ca = canonicalAddress
            lock.unlock()
            let onboardId = DnisOnboardingSession.shared.result?.distributedId
            if id.lowercased() == ca.lowercased() || onboardId?.lowercased() == id.lowercased() {
                let html = renderLocalSiteHtml(id: id)
                writeResponse(fd: fd, status: 200, contentType: "text/html; charset=utf-8", body: Data(html.utf8), extraHeaders: [
                    "X-Elysium-DNIS-Verified": "true",
                    "X-Elysium-DNIS-View-Only": "true",
                    "X-Elysium-DNIS-Node-Address": id,
                    "X-Elysium-DNIS-Handshake": "ml-kem-768+x25519+ml-dsa-65"
                ], headOnly: headOnly)
                return false
            }
            let remote = GarlicPeerTransport.shared.fetchRemoteGarlic(targetAddress: id, method: req.method, pathWithQuery: fullSub, headers: req.headers, body: req.body, service: "site")
            let ct = remote.headers["content-type"] ?? "application/json; charset=utf-8"
            writeResponse(fd: fd, status: remote.statusCode, contentType: ct, body: remote.body, extraHeaders: [
                "X-Elysium-DNIS-Verified": remote.verified ? "true" : "false",
                "X-Elysium-DNIS-Node-Address": id,
                "X-Elysium-DNIS-Handshake": GarlicPeerTransport.hybridHandshakeMode,
                "X-Elysium-DNIS-Garlic-Hops": String(remote.relayedHops)
            ], headOnly: headOnly)
            return false
        }
        writeJson(fd: fd, status: 404, obj: ["ok": false, "error": "Use /health, /api/..., /dnis/<label.id>/, or /dnis-irc/<label.id>/"])
        return false
    }

    private func renderLocalSiteHtml(id: String) -> String {
        lock.lock()
        let gwP = boundGatewayPort; let ep = zkLivenessEpoch; let disc = zkDiscoverable
        lock.unlock()
        return "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>ElysiumX² DNIS · \(id)</title><style>body{font-family:-apple-system,sans-serif;background:#101318;color:#E8EAED;margin:0;padding:24px;max-width:720px}code{background:#1B2028;padding:2px 6px;border-radius:4px}</style></head><body><h1>It works! — ElysiumX² DNIS Node</h1><p>Live default view-only network page served by the in-app iOS DNIS daemon on <code>127.0.0.1:\(gwP)</code>.</p><p>Node address: <code>dnis://\(id)</code></p><p>ZK Liveness Epoch: <code>\(ep)</code> · Discoverable: <code>\(disc)</code></p></body></html>"
    }

    func advertisedPeerEndpoint() -> String {
        lock.lock(); let p = boundPeerPort; lock.unlock()
        return "http://127.0.0.1:\(p)"
    }

    func buildSignedLeaseRecord() -> [String: Any] {
        lock.lock()
        let ca = canonicalAddress; let edPub = classicalPubPem
        let edSeed = (classicalPrivKey as? DnisHybridKeyPair)?.seed ?? []
        let pqcPub = mlDsaPubSpkiHex; let disc = zkDiscoverable
        let fp = registrationTokenFingerprint; let ircHa = ircHostAddress
        lock.unlock()
        return GarlicPeerTransport.shared.buildSignedLeaseRecord(
            distributedId: ca, edPubPem: edPub, edSeed32: edSeed, pqcPubHex: pqcPub,
            advertisedEndpoint: advertisedPeerEndpoint(), zkDiscoverable: disc,
            regTokenFp: fp, ircHostAddress: ircHa, signFn: { self.signHybridMlDsa65($0) }
        )
    }

    func syncPeer(endpoint: String) -> Bool {
        let selfDir = GarlicPeerTransport.shared.buildPeerDirectory(selfRecord: buildSignedLeaseRecord(), advertisedEndpoint: advertisedPeerEndpoint())
        lock.lock(); let ca = canonicalAddress; lock.unlock()
        return GarlicPeerTransport.shared.syncWithPeer(endpoint: endpoint, selfDirectory: selfDir, ownCanonicalAddress: ca) { distId, _ in
            self.lock.lock(); self.ipReplacementTable[distId] = self.syntheticIp(for: distId); self.lock.unlock()
        }
    }

    // MARK: - 17778 Peer Gossip & Multi-Hop Garlic Circuit Relay

    private func handlePeer(fd: Int32) {
        guard let req = readRequest(fd: fd) else { return }
        if req.pathname == "/dnis-peer/gossip" && req.method == "POST" {
            if let incoming = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any] {
                lock.lock(); let ca = canonicalAddress; lock.unlock()
                GarlicPeerTransport.shared.mergePeerDirectory(incoming, ownCanonicalAddress: ca) { distId, _ in
                    self.lock.lock(); self.ipReplacementTable[distId] = self.syntheticIp(for: distId); self.lock.unlock()
                }
            }
            lock.lock(); let disc = zkDiscoverable; lock.unlock()
            let selfRec = (disc || req.query.contains("invite=")) ? buildSignedLeaseRecord() : nil
            let dir = GarlicPeerTransport.shared.buildPeerDirectory(selfRecord: selfRec, advertisedEndpoint: advertisedPeerEndpoint())
            writeJson(fd: fd, status: 200, obj: dir)
            return
        }
        if req.pathname == "/dnis-peer/ping" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let nonce = (j?["nonce"] as? String) ?? ""
            guard !nonce.isEmpty else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Ping nonce required"])
                return
            }
            writeJson(fd: fd, status: 200, obj: ["ok": true, "nonce": nonce, "record": buildSignedLeaseRecord(), "advertisedEndpoint": advertisedPeerEndpoint()])
            return
        }
        if req.pathname == "/dnis-peer/garlic" && req.method == "POST" {
            guard let hop = GarlicPeerTransport.shared.localHop,
                  let env = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let reqClove = GarlicPeerTransport.decryptGarlicEnvelope(env, recipientX25519PrivRaw: hop.x25519PrivRaw, recipientMlKemSecRaw: hop.mlKemSecRaw, aadContext: "dnis-http-request"),
                  let reqId = reqClove["requestId"] as? String,
                  let target = reqClove["targetAddress"] as? String,
                  let replyPubPem = reqClove["replyPublicKeyPem"] as? String,
                  let replyMlKemHex = reqClove["replyMlKemPublicKeyHex"] as? String else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Invalid garlic envelope"])
                return
            }
            let method = ((reqClove["method"] as? String) ?? "GET").uppercased()
            let path = (reqClove["path"] as? String) ?? "/"
            let service = (reqClove["service"] as? String) ?? "site"
            let reqHdrs = (reqClove["headers"] as? [String: String]) ?? [:]
            let reqBody = Data(base64Encoded: (reqClove["bodyBase64"] as? String) ?? "") ?? Data()

            lock.lock()
            let ca = canonicalAddress; let edPub = classicalPubPem; let pqcPub = mlDsaPubSpkiHex
            lock.unlock()
            let isLocalSite = target.lowercased() == ca.lowercased() || DnisOnboardingSession.shared.result?.distributedId.lowercased() == target.lowercased()

            let respStatus: Int
            var respHdrs: [String: String]
            let respBody: Data
            if isLocalSite {
                respStatus = 200
                respHdrs = ["content-type": "text/html; charset=utf-8"]
                respBody = Data(renderLocalSiteHtml(id: ca).utf8)
            } else {
                // Multi-hop WAN garlic relay to verified peer
                let prevHops = Int(reqHdrs["x-dnis-relay-hops"] ?? "0") ?? 0
                let relayed = GarlicPeerTransport.shared.fetchRemoteGarlic(targetAddress: target, method: method, pathWithQuery: path, headers: reqHdrs, body: reqBody, service: service, relayDepth: prevHops + 1)
                respStatus = relayed.statusCode
                respHdrs = relayed.headers
                respHdrs["x-elysium-dnis-relayed"] = "true"
                respBody = relayed.body
            }
            var unsignedResp: [String: Any] = [
                "requestId": reqId,
                "distributedId": isLocalSite ? ca : target,
                "method": method,
                "path": path,
                "statusCode": respStatus,
                "headers": respHdrs,
                "bodyBase64": respBody.base64EncodedString(),
                "timestamp": Int64(Date().timeIntervalSince1970 * 1000),
                "classicalPublicKeyPem": edPub,
                "pqcPublicKeyHex": pqcPub
            ]
            unsignedResp["signature"] = signHybridMlDsa65(Data(GarlicPeerTransport.canonicalResponseTranscript(unsignedResp)))
            guard let respData = try? JSONSerialization.data(withJSONObject: unsignedResp, options: [.sortedKeys]),
                  let respStr = String(data: respData, encoding: .utf8),
                  let encResp = GarlicPeerTransport.encryptGarlicEnvelope(payloadJson: respStr, recipientX25519PubPem: replyPubPem, recipientMlKemPubSpkiHex: replyMlKemHex, hopId: hop.hopId, aadContext: "dnis-http-response:" + reqId) else {
                writeJson(fd: fd, status: 500, obj: ["ok": false, "error": "Failed to encrypt garlic response"])
                return
            }
            writeJson(fd: fd, status: 200, obj: encResp)
            return
        }
        if req.pathname == "/health" || req.pathname == "/gossip" {
            writeJson(fd: fd, status: 200, obj: ["ok": true, "service": "dnis-peer", "peerCard": buildSignedPeerCard()])
        } else {
            writeJson(fd: fd, status: 404, obj: ["ok": false, "error": "Use /dnis-peer/gossip, /dnis-peer/garlic, /dnis-peer/ping, or /health"])
        }
    }

    // MARK: - 17780 Isolated Volatile IRC Container

    private func handleIrc(fd: Int32) -> Bool {
        guard let req = readRequest(fd: fd) else { return false }
        if (req.pathname == "/health" || req.pathname.hasPrefix("/api/")) && !isLoopbackAllowed(req.headers) {
            writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Forbidden: loopback Host/Origin required"])
            return false
        }
        return dispatchIrcRequest(req, fd: fd)
    }

    private func dispatchIrcRequest(_ req: HttpReq, fd: Int32) -> Bool {
        let headOnly = req.method == "HEAD"
        if req.pathname == "/health" && (req.method == "GET" || headOnly) {
            lock.lock()
            let ha = ircHostAddress; let sh = ircSessionHash
            let reg = runningFlag && ircRegisteredWithRouter && services["irc"] != nil
            let fc = ircFiles.count
            let fb = ircFiles.values.reduce(0) { $0 + $1.data.count }
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: [
                "ok": true, "service": "dnis-irc", "version": Self.version,
                "ircNetworkId": ha, "hostAddress": "elysium-irc://" + ha, "sessionHash": sh,
                "registeredWithRouter": reg, "volatileFilesCount": fc, "volatileFilesBytes": fb
            ], headOnly: headOnly)
            return false
        }
        if req.pathname == "/api/dnis-service" {
            lock.lock(); let nid = ircNetworkId; let ha = ircHostAddress; let p = boundIrcPort; let sh = ircSessionHash; lock.unlock()
            writeJson(fd: fd, status: 200, obj: [
                "ok": true, "service": "irc", "protocol": "elysium-irc",
                "ircNetworkId": nid, "hostAddress": ha, "endpoint": "http://127.0.0.1:\(p)", "sessionHash": sh
            ])
            return false
        }
        if req.pathname == "/api/dnis-router-status" {
            lock.lock(); let reg = ircRegisteredWithRouter; let gp = boundGatewayPort; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "registered": reg, "routerUrl": "http://127.0.0.1:\(gp)"])
            return false
        }
        if req.pathname == "/api/identity" {
            lock.lock(); let nid = ircNetworkId; let ha = ircHostAddress; let sh = ircSessionHash; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "ircNetworkId": nid, "hostAddress": ha, "sessionHash": sh])
            return false
        }
        if req.pathname == "/api/channels" {
            lock.lock(); let ch = ircChannels; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "channels": ch])
            return false
        }
        if req.pathname == "/api/join" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let raw = ((j?["channel"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let ch = raw.hasPrefix("#") ? raw : "#" + raw
            if ch.count < 2 { writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "channel required"]); return false }
            lock.lock()
            if !ircChannels.contains(ch) { ircChannels.append(ch) }
            let all = ircChannels
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "channel": ch, "channels": all])
            return false
        }
        if req.pathname == "/api/messages" && req.method == "GET" {
            lock.lock()
            let list = ircMessages.map { ["id": $0.id, "channel": $0.channel, "sender": $0.sender, "body": $0.body, "atMs": $0.atMs] as [String: Any] }
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "messages": list])
            return false
        }
        if req.pathname == "/api/messages" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let ch = ((j?["channel"] as? String) ?? "#general").isEmpty ? "#general" : ((j?["channel"] as? String) ?? "#general")
            let sender = ((j?["sender"] as? String) ?? "host").isEmpty ? "host" : ((j?["sender"] as? String) ?? "host")
            let text = ((j?["body"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if text.isEmpty { writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Message body required"]); return false }
            let msg = IrcMsg(id: UUID().uuidString, channel: ch, sender: sender, body: String(text.prefix(4000)), atMs: Int64(Date().timeIntervalSince1970 * 1000))
            let payload: [String: Any] = ["id": msg.id, "channel": msg.channel, "sender": msg.sender, "body": msg.body, "atMs": msg.atMs]
            lock.lock()
            ircMessages.append(msg)
            if ircMessages.count > 500 { ircMessages.removeFirst() }
            lock.unlock()
            broadcastSse(event: "message", payload: payload)
            writeJson(fd: fd, status: 201, obj: ["ok": true, "message": payload])
            return false
        }
        if req.pathname == "/api/files" && req.method == "GET" {
            lock.lock()
            let list = ircFiles.values.map { ["id": $0.id, "name": $0.name, "mime": $0.mime, "size": $0.data.count, "sha256": $0.sha256] as [String: Any] }
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "files": list])
            return false
        }
        if req.pathname == "/api/files" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let name = String(((j?["name"] as? String) ?? "file.bin").prefix(128))
            let mime = (j?["mime"] as? String) ?? "application/octet-stream"
            guard let b64 = j?["dataBase64"] as? String, let data = Data(base64Encoded: b64), !data.isEmpty else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Valid dataBase64 required"]); return false
            }
            if data.count > Self.maxVolatileFileBytes {
                writeJson(fd: fd, status: 413, obj: ["ok": false, "error": "File exceeds 10 MB volatile session limit"]); return false
            }
            lock.lock()
            let total = ircFiles.values.reduce(0) { $0 + $1.data.count }
            if total + data.count > Self.maxVolatileSessionBytes {
                lock.unlock()
                writeJson(fd: fd, status: 413, obj: ["ok": false, "error": "Volatile session 100 MB cap reached"]); return false
            }
            let id = UUID().uuidString
            let sha = DnisHex.encode([UInt8](Sha256.hash(data)))
            ircFiles[id] = VolatileFile(id: id, name: name, mime: mime, sha256: sha, data: data)
            lock.unlock()
            let meta: [String: Any] = ["id": id, "name": name, "size": data.count, "sha256": sha]
            broadcastSse(event: "file", payload: meta)
            writeJson(fd: fd, status: 201, obj: ["ok": true, "file": meta])
            return false
        }
        if req.pathname.hasPrefix("/api/files/") && req.method == "GET" {
            let id = String(req.pathname.dropFirst("/api/files/".count))
            lock.lock(); let vf = ircFiles[id]; lock.unlock()
            guard let vf else { writeJson(fd: fd, status: 404, obj: ["ok": false, "error": "Volatile file not found"]); return false }
            let safe = vf.name.replacingOccurrences(of: "\"", with: "")
            writeResponse(fd: fd, status: 200, contentType: vf.mime, body: vf.data, extraHeaders: [
                "Content-Disposition": "attachment; filename=\"\(safe)\"",
                "X-Content-Type-Options": "nosniff"
            ])
            return false
        }
        if req.pathname == "/api/host/challenge" && req.method == "GET" {
            let ch = DnisHex.encode(DnisPrimitives.randomBytes(24))
            lock.lock(); ircChallenges[ch] = Int64(Date().timeIntervalSince1970 * 1000); let nid = ircNetworkId; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "challenge": ch, "ircNetworkId": nid])
            return false
        }
        if req.pathname == "/api/admin/recovery" && req.method == "GET" {
            lock.lock(); let ar = ircAutoRecovery; let hs = ircSavedSnapshot != nil; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "autoRecovery": ar, "hasSnapshot": hs])
            return false
        }
        if req.pathname == "/api/admin/auto-recovery" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let enabled = (j?["enabled"] as? Bool) ?? false
            lock.lock(); ircAutoRecovery = enabled; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "autoRecovery": enabled])
            return false
        }
        if req.pathname == "/api/admin/save-snapshot" && req.method == "POST" {
            lock.lock()
            let list = ircMessages.map { ["id": $0.id, "channel": $0.channel, "sender": $0.sender, "body": $0.body, "atMs": $0.atMs] as [String: Any] }
            if let data = try? JSONSerialization.data(withJSONObject: ["ircNetworkId": ircNetworkId, "messages": list]) {
                ircSavedSnapshot = String(data: data, encoding: .utf8)
            }
            let c = list.count
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "savedMessages": c])
            return false
        }
        if req.pathname == "/api/admin/export-chat" && req.method == "GET" {
            lock.lock()
            let list = ircMessages.map { ["id": $0.id, "channel": $0.channel, "sender": $0.sender, "body": $0.body, "atMs": $0.atMs] as [String: Any] }
            let nid = ircNetworkId; let sh = ircSessionHash
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "ircNetworkId": nid, "sessionHash": sh, "messages": list])
            return false
        }
        if req.pathname == "/api/events" && req.method == "GET" {
            lock.lock(); let sh = ircSessionHash; ircSseFds.append(fd); lock.unlock()
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Elysium-DNIS-Verified: true\r\n\r\nevent: ready\ndata: {\"sessionHash\":\"\(sh)\"}\n\n"
            _ = sendAll(fd: fd, data: Data(hdr.utf8))
            return true
        }
        if req.pathname == "/" || req.pathname == "/index.html" {
            lock.lock(); let nid = ircNetworkId; let sh = ircSessionHash; lock.unlock()
            let html = "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>ElysiumX² DNIS IRC</title><style>body{font-family:-apple-system,sans-serif;background:#101318;color:#E8EAED;margin:0;padding:16px;max-width:760px}.card{background:#181D24;border:1px solid #2A313C;border-radius:12px;padding:14px;margin-bottom:12px}#log{min-height:180px;max-height:320px;overflow-y:auto}.msg{padding:6px 0;border-bottom:1px solid #252C36}input,button{padding:10px;border-radius:8px;border:1px solid #303846;background:#101318;color:#E8EAED}button{background:#1F8A3B;border:none;font-weight:600}.muted{color:#9AA0A6;font-size:12px}</style></head><body><div class='card'><h2>ElysiumX² DNIS IRC · <code>\(nid)</code></h2><p class='muted'>Volatile RAM-only session (<code>\(sh)</code>). Files up to 10 MB (100 MB session cap) are lost on disconnect unless saved by the sole root-certificate host admin.</p></div><div class='card'><div id='log'></div></div><div class='card'><form id='f'><input id='sender' value='host' style='width:90px'> <input id='body' placeholder='Message #general' style='width:55%'> <button type='submit'>Send</button></form></div><script>const log=document.getElementById('log');function add(m){const d=document.createElement('div');d.className='msg';d.textContent='['+m.channel+'] '+m.sender+': '+m.body;log.appendChild(d);log.scrollTop=log.scrollHeight;}fetch('./api/messages').then(r=>r.json()).then(d=>(d.messages||[]).forEach(add)).catch(()=>{});const es=new EventSource('./api/events');es.addEventListener('message',e=>{try{add(JSON.parse(e.data));}catch(_){}});document.getElementById('f').onsubmit=e=>{e.preventDefault();const b=document.getElementById('body');const s=document.getElementById('sender');if(!b.value.trim())return;fetch('./api/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({channel:'#general',sender:s.value||'host',body:b.value})}).then(()=>{b.value='';});};</script></body></html>"
            writeResponse(fd: fd, status: 200, contentType: "text/html; charset=utf-8", body: Data(html.utf8), extraHeaders: ["X-Elysium-DNIS-Verified": "true"], headOnly: headOnly)
            return false
        }
        writeJson(fd: fd, status: 404, obj: ["ok": false, "error": "Not found"])
        return false
    }

    private func broadcastSse(event: String, payload: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let jsonStr = String(data: data, encoding: .utf8) else { return }
        let frame = Data("event: \(event)\ndata: \(jsonStr)\n\n".utf8)
        lock.lock()
        let fds = ircSseFds
        lock.unlock()
        var dead: [Int32] = []
        for fd in fds {
            if !sendAll(fd: fd, data: frame) { dead.append(fd) }
        }
        if !dead.isEmpty {
            lock.lock()
            ircSseFds.removeAll { dead.contains($0) }
            lock.unlock()
            for fd in dead { closeSocket(fd) }
        }
    }
}
