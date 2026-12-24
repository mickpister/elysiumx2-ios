import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

let ipfsMaxLifetimeSec: Int64 = 63072000
let rogueReinstall = "Rogue Reinstall / Root Mismatch Detected"

struct AnchorCacheEntry: Codable {
    var cid: String
    var parentPubFp: String
    var epoch: Int
    var expiresAt: Int64
    var issuedAt: Int64
    var parentEcdsaPk: String?
    var parentMlDsaPk: String?
}

struct IpfsLockResult {
    var enabled: Bool
    var outcome: String
    var cid: String?
    var epoch: Int?
    var issuedAt: Int64?
    var expiresAt: Int64?
    var gateway: String?
    var genesis: String?
    var reason: String?
    var fetches: Int
}

struct ExpiryTombstone: Codable {
    var lastExpiredAt: Int64
    var lastParentPubFp: String
}

private struct PersistedAnchorStore: Codable {
    var entries: [String: AnchorCacheEntry]
    var tombstones: [String: ExpiryTombstone]
}

enum AnchorCache {
    private static let lock = NSLock()
    private static var loaded = false
    static var storageURL: URL? = defaultStorageURL()
    static var entries: [String: AnchorCacheEntry] = [:]
    static var tombstones: [String: ExpiryTombstone] = [:]

    private static func defaultStorageURL() -> URL? {
        guard let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return nil
        }
        return appSupport.appendingPathComponent("ElysiumX2", isDirectory: true).appendingPathComponent("ipfs_anchors.json")
    }

    static func configureStorage(_ url: URL?) {
        lock.lock()
        storageURL = url
        loaded = false
        entries.removeAll()
        tombstones.removeAll()
        loadLocked()
        lock.unlock()
    }

    private static func loadLocked() {
        if loaded { return }
        loaded = true
        guard let url = storageURL, let data = try? Data(contentsOf: url),
              let store = try? JSONDecoder().decode(PersistedAnchorStore.self, from: data) else { return }
        entries = store.entries
        tombstones = store.tombstones
    }

    private static func persistLocked() {
        guard let url = storageURL else { return }
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            let data = try JSONEncoder().encode(PersistedAnchorStore(entries: entries, tombstones: tombstones))
            try data.write(to: url, options: .atomic)
        } catch {
            /* best-effort persistence */
        }
    }

    static func get(_ domain: String) -> AnchorCacheEntry? {
        lock.lock()
        defer { lock.unlock() }
        loadLocked()
        return entries[domain.lowercased()]
    }
    static func set(_ domain: String, _ entry: AnchorCacheEntry) {
        lock.lock()
        defer { lock.unlock() }
        loadLocked()
        entries[domain.lowercased()] = entry
        persistLocked()
    }
    static func delete(_ domain: String) {
        lock.lock()
        defer { lock.unlock() }
        loadLocked()
        entries.removeValue(forKey: domain.lowercased())
        persistLocked()
    }
    static func getTombstone(_ domain: String) -> ExpiryTombstone? {
        lock.lock()
        defer { lock.unlock() }
        loadLocked()
        return tombstones[domain.lowercased()]
    }
    static func setTombstone(_ domain: String, _ tombstone: ExpiryTombstone) {
        lock.lock()
        defer { lock.unlock() }
        loadLocked()
        tombstones[domain.lowercased()] = tombstone
        persistLocked()
    }
    static func clearTombstone(_ domain: String) {
        lock.lock()
        defer { lock.unlock() }
        loadLocked()
        tombstones.removeValue(forKey: domain.lowercased())
        persistLocked()
    }
    static func evictExpired(_ domain: String, _ entry: AnchorCacheEntry) {
        setTombstone(domain, ExpiryTombstone(lastExpiredAt: entry.expiresAt, lastParentPubFp: entry.parentPubFp.lowercased()))
        delete(domain)
    }
}

enum CidV1 {
    static func sha256(_ data: Data) -> Data { Sha256.hash(data) }

    static func base32(_ data: Data) -> String {
        let alphabet = Array("abcdefghijklmnopqrstuvwxyz234567")
        var bits = 0
        var value = 0
        var out = ""
        for byte in data {
            value = (value << 8) | Int(byte)
            bits += 8
            while bits >= 5 {
                out.append(alphabet[(value >> (bits - 5)) & 31])
                bits -= 5
            }
        }
        if bits > 0 { out.append(alphabet[(value << (5 - bits)) & 31]) }
        return out
    }

    static func cid(for content: Data) -> String {
        let digest = sha256(content)
        var bytes = Data([0x01, 0x55, 0x12, 0x20])
        bytes.append(digest)
        return "b" + base32(bytes)
    }

    static func matches(_ cid: String, content: Data) -> Bool {
        cid.count == 59 && cid.range(of: #"^b[a-z2-7]{58}$"#, options: .regularExpression) != nil && Self.cid(for: content) == cid
    }
}

enum CanonicalJson {
    static func encode(_ value: Any) -> String {
        if value is NSNull { return "null" }
        if let dict = value as? [String: Any] {
            let keys = dict.keys.sorted()
            return "{" + keys.map { "\(quote($0)):\(encode(dict[$0] ?? NSNull()))" }.joined(separator: ",") + "}"
        }
        if let array = value as? [Any] {
            return "[" + array.map(encode).joined(separator: ",") + "]"
        }
        // Linux Foundation bridges JSON integers 0/1 to Bool, so detect real JSON booleans via NSNumber objCType first.
        if let number = value as? NSNumber {
            if String(cString: number.objCType) == "c" || type(of: value) == type(of: NSNumber(value: true)) && String(cString: number.objCType) != "i" && String(cString: number.objCType) != "q" {
                return number.boolValue ? "true" : "false"
            }
        } else if let flag = value as? Bool { return flag ? "true" : "false" }
        if let number = value as? NSNumber {
            let double = number.doubleValue
            if double == Double(number.int64Value) { return String(number.int64Value) }
            return number.stringValue
        }
        if let text = value as? String { return quote(text) }
        return quote(String(describing: value))
    }

    private static func quote(_ text: String) -> String {
        let data = try? JSONSerialization.data(withJSONObject: [text])
        let raw = data.flatMap { String(data: $0, encoding: .utf8) } ?? "\"\""
        // Foundation escapes "/" as "\/"; Certbot/TypeScript canonical JSON (JSON.stringify) leaves "/" unescaped.
        var unescaped = ""
        var iterator = raw.makeIterator()
        while let ch = iterator.next() {
            if ch == "\\", let next = iterator.next() {
                if next != "/" { unescaped.append(ch) }
                unescaped.append(next)
            } else {
                unescaped.append(ch)
            }
        }
        return String(unescaped.dropFirst().dropLast())
    }
}

enum HybridSig {
    static let certbotSigAlg = "ECDSA-P256-SHA256+ML-DSA-65"

    static func decodeKey(_ text: String?) -> Data? {
        guard let text, !text.isEmpty else { return nil }
        if text.count % 2 == 0, text.range(of: #"^[0-9a-fA-F]+$"#, options: .regularExpression) != nil {
            return Data(hex: text)
        }
        return Data(base64Encoded: text)
    }

    static func verifyMlDsa(publicKey: Data, message: Data, signatureB64: String) -> Bool {
        guard let signature = Data(base64Encoded: signatureB64) else { return false }
        return MlDsa.verify(signature: [UInt8](signature), message: [UInt8](message), publicKey: [UInt8](publicKey))
    }

    static func verifyHybrid(message: Data, ecdsaSig: String?, mldsaSig: String?, sigAlg: String?, ecdsaPk: Data?, mldsaPk: Data?) -> Bool {
        guard let ecdsaSig, let ecdsaPk, let signature = Data(base64Encoded: ecdsaSig) else { return false }
        if !Schnorr.verifyEcdsa(publicKey: ecdsaPk, message: message, signature: signature) { return false }
        let alg = (sigAlg ?? "").lowercased()
        let wants = !(mldsaSig ?? "").isEmpty || alg.contains("ml-dsa") || alg.contains("mldsa")
        if !wants { return true }
        guard let mldsaSig, let mldsaPk else { return false }
        return verifyMlDsa(publicKey: mldsaPk, message: message, signatureB64: mldsaSig)
    }

    static func verifyCertbotHybrid(message: Data, ecdsaSig: String?, mldsaSig: String?, sigAlg: String?, ecdsaPk: Data?, mldsaPk: Data?) -> Bool {
        guard sigAlg == certbotSigAlg, let ecdsaSig, let mldsaSig, let ecdsaPk, let mldsaPk, let signature = Data(base64Encoded: ecdsaSig), Schnorr.isLowS(signature) else { return false }
        if !Schnorr.verifyEcdsa(publicKey: ecdsaPk, message: message, signature: signature) { return false }
        return verifyMlDsa(publicKey: mldsaPk, message: message, signatureB64: mldsaSig)
    }
}

enum CertFirewall {
    static func normalizeIp(_ address: String) -> String {
        var trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed.hasPrefix("["), let close = trimmed.firstIndex(of: "]") {
            let inner = String(trimmed[trimmed.index(after: trimmed.startIndex)..<close])
            let rest = String(trimmed[trimmed.index(after: close)...])
            if rest.isEmpty || rest.range(of: "^:\\d+$", options: .regularExpression) != nil { trimmed = inner }
        }
        if let zone = trimmed.firstIndex(of: "%") { trimmed = String(trimmed[..<zone]) }
        if trimmed.hasPrefix("::ffff:") {
            let mapped = String(trimmed.dropFirst(7))
            if mapped.contains(".") && !mapped.contains(":") { return mapped }
        }
        if !trimmed.contains(":") { return trimmed }
        return expandIpv6(trimmed) ?? trimmed
    }

    private static func parseHextets(_ side: String) -> [String]? {
        if side.isEmpty { return [] }
        let groups = side.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        if groups.contains(where: { $0.range(of: "^[0-9a-f]{1,4}$", options: .regularExpression) == nil }) { return nil }
        return groups
    }

    private static func ipv4Tail(_ text: String) -> [Int]? {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        if parts.count != 4 { return nil }
        var octets: [Int] = []
        for part in parts {
            guard part.range(of: "^\\d{1,3}$", options: .regularExpression) != nil, let value = Int(part), (0...255).contains(value) else { return nil }
            octets.append(value)
        }
        return octets
    }

    static func expandIpv6(_ address: String) -> String? {
        var head = address
        var tail: [Int]?
        if let lastColon = address.lastIndex(of: ":") {
            let last = String(address[address.index(after: lastColon)...])
            if last.contains(".") {
                guard let parsed = ipv4Tail(last) else { return nil }
                tail = parsed
                head = String(address[..<lastColon])
            }
        }
        let halves = head.components(separatedBy: "::")
        if halves.count > 2 { return nil }
        guard let left = parseHextets(halves[0]) else { return nil }
        let right: [String]
        if halves.count == 2 {
            guard let parsed = parseHextets(halves[1]) else { return nil }
            right = parsed
        } else {
            right = []
        }
        let used = left.count + right.count + (tail == nil ? 0 : 2)
        var groups: [String]
        if halves.count == 1 {
            if used != 8 { return nil }
            groups = left
        } else {
            let missing = 8 - used
            if missing < 1 { return nil }
            groups = left + Array(repeating: "0", count: missing) + right
        }
        if let tail {
            groups.append(String((tail[0] << 8) | tail[1], radix: 16))
            groups.append(String((tail[2] << 8) | tail[3], radix: 16))
        }
        if groups.count != 8 { return nil }
        return groups.map { group in String(repeating: "0", count: max(0, 4 - group.count)) + group }.joined(separator: ":")
    }

    /// F17: Normalize an IP or CIDR entry (preserving /prefixLen when present).
    static func normalizeIpOrCidr(_ entry: String) -> String {
        let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let slash = trimmed.firstIndex(of: "/") else { return normalizeIp(trimmed) }
        let net = normalizeIp(String(trimmed[..<slash]))
        let prefix = String(trimmed[trimmed.index(after: slash)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        return "\(net)/\(prefix)"
    }

    private static func ipv4ToUInt32(_ ip: String) -> UInt32? {
        let parts = ip.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var acc: UInt32 = 0
        for p in parts {
            guard let v = UInt32(p), v <= 255 else { return nil }
            acc = (acc << 8) | v
        }
        return acc
    }

    private static func ipv6ToBytes(_ ip: String) -> [UInt8]? {
        guard let expanded = expandIpv6(ip) else { return nil }
        let groups = expanded.split(separator: ":")
        guard groups.count == 8 else { return nil }
        var out: [UInt8] = []
        for g in groups {
            guard let val = UInt16(g, radix: 16) else { return nil }
            out.append(UInt8((val >> 8) & 0xff))
            out.append(UInt8(val & 0xff))
        }
        return out
    }

    /// F17: Match an observed IP against an exact IP or IPv4/IPv6 CIDR range.
    static func ipMatchesBound(_ observedIp: String, _ boundEntry: String) -> Bool {
        let normObs = normalizeIp(observedIp)
        let entry = boundEntry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let slash = entry.firstIndex(of: "/") else {
            return normObs == normalizeIp(entry)
        }
        let netPart = normalizeIp(String(entry[..<slash]))
        guard let prefixLen = Int(String(entry[entry.index(after: slash)...]).trimmingCharacters(in: .whitespacesAndNewlines)) else {
            return false
        }
        if normObs.contains(":") || netPart.contains(":") {
            guard normObs.contains(":"), netPart.contains(":"), prefixLen >= 0, prefixLen <= 128,
                  let obsBytes = ipv6ToBytes(normObs), let netBytes = ipv6ToBytes(netPart) else { return false }
            let fullBytes = prefixLen / 8
            let remBits = prefixLen % 8
            for i in 0..<fullBytes {
                if obsBytes[i] != netBytes[i] { return false }
            }
            if remBits > 0 {
                let mask: UInt8 = 0xff << (8 - remBits)
                if (obsBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask) { return false }
            }
            return true
        }
        guard prefixLen >= 0, prefixLen <= 32,
              let obsInt = ipv4ToUInt32(normObs), let netInt = ipv4ToUInt32(netPart) else { return false }
        if prefixLen == 0 { return true }
        let mask: UInt32 = prefixLen == 32 ? 0xffffffff : (0xffffffff << (32 - prefixLen))
        return (obsInt & mask) == (netInt & mask)
    }

    static func fingerprint(domain: String, ips: [String], ports: [Int], pkTlsSha3: String) -> String {
        let material = domain.lowercased() + "\n" + ips.map(normalizeIp).sorted().joined(separator: ",") + "\n" + ports.map(String.init).sorted().joined(separator: ",") + "\n" + pkTlsSha3.lowercased()
        return VaultCrypto.sha3_256(Data(material.utf8)).hex
    }

    static func verify(doc: [String: Any]?, host: String, port: Int, remoteAddress: String, pkTlsSha3: String) -> (ok: Bool, status: String, ip: String?, port: Int?, ep: String?, reason: String?) {
        guard let doc, let published = doc["ep_sha3"] as? String, !published.isEmpty else {
            return (true, "absent", remoteAddress.isEmpty ? nil : remoteAddress, port, nil, nil)
        }
        let policy = CertbotWire.normalizePolicy(doc, fallbackDomain: host)
        let root = (CertbotWire.policyValue(policy, "root_domain") as? String) ?? host
        let boundIps = (CertbotWire.policyValue(policy, "bound_ips") as? [String]) ?? []
        let boundPorts = (CertbotWire.policyValue(policy, "bound_ports") as? [Int]) ?? []
        let v2 = CertbotWire.firewallHash(policy)
        let legacy = fingerprint(domain: root.isEmpty ? host : root, ips: boundIps, ports: boundPorts, pkTlsSha3: pkTlsSha3)
        if published.lowercased() != v2 && published.lowercased() != legacy {
            return (false, "failed", normalizeIp(remoteAddress), port, published, "ep_sha3")
        }
        let ip = normalizeIp(remoteAddress)
        let name = host.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        let hosts = (CertbotWire.policyValue(policy, "allowed_hosts") as? [String]) ?? []
        let allowed = name == root || hosts.contains(name) || (hosts.contains("*.\(root)") && name.hasSuffix(".\(root)"))
        if !allowed { return (false, "failed", ip, port, published, "domain") }
        if ip.contains(":") {
            let ips = (CertbotWire.policyValue(policy, "bound_ipv6") as? [String]) ?? []
            let ports = (CertbotWire.policyValue(policy, "bound_tcp6_ports") as? [Int]) ?? []
            let publishedV6 = (doc["ep_v6_sha3"] as? String) ?? ""
            if !ips.contains(where: { ipMatchesBound(ip, $0) }) || !ports.contains(port) || publishedV6.isEmpty { return (false, "failed", ip, port, publishedV6, "ipv6-bind") }
            let expectedV6 = CertbotWire.v6Hash(root: root, ipv6: ips, ports: ports)
            let legacyV6 = fingerprint(domain: root, ips: ips, ports: ports, pkTlsSha3: pkTlsSha3)
            if publishedV6.lowercased() != expectedV6 && publishedV6.lowercased() != legacyV6 {
                return (false, "failed", ip, port, publishedV6, "ep_v6_sha3")
            }
            return (true, "verified", ip, port, published.lowercased(), nil)
        }
        if ip.isEmpty || !boundIps.contains(where: { ipMatchesBound(ip, $0) }) || !boundPorts.contains(port) { return (false, "failed", ip, port, published, "bind") }
        return (true, "verified", ip, port, published.lowercased(), nil)
    }

    static func fromFields(_ fields: [String: String], host: String) -> [String: Any]? {
        if (fields["ep_sha3"] ?? "").isEmpty { return nil }
        return [
            "domain": fields["domain"] ?? host,
            "ep_sha3": fields["ep_sha3"] ?? "",
            "ep_v6_sha3": fields["ep_v6_sha3"] ?? "",
        ]
    }
}

private final class FetchBox: @unchecked Sendable {
    var data: Data?
}

enum IpfsLock {
    static var fetcher: ((String) -> Data?)?
    static var nowSeconds: (() -> Int64)?
    private static let gateways = [
        "https://dweb.link/ipfs/",
        "https://ipfs.io/ipfs/",
        "https://gateway.pinata.cloud/ipfs/",
    ]

    static func parentFingerprint(_ key: Data) -> String { VaultCrypto.sha3_256(Schnorr.compressed(key) ?? key).hex }

    static func parseAnchorTime(_ value: Any?) -> Int64? {
        if let number = value as? NSNumber { return number.int64Value > 1_000_000_000_000 ? number.int64Value / 1000 : number.int64Value }
        guard let text = value as? String else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if let numeric = Int64(trimmed) { return numeric > 1_000_000_000_000 ? numeric / 1000 : numeric }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = formatter.date(from: trimmed) { return Int64(date.timeIntervalSince1970) }
        formatter.formatOptions = [.withInternetDateTime]
        if let date = formatter.date(from: trimmed) { return Int64(date.timeIntervalSince1970) }
        return nil
    }

    static func verify(dns: [String: String], domain: String, port: Int, parentPubFp: String, childPubFp: String, epSha3: String, ecdsaPk: Data?, mldsaPk: Data?) -> IpfsLockResult {
        let now = nowSeconds?() ?? Int64(Date().timeIntervalSince1970)
        var fetches = 0
        let cid = dns["ipfs_cid"]
        let cached = AnchorCache.get(domain)
        if let cached, now > cached.expiresAt { AnchorCache.evictExpired(domain, cached) }
        let active = AnchorCache.get(domain)
        let tombstone = AnchorCache.getTombstone(domain)
        func result(_ outcome: String, _ reason: String?, gateway: String? = nil, genesis: String? = nil, issued: Int64? = nil, expires: Int64? = nil, epoch: Int? = nil) -> IpfsLockResult {
            IpfsLockResult(enabled: outcome != "not-enabled", outcome: outcome, cid: cid, epoch: epoch ?? dns["ipfs_epoch"].flatMap(Int.init), issuedAt: issued, expiresAt: expires ?? parseAnchorTime(dns["ipfs_exp"]), gateway: gateway, genesis: genesis, reason: reason, fetches: fetches)
        }
        // F9: Fail closed if DNS strips ipfs_cid while an unexpired anchor is cached
        guard let cid, !cid.isEmpty else {
            if let active, now <= active.expiresAt {
                return IpfsLockResult(enabled: true, outcome: "failed", cid: active.cid, epoch: active.epoch, issuedAt: active.issuedAt, expiresAt: active.expiresAt, gateway: nil, genesis: nil, reason: "IPFS Lock stripped from DNS before expiry", fetches: 0)
            }
            return result("not-enabled", nil)
        }
        let dnsExp = parseAnchorTime(dns["ipfs_exp"])
        if (dnsExp != nil && now > dnsExp!) || (cached != nil && now > cached!.expiresAt && cached!.cid == cid) {
            if let dnsExp, now > dnsExp, tombstone == nil {
                AnchorCache.setTombstone(domain, ExpiryTombstone(lastExpiredAt: dnsExp, lastParentPubFp: (cached?.parentPubFp ?? parentPubFp).lowercased()))
            }
            return result("expired", "IPFS Anchor Expired — awaiting renewal")
        }
        let host = port != 443 ? "\(domain):\(port)" : domain
        let urls = gateways.map { $0 + cid } + ["https://\(host)/.well-known/elysiumx2-anchor"]
        var bytes: Data?
        var gateway: String?
        for url in urls {
            fetches += 1
            if let got = fetcher?(url) ?? fetch(url), !got.isEmpty {
                bytes = got
                gateway = url
                break
            }
        }
        guard let bytes, let gateway else { return result("failed", "anchor fetch failed") }
        if !CidV1.matches(cid, content: bytes) { return result("failed", "CIDv1 mismatch") }
        guard let text = String(data: bytes, encoding: .utf8), !text.hasSuffix("\n"), !text.hasSuffix("\r"),
              let envelope = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
              CanonicalJson.encode(envelope) == text,
              Set(envelope.keys) == Set(["ecdsa_sig_b64", "mldsa65_sig_b64", "payload", "sig_alg"]),
              (envelope["sig_alg"] as? String) == HybridSig.certbotSigAlg,
              let payload = envelope["payload"] as? [String: Any],
              Set(payload.keys) == Set(["alg_suite", "child_pub_fp", "domain", "ep_sha3", "ep_v6_sha3", "epoch", "expires_at", "issued_at", "parent_mldsa65_pub_b64", "parent_pub_b64", "parent_pub_fp", "prev_cid", "private_ports_salted_hash", "protocol_version", "subdomains"])
        else { return result("failed", "anchor envelope rejected") }
        guard let issued = parseAnchorTime(payload["issued_at"]), let expires = parseAnchorTime(payload["expires_at"]) else { return result("failed", "anchor envelope rejected") }
        let epoch = Int(int64(payload["epoch"]))
        guard let payloadParent = HybridSig.decodeKey(payload["parent_pub_b64"] as? String), payloadParent.count == 33,
              let payloadMl = HybridSig.decodeKey(payload["parent_mldsa65_pub_b64"] as? String), payloadMl.count == 1952,
              parentFingerprint(payloadParent) == ((payload["parent_pub_fp"] as? String) ?? "").lowercased()
        else { return result("failed", "anchor envelope rejected") }
        if expires <= issued || expires - issued > ipfsMaxLifetimeSec { return result("failed", "anchor lifetime exceeds 730 days", issued: issued, expires: expires, epoch: epoch) }
        if now > expires {
            AnchorCache.evictExpired(domain, AnchorCacheEntry(cid: cid, parentPubFp: ((payload["parent_pub_fp"] as? String) ?? "").lowercased(), epoch: epoch, expiresAt: expires, issuedAt: issued, parentEcdsaPk: nil, parentMlDsaPk: nil))
            return result("expired", "IPFS Anchor Expired — awaiting renewal", issued: issued, expires: expires, epoch: epoch)
        }
        if let dnsExp, dnsExp != expires { return result("failed", "ipfs_exp mismatch") }
        if let dnsEpoch = dns["ipfs_epoch"].flatMap(Int.init), dnsEpoch != epoch { return result("failed", "ipfs_epoch mismatch") }
        if let alg = dns["alg"], !alg.isEmpty, alg != HybridSig.certbotSigAlg { return result("failed", "anchor envelope rejected") }
        let message = Data(CanonicalJson.encode(payload).utf8)
        // F19: Match root domain OR signed payload.subdomains (exact or single-label wildcard)
        let visitedHost = domain.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        let anchorRoot = ((payload["domain"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        let signedSubs = (payload["subdomains"] as? [String]) ?? []
        let subMatched = signedSubs.contains { rawSub in
            let sub = rawSub.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
            if sub.isEmpty { return false }
            if sub == visitedHost { return true }
            if sub.hasPrefix("*.") {
                let suffix = String(sub.dropFirst(2))
                if visitedHost.hasSuffix("." + suffix) && visitedHost.count > suffix.count + 1 {
                    let prefix = String(visitedHost.dropLast(suffix.count + 1))
                    return !prefix.contains(".")
                }
            }
            return false
        }
        let domainOk = visitedHost == anchorRoot || subMatched
        let fieldsOk = domainOk
            && ((payload["parent_pub_fp"] as? String) ?? "").lowercased() == parentPubFp.lowercased()
            && ((payload["child_pub_fp"] as? String) ?? "").lowercased() == childPubFp.lowercased()
            && ((payload["ep_sha3"] as? String) ?? "").lowercased() == epSha3.lowercased()
        if !fieldsOk { return result("failed", "broadcast coherence mismatch") }
        let liveCompressed = ecdsaPk.flatMap(Schnorr.compressed)
        let liveOk = liveCompressed == payloadParent && mldsaPk == payloadMl && HybridSig.verifyCertbotHybrid(message: message, ecdsaSig: envelope["ecdsa_sig_b64"] as? String, mldsaSig: envelope["mldsa65_sig_b64"] as? String, sigAlg: envelope["sig_alg"] as? String, ecdsaPk: ecdsaPk, mldsaPk: mldsaPk)
        // F10 + Claim #4: strict epoch monotonicity / anti-equivocation; skipped epochs accepted for the same parent
        var rotationAuthorized = false
        if let active, now <= active.expiresAt {
            if epoch < active.epoch {
                return result("failed", "IPFS anchor epoch rollback rejected", issued: issued, expires: expires, epoch: epoch)
            }
            if epoch == active.epoch && cid != active.cid {
                return result("failed", "IPFS anchor epoch equivocation rejected", issued: issued, expires: expires, epoch: epoch)
            }
            if cid != active.cid && epoch > active.epoch {
                let activeEcdsa = HybridSig.decodeKey(active.parentEcdsaPk)
                let activeMl = HybridSig.decodeKey(active.parentMlDsaPk)
                let sameParent = activeEcdsa != nil && activeMl != nil
                    && active.parentPubFp.lowercased() == ((payload["parent_pub_fp"] as? String) ?? "").lowercased()
                    && payloadParent == activeEcdsa && payloadMl == activeMl
                let liveHop = ChainHop(cid: cid, epoch: epoch, prevCid: (payload["prev_cid"] as? String).flatMap { $0.isEmpty ? nil : $0 }, parentFp: ((payload["parent_pub_fp"] as? String) ?? "").lowercased(), parentEcdsa: payloadParent, parentMlDsa: payloadMl, message: message, envelope: envelope, domainOk: true)
                if sameParent {
                    // Same parent signed both and the live hybrid parent signature must verify: accept across skipped epochs.
                    if !liveOk { return result("failed", "parent signature rejected") }
                    // Opportunistic bounded prev_cid walk (evidence only; unreachable intermediates do not block the same parent).
                    if liveHop.prevCid != active.cid {
                        _ = walkPrevCidChain(live: liveHop, active: active, domain: domain, port: port, fetches: &fetches)
                    }
                } else {
                    // Parent key changed: require the bounded prev_cid walk to reach active.cid with the rotation signed by the cached parent.
                    let direct = liveHop.prevCid == active.cid
                        && HybridSig.verifyCertbotHybrid(message: message, ecdsaSig: envelope["ecdsa_sig_b64"] as? String, mldsaSig: envelope["mldsa65_sig_b64"] as? String, sigAlg: envelope["sig_alg"] as? String, ecdsaPk: activeEcdsa, mldsaPk: activeMl)
                    let chained = direct || walkPrevCidChain(live: liveHop, active: active, domain: domain, port: port, fetches: &fetches)
                    if !chained { return result("failed", rogueReinstall) }
                    rotationAuthorized = true
                }
            }
        }
        if let active, now <= active.expiresAt, cid != active.cid, !rotationAuthorized,
           active.parentPubFp.lowercased() != ((payload["parent_pub_fp"] as? String) ?? "").lowercased() {
            return result("failed", rogueReinstall)
        } else if !liveOk && !rotationAuthorized {
            return result("failed", "parent signature rejected")
        }
        let expiredAt = tombstone?.lastExpiredAt ?? ((cached != nil && now > cached!.expiresAt) ? cached!.expiresAt : nil)
        if let expiredAt, issued < expiredAt { return result("failed", "epoch handoff rejected") }
        AnchorCache.set(domain, AnchorCacheEntry(cid: cid, parentPubFp: ((payload["parent_pub_fp"] as? String) ?? "").lowercased(), epoch: epoch, expiresAt: expires, issuedAt: issued, parentEcdsaPk: payloadParent.hex, parentMlDsaPk: payloadMl.hex))
        AnchorCache.clearTombstone(domain)
        let prev = payload["prev_cid"] as? String
        let genesis = (prev == nil || prev?.isEmpty == true) ? "genesis" : "chain \(prev!)"
        return IpfsLockResult(enabled: true, outcome: "verified", cid: cid, epoch: epoch, issuedAt: issued, expiresAt: expires, gateway: gateway, genesis: genesis, reason: nil, fetches: fetches)
    }

    // Claim #4: bounded opportunistic prev_cid chain walk (max 16 hops)
    static let maxPrevCidHops = 16

    struct ChainHop {
        var cid: String
        var epoch: Int
        var prevCid: String?
        var parentFp: String
        var parentEcdsa: Data
        var parentMlDsa: Data
        var message: Data
        var envelope: [String: Any]
        var domainOk: Bool
    }

    private static let chainGateways = [
        "https://dweb.link/ipfs/",
        "https://ipfs.io/ipfs/",
        "https://gateway.pinata.cloud/ipfs/",
    ]

    private static func chainDomainMatches(_ payload: [String: Any], _ domain: String) -> Bool {
        let visitedHost = domain.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        let anchorRoot = ((payload["domain"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        if visitedHost == anchorRoot { return true }
        let signedSubs = (payload["subdomains"] as? [String]) ?? []
        return signedSubs.contains { rawSub in
            let sub = rawSub.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
            if sub.isEmpty { return false }
            if sub == visitedHost { return true }
            if sub.hasPrefix("*.") {
                let suffix = String(sub.dropFirst(2))
                if visitedHost.hasSuffix("." + suffix) && visitedHost.count > suffix.count + 1 {
                    return !String(visitedHost.dropLast(suffix.count + 1)).contains(".")
                }
            }
            return false
        }
    }

    static func parseChainHop(cid: String, bytes: Data, domain: String) -> ChainHop? {
        guard CidV1.matches(cid, content: bytes),
              let text = String(data: bytes, encoding: .utf8), !text.hasSuffix("\n"), !text.hasSuffix("\r"),
              let envelope = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
              CanonicalJson.encode(envelope) == text,
              Set(envelope.keys) == Set(["ecdsa_sig_b64", "mldsa65_sig_b64", "payload", "sig_alg"]),
              (envelope["sig_alg"] as? String) == HybridSig.certbotSigAlg,
              let payload = envelope["payload"] as? [String: Any],
              Set(payload.keys) == Set(["alg_suite", "child_pub_fp", "domain", "ep_sha3", "ep_v6_sha3", "epoch", "expires_at", "issued_at", "parent_mldsa65_pub_b64", "parent_pub_b64", "parent_pub_fp", "prev_cid", "private_ports_salted_hash", "protocol_version", "subdomains"]),
              let parentEcdsa = HybridSig.decodeKey(payload["parent_pub_b64"] as? String), parentEcdsa.count == 33,
              let parentMl = HybridSig.decodeKey(payload["parent_mldsa65_pub_b64"] as? String), parentMl.count == 1952
        else { return nil }
        let fp = ((payload["parent_pub_fp"] as? String) ?? "").lowercased()
        guard parentFingerprint(parentEcdsa) == fp else { return nil }
        let prevRaw = payload["prev_cid"] as? String
        return ChainHop(cid: cid, epoch: Int(int64(payload["epoch"])), prevCid: (prevRaw?.isEmpty == false) ? prevRaw : nil, parentFp: fp, parentEcdsa: parentEcdsa, parentMlDsa: parentMl, message: Data(CanonicalJson.encode(payload).utf8), envelope: envelope, domainOk: chainDomainMatches(payload, domain))
    }

    private static func hopSignedBy(_ hop: ChainHop, ecdsa: Data?, mldsa: Data?) -> Bool {
        HybridSig.verifyCertbotHybrid(message: hop.message, ecdsaSig: hop.envelope["ecdsa_sig_b64"] as? String, mldsaSig: hop.envelope["mldsa65_sig_b64"] as? String, sigAlg: hop.envelope["sig_alg"] as? String, ecdsaPk: ecdsa, mldsaPk: mldsa)
    }

    private static func sameParentKeys(_ hop: ChainHop, fp: String, ecdsa: Data?, mldsa: Data?) -> Bool {
        guard let ecdsa, let mldsa else { return false }
        return hop.parentFp == fp.lowercased() && hop.parentEcdsa == (Schnorr.compressed(ecdsa) ?? ecdsa) && hop.parentMlDsa == mldsa
    }

    /// Walks live.prev_cid backwards to `active.cid` (at most `maxPrevCidHops` fetched hops), verifying each
    /// fetched hop's CID, envelope, domain, hybrid signature and strictly decreasing epoch. A hop whose parent
    /// differs from the older hop it links to is a rotation and must be signed by that older parent. Returns true
    /// only when the walk reaches active.cid and the link into the cached anchor is authorized by the cached parent.
    static func walkPrevCidChain(live: ChainHop, active: AnchorCacheEntry, domain: String, port: Int = 443, fetches: inout Int) -> Bool {
        let activeEcdsa = HybridSig.decodeKey(active.parentEcdsaPk)
        let activeMl = HybridSig.decodeKey(active.parentMlDsaPk)
        var newer = live
        var seen: Set<String> = [live.cid]
        for _ in 0..<maxPrevCidHops {
            guard let prev = newer.prevCid, !seen.contains(prev) else { return false }
            if prev == active.cid {
                guard newer.epoch > active.epoch else { return false }
                if sameParentKeys(newer, fp: active.parentPubFp, ecdsa: activeEcdsa, mldsa: activeMl) {
                    return hopSignedBy(newer, ecdsa: newer.parentEcdsa, mldsa: newer.parentMlDsa)
                }
                // Rotation into the cached anchor must be signed by the cached parent.
                return hopSignedBy(newer, ecdsa: activeEcdsa, mldsa: activeMl)
            }
            seen.insert(prev)
            var bytes: Data?
            // T5 parity: accept a reply only when it matches the requested older CID (a gateway or the
            // origin well-known path may answer with the CURRENT anchor); otherwise try the next source.
            let originHost = port != 443 ? "\(domain):\(port)" : domain
            for url in chainGateways.map({ $0 + prev }) + ["https://\(originHost)/.well-known/elysiumx2-anchor"] {
                fetches += 1
                if let got = fetcher?(url) ?? fetch(url), !got.isEmpty, CidV1.matches(prev, content: got) { bytes = got; break }
            }
            guard let bytes, let older = parseChainHop(cid: prev, bytes: bytes, domain: domain), older.domainOk else { return false }
            guard older.epoch < newer.epoch, older.epoch > active.epoch else { return false }
            if sameParentKeys(newer, fp: older.parentFp, ecdsa: older.parentEcdsa, mldsa: older.parentMlDsa) {
                guard hopSignedBy(newer, ecdsa: newer.parentEcdsa, mldsa: newer.parentMlDsa) else { return false }
            } else {
                guard hopSignedBy(newer, ecdsa: older.parentEcdsa, mldsa: older.parentMlDsa) else { return false }
            }
            newer = older
        }
        return false
    }

    private static func int64(_ value: Any?) -> Int64 {
        if let number = value as? NSNumber { return number.int64Value }
        if let text = value as? String { return Int64(text) ?? 0 }
        return 0
    }

    private static func fetch(_ url: String) -> Data? {
        guard let target = URL(string: url) else { return nil }
        let semaphore = DispatchSemaphore(value: 0)
        let box = FetchBox()
        var request = URLRequest(url: target, timeoutInterval: 4)
        request.httpMethod = "GET"
        URLSession.shared.dataTask(with: request) { body, response, _ in
            if let http = response as? HTTPURLResponse, http.statusCode == 200 { box.data = body }
            semaphore.signal()
        }.resume()
        _ = semaphore.wait(timeout: .now() + 5)
        return box.data
    }
}
