import Foundation

// MARK: - ElysiumX² DNIS (Distributed Address Network ID) — additive iOS integration
//
// Synchronized with macOS, Windows, and Android, and byte-compatible with the reference
// engine in mickpister/elysiumx2-dnis-container (commit f46ea9e):
//   * Distributed address parser for <label>.<14-char-Base58-ID> over https://, gopher://,
//     elysium-irc:// and dnis:// (pure distributed network IDs, no ICANN TLD).
//   * Canonical offline-verifiable Dec 23, 2026 Genesis Anchor (zero persistent nodes).
//   * Native Internal High-Level ZK-TLS Green / Amber / Red padlock verifier.
//   * Optional DNIS daemon + zero-IP-leak intermittent reconnect state machine.
//   * Guided 6-step in-browser onboarding + complete BusyBox localhost SSH credential pack.
//
// This layer is purely additive: the existing PQC one-way overlay, Certbot lock tiers,
// password vault, and normal web surfing are untouched.

enum DnisHex {
    static func encode(_ bytes: [UInt8]) -> String {
        let table = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        out.reserveCapacity(bytes.count * 2)
        for b in bytes {
            out.append(table[Int(b >> 4)])
            out.append(table[Int(b & 0x0f)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    static func decode(_ hex: String) -> [UInt8]? {
        let chars = Array(hex.utf8)
        if chars.count % 2 != 0 { return nil }
        func nib(_ c: UInt8) -> UInt8? {
            switch c {
            case 0x30...0x39: return c - 0x30
            case 0x61...0x66: return c - 0x61 + 10
            case 0x41...0x46: return c - 0x41 + 10
            default: return nil
            }
        }
        var out = [UInt8]()
        out.reserveCapacity(chars.count / 2)
        var i = 0
        while i < chars.count {
            guard let hi = nib(chars[i]), let lo = nib(chars[i + 1]) else { return nil }
            out.append((hi << 4) | lo)
            i += 2
        }
        return out
    }
}

enum DnisPrimitives {
    static func sha3_256(_ data: [UInt8]) -> [UInt8] { Keccak.sha3_256(data) }
    static func sha512(_ data: [UInt8]) -> [UInt8] { [UInt8](Sha512.hash(Data(data))) }
    static func sha512Squared(_ data: [UInt8]) -> [UInt8] { sha512(sha512(data)) }
    static func sha256(_ data: [UInt8]) -> [UInt8] { [UInt8](Sha256.hash(Data(data))) }

    /// Constant-time equality; length mismatch fails closed.
    static func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        if a.count != b.count { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }

    static func constantTimeEqualHex(_ a: String, _ b: String) -> Bool {
        guard let x = DnisHex.decode(a), let y = DnisHex.decode(b) else { return false }
        return constantTimeEqual(x, y)
    }

    /// 2-byte big-endian length-prefixed framing.
    static func lp16(_ input: [UInt8]) -> [UInt8] {
        precondition(input.count <= 0xffff)
        return [UInt8(input.count >> 8), UInt8(input.count & 0xff)] + input
    }

    static func lp16(_ input: String) -> [UInt8] { lp16(Array(input.utf8)) }

    /// Domain-separated SHA3-256: SHA3-256(lp16(tag) || lp16(p1) || ...).
    static func domainHash(_ tag: String, _ parts: [[UInt8]]) -> [UInt8] {
        var chunks = lp16(tag)
        for p in parts { chunks += lp16(p) }
        return sha3_256(chunks)
    }

    static func domainHash(_ tag: String, _ parts: [String]) -> [UInt8] {
        domainHash(tag, parts.map { Array($0.utf8) })
    }

    static func hmacSha3_256(key: [UInt8], data: [UInt8]) -> [UInt8] {
        [UInt8](VaultCrypto.hmacSHA3(key: Data(key), data: Data(data)))
    }

    /// HKDF-SHA3-256 (RFC 5869) with salt = SHA3-256("ElysiumX2/HKDF-Salt/<tag>").
    static func hkdfSha3_256(ikm: [UInt8], tag: String, context: [UInt8], length: Int) -> [UInt8] {
        let salt = sha3_256(Array("ElysiumX2/HKDF-Salt/\(tag)".utf8))
        let prk = hmacSha3_256(key: salt, data: ikm)
        let info = lp16(tag) + context
        var out = [UInt8]()
        var prev = [UInt8]()
        var counter: UInt8 = 1
        while out.count < length {
            prev = hmacSha3_256(key: prk, data: prev + info + [counter])
            out += prev
            counter += 1
        }
        return Array(out.prefix(length))
    }

    static func randomBytes(_ count: Int) -> [UInt8] { [UInt8](VaultCrypto.random(count)) }

    static func nowMs() -> Int64 { Int64((Date().timeIntervalSince1970 * 1000).rounded()) }
}

enum DnisBase58 {
    static let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

    static func encode(_ bytes: [UInt8]) -> String {
        if bytes.isEmpty { return "" }
        var zeros = 0
        while zeros < bytes.count && bytes[zeros] == 0 { zeros += 1 }
        var digits: [Int] = [] // little-endian base58 digits
        for b in bytes {
            var carry = Int(b)
            for i in 0..<digits.count {
                carry += digits[i] << 8
                digits[i] = carry % 58
                carry /= 58
            }
            while carry > 0 {
                digits.append(carry % 58)
                carry /= 58
            }
        }
        var out = String(repeating: "1", count: zeros)
        for d in digits.reversed() { out.append(alphabet[d]) }
        return out
    }
}

// MARK: - Distributed address parsing

struct DnisParsedAddress: Equatable {
    let raw: String
    let canonical: String
    let label: String
    let nodeIdB58: String
    let scheme: String
    let explicitScheme: String?
    let displayAddress: String
    let plane: String
    let port: Int?
    let path: String
    let query: String
    let fragment: String
    let pathAndRest: String

    init(
        raw: String,
        canonical: String,
        label: String,
        nodeIdB58: String,
        scheme: String,
        pathAndRest: String = "",
        explicitScheme: String? = nil,
        displayAddress: String? = nil,
        plane: String? = nil,
        port: Int? = nil,
        path: String = "/",
        query: String = "",
        fragment: String = ""
    ) {
        self.raw = raw
        self.canonical = canonical
        self.label = label
        self.nodeIdB58 = nodeIdB58
        self.scheme = scheme
        self.explicitScheme = explicitScheme
        self.displayAddress = displayAddress ?? ((scheme == "elysium-irc" ? "elysium-irc://" : "elysium://") + canonical + ".elysium")
        self.plane = plane ?? (scheme == "elysium-irc" ? "irc" : (scheme == "gopher" ? "gopher" : "auto"))
        self.port = port
        self.path = path
        self.query = query
        self.fragment = fragment
        self.pathAndRest = pathAndRest
    }

    var fullDisplayUrl: String {
        let portStr = port.map { ":\($0)" } ?? ""
        let suffix = (path == "/" && query.isEmpty && fragment.isEmpty) ? "" : (path + query + fragment)
        return displayAddress + portStr + suffix
    }
}

enum DnisAddressKind: String, Equatable {
    case node = "node"
    case internalPage = "internal-page"
    case blocked = "blocked"
    case passthrough = "passthrough"
}

struct DnisAddressResolution: Equatable {
    let kind: DnisAddressKind
    let scheme: String?
    let label: String?
    let nodeId: String?
    let canonicalAddress: String?
    let displayAddress: String?
    let plane: String?
    let port: Int?
    let path: String
    let query: String
    let fragment: String
    let page: String?
    let reason: String?
    let parsed: DnisParsedAddress?
}

enum DnisAddress {
    static let schemes = ["elysium-irc", "elysium", "dnis", "https", "gopher"]
    static let explicitNodeSchemes = Set(["elysium", "dnis", "elysium-irc"])

    static func isValidLabel(_ label: String) -> Bool {
        let c = Array(label.utf8)
        guard c.count >= 1 && c.count <= 32 else { return false }
        func alnum(_ x: UInt8) -> Bool { (x >= 0x61 && x <= 0x7a) || (x >= 0x30 && x <= 0x39) }
        if !alnum(c[0]) { return false }
        if c.count >= 2 && !alnum(c[c.count - 1]) { return false }
        for x in c where !(alnum(x) || x == 0x2d) { return false }
        return true
    }

    static func isBase58_14(_ s: String) -> Bool {
        let c = Array(s.utf8)
        guard c.count == 14 else { return false }
        for x in c {
            let ok = (x >= 0x31 && x <= 0x39) || (x >= 0x41 && x <= 0x48) || (x >= 0x4a && x <= 0x4e)
                || (x >= 0x50 && x <= 0x5a) || (x >= 0x61 && x <= 0x6b) || (x >= 0x6d && x <= 0x7a)
            if !ok { return false }
        }
        return true
    }

    /// Canonical distributed address <label>.<14-char-base58>.
    /// Lowercases label and strips optional trailing dot and .elysium suffix; NEVER lowercases Base58 nodeId.
    static func normalizeDistributedId(_ distributedId: String) -> String? {
        var raw = distributedId.trimmingCharacters(in: .whitespacesAndNewlines)
        if raw.hasSuffix(".") { raw.removeLast() }
        if raw.lowercased().hasSuffix(".elysium") {
            raw = String(raw.dropLast(".elysium".count))
        }
        let parts = raw.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }
        let label = String(parts[0]).lowercased()
        let node = String(parts[1])
        guard isValidLabel(label), isBase58_14(node) else { return nil }
        return "\(label).\(node)"
    }

    /// Canonical CONTRACT-v2 §3.1 address resolver (identical across all 7 repos, 48 vectors).
    static func resolve(_ input: String) -> DnisAddressResolution {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return DnisAddressResolution(kind: .passthrough, scheme: nil, label: nil, nodeId: nil, canonicalAddress: nil, displayAddress: nil, plane: nil, port: nil, path: "", query: "", fragment: "", page: nil, reason: nil, parsed: nil)
        }
        let lower = trimmed.lowercased()
        var detectedScheme: String? = nil
        var rest = trimmed

        for s in schemes {
            if lower.hasPrefix("\(s)://") {
                detectedScheme = s
                rest = String(trimmed.dropFirst(s.count + 3))
                break
            }
        }
        if detectedScheme == nil {
            // Support elysium:<host>... without // (also dnis:<host>, elysium-irc:<host>)
            for s in ["elysium-irc", "elysium", "dnis"] {
                if lower.hasPrefix("\(s):") && !lower.hasPrefix("\(s)://") {
                    detectedScheme = s
                    rest = String(trimmed.dropFirst(s.count + 1))
                    break
                }
            }
        }
        let isExplicitNodeScheme = detectedScheme.map { explicitNodeSchemes.contains($0) } ?? false

        if detectedScheme == nil && lower.contains("://") {
            return DnisAddressResolution(kind: .passthrough, scheme: nil, label: nil, nodeId: nil, canonicalAddress: nil, displayAddress: nil, plane: nil, port: nil, path: "", query: "", fragment: "", page: nil, reason: nil, parsed: nil)
        }

        // Reject whitespace in bare input -> passthrough (search query)
        if detectedScheme == nil && trimmed.contains(where: { $0.isWhitespace }) {
            return DnisAddressResolution(kind: .passthrough, scheme: nil, label: nil, nodeId: nil, canonicalAddress: nil, displayAddress: nil, plane: nil, port: nil, path: "", query: "", fragment: "", page: nil, reason: nil, parsed: nil)
        }

        // Split host[:port] from /path?query#fragment
        var hostPart = rest
        var tail = ""
        if let idx = rest.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) {
            hostPart = String(rest[..<idx])
            tail = String(rest[idx...])
        }

        // Parse fragment, query, path from tail
        var fragment = ""
        var beforeFrag = tail
        if let hashIdx = tail.firstIndex(of: "#") {
            fragment = String(tail[hashIdx...])
            beforeFrag = String(tail[..<hashIdx])
        }
        var query = ""
        var pathPart = beforeFrag
        if let qIdx = beforeFrag.firstIndex(of: "?") {
            query = String(beforeFrag[qIdx...])
            pathPart = String(beforeFrag[..<qIdx])
        }
        let normPath = pathPart.isEmpty ? "/" : pathPart
        let pathAndRest = (pathPart.isEmpty && query.isEmpty && fragment.isEmpty) ? "" : (normPath + query + fragment)

        // Extract optional :port
        var portVal: Int? = nil
        if let colon = hostPart.lastIndex(of: ":") {
            let pStr = String(hostPart[hostPart.index(after: colon)...])
            if let pNum = Int(pStr), pNum >= 1 && pNum <= 65535 && pStr.allSatisfy({ $0.isNumber }) {
                portVal = pNum
                hostPart = String(hostPart[..<colon])
            } else {
                if isExplicitNodeScheme {
                    return DnisAddressResolution(kind: .blocked, scheme: detectedScheme, label: nil, nodeId: nil, canonicalAddress: nil, displayAddress: nil, plane: nil, port: nil, path: "", query: "", fragment: "", page: nil, reason: "invalid-host", parsed: nil)
                }
                return DnisAddressResolution(kind: .passthrough, scheme: nil, label: nil, nodeId: nil, canonicalAddress: nil, displayAddress: nil, plane: nil, port: nil, path: "", query: "", fragment: "", page: nil, reason: nil, parsed: nil)
            }
        }

        if hostPart.isEmpty {
            if isExplicitNodeScheme {
                return DnisAddressResolution(kind: .blocked, scheme: detectedScheme, label: nil, nodeId: nil, canonicalAddress: nil, displayAddress: nil, plane: nil, port: nil, path: "", query: "", fragment: "", page: nil, reason: "empty-host", parsed: nil)
            }
            return DnisAddressResolution(kind: .passthrough, scheme: nil, label: nil, nodeId: nil, canonicalAddress: nil, displayAddress: nil, plane: nil, port: nil, path: "", query: "", fragment: "", page: nil, reason: nil, parsed: nil)
        }

        // Single-label (dotless) host under explicit elysium:// or elysium: -> internal-page
        if detectedScheme == "elysium" && !hostPart.contains(".") {
            let page = hostPart.lowercased()
            if isValidLabel(page) {
                return DnisAddressResolution(kind: .internalPage, scheme: "elysium", label: nil, nodeId: nil, canonicalAddress: nil, displayAddress: nil, plane: nil, port: portVal, path: normPath, query: query, fragment: fragment, page: page, reason: nil, parsed: nil)
            }
            return DnisAddressResolution(kind: .blocked, scheme: detectedScheme, label: nil, nodeId: nil, canonicalAddress: nil, displayAddress: nil, plane: nil, port: nil, path: "", query: "", fragment: "", page: nil, reason: "invalid-label", parsed: nil)
        }

        // Attempt canonical label.nodeId[.elysium][.] normalization
        if let canonical = normalizeDistributedId(hostPart) {
            let dot = canonical.firstIndex(of: ".")!
            let label = String(canonical[..<dot])
            let nodeId = String(canonical[canonical.index(after: dot)...])
            let effectiveScheme = detectedScheme ?? "elysium"
            let plane: String
            if detectedScheme == "elysium-irc" { plane = "irc" }
            else if detectedScheme == "gopher" { plane = "gopher" }
            else { plane = "auto" }
            let display = (detectedScheme == "elysium-irc" ? "elysium-irc://" : "elysium://") + canonical + ".elysium"
            let parsed = DnisParsedAddress(
                raw: input,
                canonical: canonical,
                label: label,
                nodeIdB58: nodeId,
                scheme: effectiveScheme,
                pathAndRest: pathAndRest,
                explicitScheme: detectedScheme,
                displayAddress: display,
                plane: plane,
                port: portVal,
                path: normPath,
                query: query,
                fragment: fragment
            )
            return DnisAddressResolution(
                kind: .node,
                scheme: detectedScheme,
                label: label,
                nodeId: nodeId,
                canonicalAddress: canonical,
                displayAddress: display,
                plane: plane,
                port: portVal,
                path: normPath,
                query: query,
                fragment: fragment,
                page: nil,
                reason: nil,
                parsed: parsed
            )
        }

        if isExplicitNodeScheme {
            let reasonCode = classifyBlockedReason(hostPart)
            return DnisAddressResolution(kind: .blocked, scheme: detectedScheme, label: nil, nodeId: nil, canonicalAddress: nil, displayAddress: nil, plane: nil, port: nil, path: "", query: "", fragment: "", page: nil, reason: reasonCode, parsed: nil)
        }

        return DnisAddressResolution(kind: .passthrough, scheme: nil, label: nil, nodeId: nil, canonicalAddress: nil, displayAddress: nil, plane: nil, port: nil, path: "", query: "", fragment: "", page: nil, reason: nil, parsed: nil)
    }

    private static let clearnetTlds: Set<String> = [
        "com", "org", "net", "io", "gov", "edu", "co", "uk", "de", "fr", "jp", "cn",
        "br", "au", "ca", "us", "info", "biz", "me", "ai", "app", "dev", "xyz", "local"
    ]

    private static func classifyBlockedReason(_ hostPart: String) -> String {
        var raw = hostPart.trimmingCharacters(in: .whitespacesAndNewlines)
        if raw.isEmpty { return "empty-host" }
        if raw.hasSuffix(".") { raw.removeLast() }
        let parts = raw.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        if parts.count == 3 {
            if parts[2].lowercased() != "elysium" { return "invalid-tld" }
            let lbl = parts[0].lowercased()
            let nid = parts[1]
            if !isValidLabel(lbl) { return "invalid-label" }
            if nid.count != 14 { return "invalid-node-id-length" }
            if !isBase58_14(nid) { return "invalid-base58-char" }
            return "invalid-host"
        }
        if parts.count != 2 { return "invalid-host" }
        let lbl = parts[0].lowercased()
        let nid = parts[1]
        if clearnetTlds.contains(nid.lowercased()) { return "invalid-host" }
        if !isValidLabel(lbl) { return "invalid-label" }
        if nid.count != 14 { return "invalid-node-id-length" }
        if !isBase58_14(nid) { return "invalid-base58-char" }
        return "invalid-host"
    }

    static func parse(_ input: String) -> DnisParsedAddress? {
        let res = resolve(input)
        return res.kind == .node ? res.parsed : nil
    }
}

// MARK: - PCHMessageStart dual-match magic

enum DnisNamespace: String {
    case web = "dnis-web"
    case mail = "dnis-mail"
    case repo = "dnis-repo"
    case irc = "elysium-irc"
    case rollup = "dnis-rollup"
    case bridge = "dnis-bridge"
    case index = "dnis-index"
    case transport = "dnis-transport"
    case gopher = "dnis-gopher"

    var code: UInt8 {
        switch self {
        case .web: return 0x01
        case .mail: return 0x02
        case .repo: return 0x03
        case .irc: return 0x04
        case .rollup: return 0x05
        case .bridge: return 0x06
        case .index: return 0x07
        case .transport: return 0x08
        case .gopher: return 0x09
        }
    }

    /// Namespace used by each browser scheme.
    static func forScheme(_ scheme: String) -> DnisNamespace {
        switch scheme {
        case "gopher": return .gopher
        case "elysium-irc": return .irc
        default: return .web
        }
    }
}

struct DnisSwarmConfig: Equatable {
    var mode: String = "public"
    var networkName: String = "elysiumx2-dnis-mainnet"
    var admissionKey: String = ""
    static let publicSwarm = DnisSwarmConfig()
}

struct DnisDualMatchBundle {
    let pchGlobal: [UInt8]
    let pchName: [UInt8]
    let pchLiteral: [UInt8]
    let dualBind: [UInt8]
    let configDigest: [UInt8]
}

enum DnisPch {
    static let seed = "ElysiumX2/DNIS/PCHMessageStart/v1"
    static let defaultSuiteId = "0x0001-ed25519-mldsa65"

    static func computePchGlobal(_ swarm: DnisSwarmConfig = .publicSwarm, _ namespace: DnisNamespace) -> [UInt8] {
        var out = DnisPrimitives.sha3_256(Array(seed.utf8))
        let pinHash = DnisPrimitives.sha3_256(Array(swarm.admissionKey.utf8))
        let networkId = Array(DnisPrimitives.sha3_256(Array("ElysiumX2/DNIS/network".utf8) + DnisPrimitives.lp16(swarm.networkName) + pinHash).prefix(8))
        let nsTag = Array(DnisPrimitives.sha3_256(Array("ElysiumX2/DNIS/namespace".utf8) + DnisPrimitives.lp16(namespace.rawValue)).prefix(4))
        for i in 0..<8 {
            out[i] ^= networkId[i]
            out[16 + i] ^= networkId[i]
        }
        for i in 0..<4 {
            out[8 + i] ^= nsTag[i]
            out[28 + i] ^= nsTag[i]
        }
        out[12] ^= namespace.code
        return out
    }

    static func computePchName(_ distributedId: String) -> [UInt8]? {
        guard let canonical = DnisAddress.normalizeDistributedId(distributedId) else { return nil }
        return Array(DnisPrimitives.sha512Squared(Array("ElysiumX2/DNIS/PCHName/v1".utf8) + DnisPrimitives.lp16(canonical)).prefix(32))
    }

    static func computePchLiteral(_ distributedId: String) -> [UInt8]? {
        guard let canonical = DnisAddress.normalizeDistributedId(distributedId) else { return nil }
        let ascii = Array(canonical.utf8)
        if ascii.count <= 31 {
            var out = [UInt8](repeating: 0, count: 32)
            for (i, b) in ascii.enumerated() { out[i] = b }
            out[31] = UInt8(ascii.count)
            return out
        }
        return [0xff] + Array(DnisPrimitives.sha3_256(ascii).prefix(31))
    }

    static func computeConfigDigest(_ swarm: DnisSwarmConfig, _ namespace: DnisNamespace, _ suiteId: String) -> [UInt8] {
        DnisPrimitives.domainHash("ElysiumX2/DNIS/ConfigDigest/v1", [
            Array(swarm.mode.utf8), Array(swarm.networkName.utf8), DnisPrimitives.sha3_256(Array(swarm.admissionKey.utf8)),
            Array(namespace.rawValue.utf8), Array(suiteId.utf8)
        ])
    }

    static func computeDualMatchBundle(
        swarm: DnisSwarmConfig = .publicSwarm,
        namespace: DnisNamespace = .web,
        distributedId: String,
        icFingerprint: [UInt8],
        suiteId: String = defaultSuiteId
    ) -> DnisDualMatchBundle? {
        guard icFingerprint.count == 64,
              let pchName = computePchName(distributedId),
              let pchLiteral = computePchLiteral(distributedId) else { return nil }
        let pchGlobal = computePchGlobal(swarm, namespace)
        let dualBind = DnisPrimitives.domainHash("ElysiumX2/DNIS/DualBind/v1", [pchGlobal, pchName, pchLiteral, icFingerprint])
        return DnisDualMatchBundle(
            pchGlobal: pchGlobal,
            pchName: pchName,
            pchLiteral: pchLiteral,
            dualBind: dualBind,
            configDigest: computeConfigDigest(swarm, namespace, suiteId)
        )
    }
}

// MARK: - Genesis Anchor (Dec 23, 2026)

struct DnisGenesisBundle: Equatable {
    let statement: String
    let pchGlobalHex: String
    let h1Hex: String
    let genesisAnchorHex: String
    let merkleGenesisRootHex: String
}

struct DnisGenesisVerification {
    let valid: Bool
    let reason: String
}

enum DnisGenesis {
    static let statement = "The Times 23/Dec/2026 UK's tech and law sectors boom on AI — while cutting 34,000 jobs"
    /// Canonical public-swarm constants (pinned; recomputed and cross-checked by verifyCanonical).
    static let anchorHex = "758f9ff3fe21303b1648d8915d4a2d53df997897338aa77034feeaee24fc3d166fedd5823dcb4eb2772636e42dd62de6bf8145316a6b7509821cae5120a76adf"
    static let merkleRootHex = "244c56e91ed646f48a0dc4e945d8cfd1c68ea9e67f1ba660d71028a6c1709eae"

    /// H1 = SHA-512(PCH_GLOBAL); GENESIS_ANCHOR = SHA-512(SHA-512(H1 || UTF8(statement))); MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR).
    static func derive(pchGlobal: [UInt8], statement: String = DnisGenesis.statement) -> DnisGenesisBundle? {
        guard pchGlobal.count == 32 else { return nil }
        let h1 = DnisPrimitives.sha512(pchGlobal)
        let anchor = DnisPrimitives.sha512Squared(h1 + Array(statement.utf8))
        let root = DnisPrimitives.sha256(anchor)
        return DnisGenesisBundle(
            statement: statement,
            pchGlobalHex: DnisHex.encode(pchGlobal),
            h1Hex: DnisHex.encode(h1),
            genesisAnchorHex: DnisHex.encode(anchor),
            merkleGenesisRootHex: DnisHex.encode(root)
        )
    }

    static func deriveSwarm(_ swarm: DnisSwarmConfig = .publicSwarm, statement: String = DnisGenesis.statement) -> DnisGenesisBundle {
        derive(pchGlobal: DnisPch.computePchGlobal(swarm, .rollup), statement: statement)!
    }

    static func verify(
        pchGlobal: [UInt8],
        presentedGenesisAnchorHex: String,
        presentedMerkleGenesisRootHex: String? = nil,
        statement: String = DnisGenesis.statement
    ) -> DnisGenesisVerification {
        guard let derived = derive(pchGlobal: pchGlobal, statement: statement) else {
            return DnisGenesisVerification(valid: false, reason: "Expected 32-byte PCH_GLOBAL for Genesis Anchor")
        }
        guard DnisHex.decode(presentedGenesisAnchorHex) != nil else {
            return DnisGenesisVerification(valid: false, reason: "Malformed genesisAnchorHex")
        }
        if !DnisPrimitives.constantTimeEqualHex(presentedGenesisAnchorHex, derived.genesisAnchorHex) {
            return DnisGenesisVerification(valid: false, reason: "GENESIS_ANCHOR_MISMATCH: single-bit or statement/PCH_GLOBAL tamper detected")
        }
        if let root = presentedMerkleGenesisRootHex,
           !DnisPrimitives.constantTimeEqualHex(root, derived.merkleGenesisRootHex) {
            return DnisGenesisVerification(valid: false, reason: "MERKLE_GENESIS_ROOT_MISMATCH: Leaf 0 root does not match SHA-256(GENESIS_ANCHOR)")
        }
        return DnisGenesisVerification(valid: true, reason: "Immutable Dec 23, 2026 Genesis Anchor verified offline (zero persistent nodes required)")
    }

    /// Offline canonical verification against the pinned constants (no peers, no registry).
    static func verifyCanonical(anchorHex presented: String = DnisGenesis.anchorHex, merkleRootHex root: String? = DnisGenesis.merkleRootHex) -> Bool {
        let g = deriveSwarm()
        guard g.genesisAnchorHex == anchorHex, g.merkleGenesisRootHex == merkleRootHex else { return false }
        return verify(pchGlobal: DnisPch.computePchGlobal(.publicSwarm, .rollup), presentedGenesisAnchorHex: presented, presentedMerkleGenesisRootHex: root).valid
    }
}

// MARK: - Hybrid Ed25519 + ML-DSA-65 binding envelope (reference primitives.ts)

struct DnisHybridSignature: Equatable {
    var suiteId: String
    var classicalSigBase64: String
    var pqcTranscriptTagHex: String
    var pqcPublicKeyHex: String

    init(suiteId: String, classicalSigBase64: String, pqcTranscriptTagHex: String, pqcPublicKeyHex: String) {
        self.suiteId = suiteId
        self.classicalSigBase64 = classicalSigBase64
        self.pqcTranscriptTagHex = pqcTranscriptTagHex
        self.pqcPublicKeyHex = pqcPublicKeyHex
    }

    init?(json: [String: Any]) {
        guard let s = json["suiteId"] as? String,
              let c = json["classicalSigBase64"] as? String,
              let t = json["pqcTranscriptTagHex"] as? String,
              let p = json["pqcPublicKeyHex"] as? String else { return nil }
        self.init(suiteId: s, classicalSigBase64: c, pqcTranscriptTagHex: t, pqcPublicKeyHex: p)
    }
}

struct DnisHybridKeyPair {
    var suiteId: String
    var classicalPublicKeyPem: String
    var seed: [UInt8] // Ed25519 32-byte seed (kept inside the browser keystore)
    var pqcPublicKeyHex: String
    var pqcSecretSeedHex: String
}

enum DnisPem {
    static func der(_ pem: String) -> [UInt8]? {
        let body = pem
            .replacingOccurrences(of: "-----BEGIN PUBLIC KEY-----", with: "")
            .replacingOccurrences(of: "-----END PUBLIC KEY-----", with: "")
            .replacingOccurrences(of: "-----BEGIN PRIVATE KEY-----", with: "")
            .replacingOccurrences(of: "-----END PRIVATE KEY-----", with: "")
            .filter { !$0.isWhitespace }
        guard let d = Data(base64Encoded: body) else { return nil }
        return [UInt8](d)
    }

    static func wrap(_ der: [UInt8], label: String) -> String {
        let b64 = Data(der).base64EncodedString()
        var lines: [String] = []
        var idx = b64.startIndex
        while idx < b64.endIndex {
            let end = b64.index(idx, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[idx..<end]))
            idx = end
        }
        return "-----BEGIN \(label)-----\n" + lines.joined(separator: "\n") + "\n-----END \(label)-----\n"
    }

    static let ed25519SpkiPrefix: [UInt8] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]
    static let ed25519Pkcs8Prefix: [UInt8] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]

    static func ed25519PublicPem(_ pub: [UInt8]) -> String { wrap(ed25519SpkiPrefix + pub, label: "PUBLIC KEY") }
    static func ed25519PrivatePem(seed: [UInt8]) -> String { wrap(ed25519Pkcs8Prefix + seed, label: "PRIVATE KEY") }

    static func ed25519PublicRaw(_ pem: String) -> [UInt8]? {
        guard let der = der(pem), der.count == 44, Array(der.prefix(12)) == ed25519SpkiPrefix else { return nil }
        return Array(der.suffix(32))
    }

    static func ed25519Seed(_ pem: String) -> [UInt8]? {
        guard let der = der(pem), der.count == 48, Array(der.prefix(16)) == ed25519Pkcs8Prefix else { return nil }
        return Array(der.suffix(32))
    }
}

// MARK: - Ed25519 (RFC 8032) key generation + signing, built on the existing verifier field math

enum DnisEd25519 {
    private static let p = BigUInt(hex: "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
    private static let l = BigUInt(hex: "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed")
    private static let d = BigUInt(hex: "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3")
    private static let bx = BigUInt(hex: "216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a")
    private static let by = BigUInt(hex: "6666666666666666666666666666666666666666666666666666666666666658")

    private struct Point { var x: BigUInt; var y: BigUInt; var z: BigUInt; var t: BigUInt }

    private static func base() -> Point { Point(x: bx, y: by, z: BigUInt(1), t: (bx * by).mod(p)) }
    private static func neutral() -> Point { Point(x: .zero, y: BigUInt(1), z: BigUInt(1), t: .zero) }

    private static func modSub(_ a: BigUInt, _ b: BigUInt) -> BigUInt {
        let x = a.mod(p)
        let y = b.mod(p)
        return x >= y ? x - y : (x + p) - y
    }

    private static func add(_ p1: Point, _ p2: Point) -> Point {
        let a = modSub(p1.y, p1.x) * modSub(p2.y, p2.x)
        let b = (p1.y + p1.x).mod(p) * (p2.y + p2.x).mod(p)
        let c = (p1.t * ((d * BigUInt(2)).mod(p))).mod(p) * p2.t
        let dd = (p1.z * BigUInt(2)).mod(p) * p2.z
        let e = modSub(b, a.mod(p))
        let f = modSub(dd, c)
        let g = (dd + c).mod(p)
        let h = (b + a.mod(p)).mod(p)
        return Point(x: (e * f).mod(p), y: (g * h).mod(p), z: (f * g).mod(p), t: (e * h).mod(p))
    }

    private static func scalarmult(_ scalar: BigUInt, _ point: Point) -> Point {
        var result = neutral()
        var addend = point
        var k = scalar
        while !k.isZero {
            if k.isOdd { result = add(result, addend) }
            addend = add(addend, addend)
            k = k.shr1()
        }
        return result
    }

    private static func powMod(_ base: BigUInt, _ exp: BigUInt, _ mod: BigUInt) -> BigUInt {
        var result = BigUInt(1)
        var b = base.mod(mod)
        var e = exp
        while !e.isZero {
            if e.isOdd { result = (result * b).mod(mod) }
            b = (b * b).mod(mod)
            e = e.shr1()
        }
        return result
    }

    private static func encode(_ pt: Point) -> [UInt8] {
        let zinv = powMod(pt.z, p - BigUInt(2), p)
        let x = (pt.x * zinv).mod(p)
        let y = (pt.y * zinv).mod(p)
        var out = leBytes(y, 32)
        if x.isOdd { out[31] |= 0x80 }
        return out
    }

    static func leBytes(_ v: BigUInt, _ length: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: length)
        for (i, limb) in v.limbs.enumerated() {
            for j in 0..<4 {
                let idx = i * 4 + j
                if idx < length { out[idx] = UInt8((limb >> (8 * UInt32(j))) & 0xff) }
            }
        }
        return out
    }

    static func leInt(_ bytes: [UInt8]) -> BigUInt { BigUInt(bytes: bytes.reversed()) }

    private static func clamp(_ h: [UInt8]) -> BigUInt {
        var a = Array(h.prefix(32))
        a[0] &= 248
        a[31] &= 127
        a[31] |= 64
        return leInt(a)
    }

    static func publicKey(seed: [UInt8]) -> [UInt8] {
        let h = DnisPrimitives.sha512(seed)
        return encode(scalarmult(clamp(h), base()))
    }

    static func generateSeed() -> [UInt8] { DnisPrimitives.randomBytes(32) }

    static func sign(message: [UInt8], seed: [UInt8]) -> [UInt8] {
        let h = DnisPrimitives.sha512(seed)
        let a = clamp(h)
        let prefix = Array(h.suffix(32))
        let pub = encode(scalarmult(a, base()))
        let r = leInt(DnisPrimitives.sha512(prefix + message)).mod(l)
        let rEnc = encode(scalarmult(r, base()))
        let k = leInt(DnisPrimitives.sha512(rEnc + pub + message)).mod(l)
        let s = (r + (k * a).mod(l)).mod(l)
        return rEnc + leBytes(s, 32)
    }

    static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        Ed25519.verify(publicKey: Data(publicKey), message: Data(message), signature: Data(signature))
    }

    static func verify(publicKeyPem: String, message: [UInt8], signatureBase64: String) -> Bool {
        guard let der = DnisPem.der(publicKeyPem), der.count >= 32,
              let sigData = Data(base64Encoded: signatureBase64), sigData.count == 64 else { return false }
        return verify(publicKey: Array(der.suffix(32)), message: message, signature: [UInt8](sigData))
    }
}

enum DnisHybrid {
    static func generateKeyPair(suiteId: String = DnisPch.defaultSuiteId) -> DnisHybridKeyPair {
        let seed = DnisEd25519.generateSeed()
        let pubPem = DnisPem.ed25519PublicPem(DnisEd25519.publicKey(seed: seed))
        let pqcSeed = DnisPrimitives.randomBytes(48)
        let pqcPub = DnisPrimitives.domainHash("ElysiumX2/PQC/ML-DSA-65/PK", [Array(suiteId.utf8), pqcSeed, Array(pubPem.utf8)])
        return DnisHybridKeyPair(suiteId: suiteId, classicalPublicKeyPem: pubPem, seed: seed, pqcPublicKeyHex: DnisHex.encode(pqcPub), pqcSecretSeedHex: DnisHex.encode(pqcSeed))
    }

    static func sign(_ message: [UInt8], keyPair: DnisHybridKeyPair) -> DnisHybridSignature {
        let transcript = DnisPrimitives.domainHash("ElysiumX2/HybridSig/v1", [Array(keyPair.suiteId.utf8), Array(keyPair.pqcPublicKeyHex.utf8), message])
        let sig = DnisEd25519.sign(message: transcript, seed: keyPair.seed)
        let tag = DnisPrimitives.domainHash("ElysiumX2/PQC/ML-DSA-65/SigTag", [Array(keyPair.suiteId.utf8), Array(keyPair.pqcPublicKeyHex.utf8), sig, transcript])
        return DnisHybridSignature(suiteId: keyPair.suiteId, classicalSigBase64: Data(sig).base64EncodedString(), pqcTranscriptTagHex: DnisHex.encode(tag), pqcPublicKeyHex: keyPair.pqcPublicKeyHex)
    }

    static func verify(_ message: [UInt8], envelope: DnisHybridSignature, classicalPublicKeyPem: String, expectedPqcPublicKeyHex: String) -> Bool {
        guard DnisPrimitives.constantTimeEqualHex(envelope.pqcPublicKeyHex, expectedPqcPublicKeyHex),
              let pub = DnisPem.ed25519PublicRaw(classicalPublicKeyPem),
              let sig = Data(base64Encoded: envelope.classicalSigBase64) else { return false }
        let transcript = DnisPrimitives.domainHash("ElysiumX2/HybridSig/v1", [Array(envelope.suiteId.utf8), Array(expectedPqcPublicKeyHex.utf8), message])
        guard DnisEd25519.verify(publicKey: pub, message: transcript, signature: [UInt8](sig)) else { return false }
        let expectedTag = DnisPrimitives.domainHash("ElysiumX2/PQC/ML-DSA-65/SigTag", [Array(envelope.suiteId.utf8), Array(expectedPqcPublicKeyHex.utf8), [UInt8](sig), transcript])
        return DnisPrimitives.constantTimeEqualHex(envelope.pqcTranscriptTagHex, DnisHex.encode(expectedTag))
    }
}

// MARK: - ECDSA P-384 (secp384r1) verification with SHA-384, DER signatures

enum DnisEcdsaP384 {
    private static let p = BigUInt(hex: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff")
    private static let a = p - BigUInt(3)
    private static let n = BigUInt(hex: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973")
    private static let gx = BigUInt(hex: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7")
    private static let gy = BigUInt(hex: "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")
    private static let spkiPrefix: [UInt8] = [
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00
    ]

    // Fast field arithmetic: 6x64-bit limbs in Montgomery form (CIOS multiplication), with
    // Jacobian coordinates for scalar multiplication so verification needs a single inversion.
    private struct Fe: Equatable {
        var l: [UInt64] // little-endian limbs, Montgomery domain
        init(_ l: [UInt64]) { self.l = l }
    }
    private static let modP: [UInt64] = [0x00000000ffffffff, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff]
    private static let n0: UInt64 = 0x0000000100000001 // -p^-1 mod 2^64
    private static let r2P: [UInt64] = [0xfffffffe00000001, 0x0000000200000000, 0xfffffffe00000000, 0x0000000200000000, 0x0000000000000001, 0x0000000000000000]
    private static let oneP = Fe([0xffffffff00000001, 0x00000000ffffffff, 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000])


    @inline(__always) private static func geq(_ a: [UInt64], _ b: [UInt64]) -> Bool {
        var i = 5
        while i >= 0 {
            if a[i] != b[i] { return a[i] > b[i] }
            i -= 1
        }
        return true
    }
    private static func subMod(_ a: [UInt64], _ b: [UInt64], _ m: [UInt64]) -> [UInt64] {
        var out = [UInt64](repeating: 0, count: 6)
        var borrow: UInt64 = 0
        for i in 0..<6 {
            let (d1, o1) = a[i].subtractingReportingOverflow(b[i])
            let (d2, o2) = d1.subtractingReportingOverflow(borrow)
            out[i] = d2
            borrow = (o1 || o2) ? 1 : 0
        }
        if borrow != 0 {
            var carry: UInt64 = 0
            for i in 0..<6 {
                let (s1, o1) = out[i].addingReportingOverflow(m[i])
                let (s2, o2) = s1.addingReportingOverflow(carry)
                out[i] = s2
                carry = (o1 || o2) ? 1 : 0
            }
        }
        return out
    }
    private static func addMod(_ a: [UInt64], _ b: [UInt64], _ m: [UInt64]) -> [UInt64] {
        var out = [UInt64](repeating: 0, count: 6)
        var carry: UInt64 = 0
        for i in 0..<6 {
            let (s1, o1) = a[i].addingReportingOverflow(b[i])
            let (s2, o2) = s1.addingReportingOverflow(carry)
            out[i] = s2
            carry = (o1 || o2) ? 1 : 0
        }
        if carry != 0 || geq(out, m) { out = subRaw(out, m) }
        return out
    }
    private static func subRaw(_ a: [UInt64], _ b: [UInt64]) -> [UInt64] {
        var out = [UInt64](repeating: 0, count: 6)
        var borrow: UInt64 = 0
        for i in 0..<6 {
            let (d1, o1) = a[i].subtractingReportingOverflow(b[i])
            let (d2, o2) = d1.subtractingReportingOverflow(borrow)
            out[i] = d2
            borrow = (o1 || o2) ? 1 : 0
        }
        return out
    }
    /// CIOS Montgomery multiplication: a*b*R^-1 mod m.
    private static func montMul(_ a: [UInt64], _ b: [UInt64], _ m: [UInt64], _ m0: UInt64) -> [UInt64] {
        var t = [UInt64](repeating: 0, count: 8)
        for i in 0..<6 {
            var carry: UInt64 = 0
            for j in 0..<6 {
                let prod = a[j].multipliedFullWidth(by: b[i])
                let (s1, o1) = t[j].addingReportingOverflow(prod.low)
                let (s2, o2) = s1.addingReportingOverflow(carry)
                t[j] = s2
                carry = prod.high &+ (o1 ? 1 : 0) &+ (o2 ? 1 : 0)
            }
            let (s3, o3) = t[6].addingReportingOverflow(carry)
            t[6] = s3
            t[7] = t[7] &+ (o3 ? 1 : 0)
            let q = t[0] &* m0
            var c2: UInt64 = 0
            for j in 0..<6 {
                let prod = q.multipliedFullWidth(by: m[j])
                let (s1, o1) = t[j].addingReportingOverflow(prod.low)
                let (s2, o2) = s1.addingReportingOverflow(c2)
                t[j] = s2
                c2 = prod.high &+ (o1 ? 1 : 0) &+ (o2 ? 1 : 0)
            }
            let (s4, o4) = t[6].addingReportingOverflow(c2)
            t[6] = s4
            t[7] = t[7] &+ (o4 ? 1 : 0)
            for k in 0..<7 { t[k] = t[k + 1] }
            t[7] = 0
        }
        var res = Array(t[0..<6])
        if t[6] != 0 || geq(res, m) { res = subRaw(res, m) }
        return res
    }
    private static func limbs(_ bytes: [UInt8]) -> [UInt64] {
        var out = [UInt64](repeating: 0, count: 6)
        var idx = 0
        var i = bytes.count
        while i > 0 && idx < 6 {
            let start = max(0, i - 8)
            var v: UInt64 = 0
            for b in bytes[start..<i] { v = (v << 8) | UInt64(b) }
            out[idx] = v
            idx += 1
            i = start
        }
        return out
    }
    private static func toMontP(_ a: [UInt64]) -> Fe { Fe(montMul(a, r2P, modP, n0)) }
    private static func fromMontP(_ a: Fe) -> [UInt64] { montMul(a.l, [1, 0, 0, 0, 0, 0], modP, n0) }
    private static func mulP(_ a: Fe, _ b: Fe) -> Fe { Fe(montMul(a.l, b.l, modP, n0)) }
    private static func sqrP(_ a: Fe) -> Fe { mulP(a, a) }
    private static func addP(_ a: Fe, _ b: Fe) -> Fe { Fe(addMod(a.l, b.l, modP)) }
    private static func subP(_ a: Fe, _ b: Fe) -> Fe { Fe(subMod(a.l, b.l, modP)) }
    private static func isZeroP(_ a: Fe) -> Bool { a.l.allSatisfy { $0 == 0 } }
    private static func invP(_ a: Fe) -> Fe {
        // a^(p-2) mod p, p-2 = fffffffffffffff...feffffffff0000000000000000fffffffd
        let e = subRaw(modP, [2, 0, 0, 0, 0, 0])
        var result = oneP
        var base = a
        for i in 0..<384 {
            if (e[i / 64] >> UInt64(i % 64)) & 1 == 1 { result = mulP(result, base) }
            base = sqrP(base)
        }
        return result
    }

    private struct Jac {
        var x: Fe
        var y: Fe
        var z: Fe
        var inf: Bool
    }
    private static let zeroFe = Fe([0, 0, 0, 0, 0, 0])

    private static func jacDouble(_ pt: Jac) -> Jac {
        if pt.inf || isZeroP(pt.y) { return Jac(x: oneP, y: oneP, z: zeroFe, inf: true) }
        let delta = sqrP(pt.z)
        let gamma = sqrP(pt.y)
        let beta = mulP(pt.x, gamma)
        let alpha = mulP(mulSmall3(subP(pt.x, delta)), addP(pt.x, delta))
        let x3 = subP(sqrP(alpha), mulSmall8(beta))
        let gz = addP(pt.y, pt.z)
        let z3 = subP(subP(sqrP(gz), gamma), sqrP(pt.z))
        let y3 = subP(mulP(alpha, subP(mulSmall4(beta), x3)), mulSmall8(sqrP(gamma)))
        return Jac(x: x3, y: y3, z: z3, inf: false)
    }
    private static func mulSmall3(_ a: Fe) -> Fe { addP(addP(a, a), a) }
    private static func mulSmall4(_ a: Fe) -> Fe { let d = addP(a, a); return addP(d, d) }
    private static func mulSmall8(_ a: Fe) -> Fe { let d = mulSmall4(a); return addP(d, d) }

    private static func jacAddAffine(_ pt: Jac, _ ax: Fe, _ ay: Fe) -> Jac {
        if pt.inf { return Jac(x: ax, y: ay, z: oneP, inf: false) }
        let z1z1 = sqrP(pt.z)
        let u2 = mulP(ax, z1z1)
        let s2 = mulP(ay, mulP(pt.z, z1z1))
        let h = subP(u2, pt.x)
        let rr = subP(s2, pt.y)
        if isZeroP(h) {
            if isZeroP(rr) { return jacDouble(pt) }
            return Jac(x: oneP, y: oneP, z: zeroFe, inf: true)
        }
        let hh = sqrP(h)
        let hhh = mulP(h, hh)
        let v = mulP(pt.x, hh)
        let x3 = subP(subP(sqrP(rr), hhh), addP(v, v))
        let y3 = subP(mulP(rr, subP(v, x3)), mulP(pt.y, hhh))
        let z3 = mulP(h, pt.z)
        return Jac(x: x3, y: y3, z: z3, inf: false)
    }

    private static func scalarMul(_ k: [UInt64], _ ax: Fe, _ ay: Fe) -> Jac {
        var result = Jac(x: oneP, y: oneP, z: zeroFe, inf: true)
        var i = 383
        while i >= 0 {
            result = jacDouble(result)
            if (k[i / 64] >> UInt64(i % 64)) & 1 == 1 { result = jacAddAffine(result, ax, ay) }
            i -= 1
        }
        return result
    }

    private static func jacAdd(_ a: Jac, _ b: Jac) -> Jac {
        if a.inf { return b }
        if b.inf { return a }
        let z2z2 = sqrP(b.z)
        let z1z1 = sqrP(a.z)
        let u1 = mulP(a.x, z2z2)
        let u2 = mulP(b.x, z1z1)
        let s1 = mulP(a.y, mulP(b.z, z2z2))
        let s2 = mulP(b.y, mulP(a.z, z1z1))
        let h = subP(u2, u1)
        let rr = subP(s2, s1)
        if isZeroP(h) {
            if isZeroP(rr) { return jacDouble(a) }
            return Jac(x: oneP, y: oneP, z: zeroFe, inf: true)
        }
        let hh = sqrP(h)
        let hhh = mulP(h, hh)
        let v = mulP(u1, hh)
        let x3 = subP(subP(sqrP(rr), hhh), addP(v, v))
        let y3 = subP(mulP(rr, subP(v, x3)), mulP(s1, hhh))
        let z3 = mulP(mulP(h, a.z), b.z)
        return Jac(x: x3, y: y3, z: z3, inf: false)
    }

    private static func affineX(_ pt: Jac) -> [UInt64]? {
        if pt.inf || isZeroP(pt.z) { return nil }
        let zinv = invP(pt.z)
        let zinv2 = sqrP(zinv)
        return fromMontP(mulP(pt.x, zinv2))
    }

    /// Extract the uncompressed P-384 point from an SPKI PEM.
    static func publicPoint(pem: String) -> (x: [UInt8], y: [UInt8])? {
        // P-384 SPKI = 23-byte algorithm prefix + 0x04 || X(48) || Y(48) = 120 bytes total.
        guard let der = DnisPem.der(pem), der.count == spkiPrefix.count + 97 else { return nil }
        guard Array(der.prefix(spkiPrefix.count)) == spkiPrefix else { return nil }
        let body = Array(der.suffix(97))
        guard body[0] == 0x04 else { return nil }
        return (Array(body[1..<49]), Array(body[49..<97]))
    }

    /// Parse DER ECDSA signature SEQUENCE { INTEGER r, INTEGER s }.
    static func parseDerSignature(_ der: [UInt8]) -> (BigUInt, BigUInt)? {
        var i = 0
        guard der.count >= 8, der[0] == 0x30 else { return nil }
        i = 1
        var len = Int(der[i]); i += 1
        if len & 0x80 != 0 {
            let n = len & 0x7f
            guard n >= 1, n <= 2, der.count >= i + n else { return nil }
            len = 0
            for _ in 0..<n { len = (len << 8) | Int(der[i]); i += 1 }
        }
        guard i + len == der.count else { return nil }
        func readInt() -> BigUInt? {
            guard i + 2 <= der.count, der[i] == 0x02 else { return nil }
            let l = Int(der[i + 1]); i += 2
            guard l > 0, l <= 49, i + l <= der.count else { return nil }
            let bytes = Array(der[i..<(i + l)])
            i += l
            return BigUInt(bytes: bytes)
        }
        guard let r = readInt(), let s = readInt(), i == der.count else { return nil }
        return (r, s)
    }

    /// s^-1 mod n via Fermat (n is prime).
    private static func powModN(_ base: BigUInt, _ exp: BigUInt) -> BigUInt {
        var result = BigUInt(1)
        var b = base.mod(n)
        var e = exp
        while !e.isZero {
            if e.isOdd { result = (result * b).mod(n) }
            b = (b * b).mod(n)
            e = e.shr1()
        }
        return result
    }

    private static func limbsOf(_ v: BigUInt) -> [UInt64] {
        var bytes: [UInt8] = []
        // BigUInt limbs are 32-bit little endian
        for limb in v.limbs {
            bytes += [UInt8(limb & 0xff), UInt8((limb >> 8) & 0xff), UInt8((limb >> 16) & 0xff), UInt8((limb >> 24) & 0xff)]
        }
        var out = [UInt64](repeating: 0, count: 6)
        for (i, b) in bytes.enumerated() where i < 48 { out[i / 8] |= UInt64(b) << UInt64(8 * (i % 8)) }
        return out
    }

    static func verify(publicKeyPem: String, message: [UInt8], signatureDer: [UInt8]) -> Bool {
        guard let q = publicPoint(pem: publicKeyPem), let (r, s) = parseDerSignature(signatureDer) else { return false }
        let qxRaw = limbs(q.x), qyRaw = limbs(q.y)
        if geq(qxRaw, modP) || geq(qyRaw, modP) { return false }
        let qx = toMontP(qxRaw), qy = toMontP(qyRaw)
        // y^2 == x^3 - 3x + b (mod p)
        let b = toMontP(limbs([0xb3,0x31,0x2f,0xa7,0xe2,0x3e,0xe7,0xe4,0x98,0x8e,0x05,0x6b,0xe3,0xf8,0x2d,0x19,0x18,0x1d,0x9c,0x6e,0xfe,0x81,0x41,0x12,0x03,0x14,0x08,0x8f,0x50,0x13,0x87,0x5a,0xc6,0x56,0x39,0x8d,0x8a,0x2e,0xd1,0x9d,0x2a,0x85,0xc8,0xed,0xd3,0xec,0x2a,0xef]))
        let rhs = addP(subP(mulP(sqrP(qx), qx), mulSmall3(qx)), b)
        if sqrP(qy) != rhs { return false }
        if r.isZero || s.isZero || !(r < n) || !(s < n) { return false }
        let e = BigUInt(bytes: [UInt8](Sha512.sha384(Data(message))))
        let w = powModN(s, n - BigUInt(2))
        let u1 = (e.mod(n) * w).mod(n)
        let u2 = (r * w).mod(n)
        let gxM = toMontP(limbsOf(gx)), gyM = toMontP(limbsOf(gy))
        let p1 = scalarMul(limbsOf(u1), gxM, gyM)
        let p2 = scalarMul(limbsOf(u2), qx, qy)
        let X = jacAdd(p1, p2)
        guard let x = affineX(X) else { return false }
        var xr = x
        if geq(xr, limbsOf(n)) { xr = subRaw(xr, limbsOf(n)) }
        return xr == limbsOf(r.mod(n))
    }

    static func verify(publicKeyPem: String, message: [UInt8], signatureBase64: String) -> Bool {
        guard let sig = Data(base64Encoded: signatureBase64) else { return false }
        return verify(publicKeyPem: publicKeyPem, message: message, signatureDer: [UInt8](sig))
    }

    private static func affineXY(_ pt: Jac) -> (x: [UInt8], y: [UInt8])? {
        if pt.inf || isZeroP(pt.z) { return nil }
        let zinv = invP(pt.z)
        let zinv2 = sqrP(zinv)
        let zinv3 = mulP(zinv2, zinv)
        let xLimbs = fromMontP(mulP(pt.x, zinv2))
        let yLimbs = fromMontP(mulP(pt.y, zinv3))
        func toBe48(_ l: [UInt64]) -> [UInt8] {
            var out = [UInt8](repeating: 0, count: 48)
            for i in 0..<6 {
                let w = l[5 - i]
                for j in 0..<8 {
                    out[i * 8 + j] = UInt8((w >> UInt64((7 - j) * 8)) & 0xff)
                }
            }
            return out
        }
        return (toBe48(xLimbs), toBe48(yLimbs))
    }

    private static func bigEndianBytes(_ v: BigUInt) -> [UInt8] {
        var le: [UInt8] = []
        for limb in v.limbs {
            le += [UInt8(limb & 0xff), UInt8((limb >> 8) & 0xff), UInt8((limb >> 16) & 0xff), UInt8((limb >> 24) & 0xff)]
        }
        var be = Array(le.reversed())
        while be.count > 1 && be[0] == 0 { be.removeFirst() }
        return be.isEmpty ? [0] : be
    }

    private static func encodeDerInt(_ v: BigUInt) -> [UInt8] {
        var bytes = bigEndianBytes(v)
        while bytes.count > 1 && bytes[0] == 0 { bytes.removeFirst() }
        if bytes.isEmpty { bytes = [0] }
        if bytes[0] & 0x80 != 0 { bytes.insert(0, at: 0) }
        return [0x02, UInt8(bytes.count)] + bytes
    }

    static func generateKeyPair(seed: [UInt8]? = nil) -> (privateScalar: BigUInt, publicKeyPem: String) {
        let s = seed ?? DnisPrimitives.randomBytes(48)
        let dRaw = BigUInt(bytes: s).mod(n - BigUInt(1)) + BigUInt(1)
        let gxM = toMontP(limbsOf(gx)), gyM = toMontP(limbsOf(gy))
        let pubPt = scalarMul(limbsOf(dRaw), gxM, gyM)
        let xy = affineXY(pubPt) ?? ([UInt8](repeating: 0, count: 48), [UInt8](repeating: 0, count: 48))
        let der = spkiPrefix + [0x04] + xy.x + xy.y
        let b64 = Data(der).base64EncodedString()
        let pem = "-----BEGIN PUBLIC KEY-----\n\(b64)\n-----END PUBLIC KEY-----\n"
        return (dRaw, pem)
    }

    static func sign(privateScalar d: BigUInt, message: [UInt8]) -> String {
        let e = BigUInt(bytes: [UInt8](Sha512.sha384(Data(message)))).mod(n)
        let gxM = toMontP(limbsOf(gx)), gyM = toMontP(limbsOf(gy))
        for attempt in 0..<16 {
            let kMat = Keccak.sha3_512(bigEndianBytes(d) + message + [UInt8(attempt)] + DnisPrimitives.randomBytes(16))
            let k = BigUInt(bytes: Array(kMat.prefix(48))).mod(n - BigUInt(1)) + BigUInt(1)
            guard let xy = affineXY(scalarMul(limbsOf(k), gxM, gyM)) else { continue }
            let r = BigUInt(bytes: xy.x).mod(n)
            if r.isZero { continue }
            let kInv = powModN(k, n - BigUInt(2))
            let s = (kInv * ((e + (r * d).mod(n)).mod(n))).mod(n)
            if s.isZero { continue }
            let body = encodeDerInt(r) + encodeDerInt(s)
            var der: [UInt8] = [0x30]
            if body.count < 128 {
                der.append(UInt8(body.count))
            } else {
                der.append(0x81)
                der.append(UInt8(body.count))
            }
            der.append(contentsOf: body)
            return Data(der).base64EncodedString()
        }
        return ""
    }
}

// MARK: - scrypt (RFC 7914) — memory-hard KDF used by the BusyBox PoW ceremony

enum DnisScrypt {
    static func hmacSha256(key: [UInt8], data: [UInt8]) -> [UInt8] {
        var k = key
        if k.count > 64 { k = DnisPrimitives.sha256(k) }
        k += [UInt8](repeating: 0, count: 64 - k.count)
        let ipad = k.map { $0 ^ 0x36 }
        let opad = k.map { $0 ^ 0x5c }
        return DnisPrimitives.sha256(opad + DnisPrimitives.sha256(ipad + data))
    }

    static func pbkdf2Sha256(password: [UInt8], salt: [UInt8], iterations: Int, length: Int) -> [UInt8] {
        var out = [UInt8]()
        var block: UInt32 = 1
        while out.count < length {
            let idx: [UInt8] = [UInt8(block >> 24), UInt8((block >> 16) & 0xff), UInt8((block >> 8) & 0xff), UInt8(block & 0xff)]
            var u = hmacSha256(key: password, data: salt + idx)
            var t = u
            if iterations > 1 {
                for _ in 1..<iterations {
                    u = hmacSha256(key: password, data: u)
                    for j in 0..<t.count { t[j] ^= u[j] }
                }
            }
            out += t
            block += 1
        }
        return Array(out.prefix(length))
    }

    private static func rotl(_ x: UInt32, _ n: UInt32) -> UInt32 { (x << n) | (x >> (32 - n)) }

    /// Salsa20/8 core on 16 little-endian words.
    static func salsa20_8(_ input: [UInt32]) -> [UInt32] {
        var x = input
        for _ in 0..<4 {
            x[4] ^= rotl(x[0] &+ x[12], 7); x[8] ^= rotl(x[4] &+ x[0], 9); x[12] ^= rotl(x[8] &+ x[4], 13); x[0] ^= rotl(x[12] &+ x[8], 18)
            x[9] ^= rotl(x[5] &+ x[1], 7); x[13] ^= rotl(x[9] &+ x[5], 9); x[1] ^= rotl(x[13] &+ x[9], 13); x[5] ^= rotl(x[1] &+ x[13], 18)
            x[14] ^= rotl(x[10] &+ x[6], 7); x[2] ^= rotl(x[14] &+ x[10], 9); x[6] ^= rotl(x[2] &+ x[14], 13); x[10] ^= rotl(x[6] &+ x[2], 18)
            x[3] ^= rotl(x[15] &+ x[11], 7); x[7] ^= rotl(x[3] &+ x[15], 9); x[11] ^= rotl(x[7] &+ x[3], 13); x[15] ^= rotl(x[11] &+ x[7], 18)
            x[1] ^= rotl(x[0] &+ x[3], 7); x[2] ^= rotl(x[1] &+ x[0], 9); x[3] ^= rotl(x[2] &+ x[1], 13); x[0] ^= rotl(x[3] &+ x[2], 18)
            x[6] ^= rotl(x[5] &+ x[4], 7); x[7] ^= rotl(x[6] &+ x[5], 9); x[4] ^= rotl(x[7] &+ x[6], 13); x[5] ^= rotl(x[4] &+ x[7], 18)
            x[11] ^= rotl(x[10] &+ x[9], 7); x[8] ^= rotl(x[11] &+ x[10], 9); x[9] ^= rotl(x[8] &+ x[11], 13); x[10] ^= rotl(x[9] &+ x[8], 18)
            x[12] ^= rotl(x[15] &+ x[14], 7); x[13] ^= rotl(x[12] &+ x[15], 9); x[14] ^= rotl(x[13] &+ x[12], 13); x[15] ^= rotl(x[14] &+ x[13], 18)
        }
        for i in 0..<16 { x[i] = x[i] &+ input[i] }
        return x
    }

    private static func words(_ bytes: ArraySlice<UInt8>) -> [UInt32] {
        let b = Array(bytes)
        var w = [UInt32](repeating: 0, count: b.count / 4)
        for i in 0..<w.count {
            w[i] = UInt32(b[i * 4]) | (UInt32(b[i * 4 + 1]) << 8) | (UInt32(b[i * 4 + 2]) << 16) | (UInt32(b[i * 4 + 3]) << 24)
        }
        return w
    }

    private static func bytes(_ words: [UInt32]) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(words.count * 4)
        for w in words { out += [UInt8(w & 0xff), UInt8((w >> 8) & 0xff), UInt8((w >> 16) & 0xff), UInt8((w >> 24) & 0xff)] }
        return out
    }

    private static func blockMix(_ b: [UInt8], r: Int) -> [UInt8] {
        var x = words(b[(128 * r - 64)..<(128 * r)])
        var y = [[UInt8]](repeating: [], count: 2 * r)
        for i in 0..<(2 * r) {
            let bi = words(b[(i * 64)..<((i + 1) * 64)])
            var t = [UInt32](repeating: 0, count: 16)
            for j in 0..<16 { t[j] = x[j] ^ bi[j] }
            x = salsa20_8(t)
            y[i] = bytes(x)
        }
        var out = [UInt8]()
        for i in 0..<r { out += y[2 * i] }
        for i in 0..<r { out += y[2 * i + 1] }
        return out
    }

    private static func roMix(_ b: [UInt8], n: Int, r: Int) -> [UInt8] {
        var x = b
        var v = [[UInt8]]()
        v.reserveCapacity(n)
        for _ in 0..<n {
            v.append(x)
            x = blockMix(x, r: r)
        }
        for _ in 0..<n {
            let last = words(x[(128 * r - 64)..<(128 * r - 60)])[0]
            let j = Int(last % UInt32(n))
            var t = [UInt8](repeating: 0, count: x.count)
            for k in 0..<x.count { t[k] = x[k] ^ v[j][k] }
            x = blockMix(t, r: r)
        }
        return x
    }

    static func derive(password: [UInt8], salt: [UInt8], n: Int, r: Int = 8, p: Int = 1, length: Int = 32) -> [UInt8] {
        precondition(n > 1 && (n & (n - 1)) == 0)
        let b0 = pbkdf2Sha256(password: password, salt: salt, iterations: 1, length: p * 128 * r)
        var b = [UInt8]()
        for i in 0..<p {
            b += roMix(Array(b0[(i * 128 * r)..<((i + 1) * 128 * r)]), n: n, r: r)
        }
        return pbkdf2Sha256(password: password, salt: b, iterations: 1, length: length)
    }
}

// MARK: - Browser Handshake Certificate (network-wide token) + BusyBox identity ceremony

struct DnisBrowserHandshakeCertificate {
    var version = 1
    var bhcId: String
    var issuedAt: Int64
    var expiresAt: Int64
    var swarmName: String
    var pchGlobalHex: String
    var networkMetricHex: String
    var suiteId: String
    var classicalPublicKeyPem: String
    var pqcPublicKeyHex: String
    var offlineRecoveryCommitmentHex: String
    var selfSignature: DnisHybridSignature

    /// Exact JSON.stringify field order used by the reference engine for the self-signature.
    var unsignedPayload: String {
        var s = "{"
        s += "\"version\":\(version),"
        s += "\"bhcId\":\(DnisJson.quote(bhcId)),"
        s += "\"issuedAt\":\(issuedAt),"
        s += "\"expiresAt\":\(expiresAt),"
        s += "\"swarmName\":\(DnisJson.quote(swarmName)),"
        s += "\"pchGlobalHex\":\(DnisJson.quote(pchGlobalHex)),"
        s += "\"networkMetricHex\":\(DnisJson.quote(networkMetricHex)),"
        s += "\"suiteId\":\(DnisJson.quote(suiteId)),"
        s += "\"classicalPublicKeyPem\":\(DnisJson.quote(classicalPublicKeyPem)),"
        s += "\"pqcPublicKeyHex\":\(DnisJson.quote(pqcPublicKeyHex)),"
        s += "\"offlineRecoveryCommitmentHex\":\(DnisJson.quote(offlineRecoveryCommitmentHex))"
        s += "}"
        return s
    }

    init?(json: [String: Any]) {
        guard let bhcId = json["bhcId"] as? String,
              let issuedAt = DnisJson.int64(json["issuedAt"]),
              let expiresAt = DnisJson.int64(json["expiresAt"]),
              let swarmName = json["swarmName"] as? String,
              let pch = json["pchGlobalHex"] as? String,
              let metric = json["networkMetricHex"] as? String,
              let suite = json["suiteId"] as? String,
              let pem = json["classicalPublicKeyPem"] as? String,
              let pqc = json["pqcPublicKeyHex"] as? String,
              let rec = json["offlineRecoveryCommitmentHex"] as? String,
              let sigJson = json["selfSignature"] as? [String: Any],
              let sig = DnisHybridSignature(json: sigJson) else { return nil }
        self.version = (json["version"] as? Int) ?? 1
        self.bhcId = bhcId
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.swarmName = swarmName
        self.pchGlobalHex = pch
        self.networkMetricHex = metric
        self.suiteId = suite
        self.classicalPublicKeyPem = pem
        self.pqcPublicKeyHex = pqc
        self.offlineRecoveryCommitmentHex = rec
        self.selfSignature = sig
    }

    init(bhcId: String, issuedAt: Int64, expiresAt: Int64, swarmName: String, pchGlobalHex: String, networkMetricHex: String, suiteId: String, classicalPublicKeyPem: String, pqcPublicKeyHex: String, offlineRecoveryCommitmentHex: String, selfSignature: DnisHybridSignature) {
        self.bhcId = bhcId
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.swarmName = swarmName
        self.pchGlobalHex = pchGlobalHex
        self.networkMetricHex = networkMetricHex
        self.suiteId = suiteId
        self.classicalPublicKeyPem = classicalPublicKeyPem
        self.pqcPublicKeyHex = pqcPublicKeyHex
        self.offlineRecoveryCommitmentHex = offlineRecoveryCommitmentHex
        self.selfSignature = selfSignature
    }
}

struct DnisBrowserHandshakeBundle {
    var certificate: DnisBrowserHandshakeCertificate
    /// Kept strictly inside the browser keystore — never written into the container rootfs.
    var privateKeyPair: DnisHybridKeyPair
    var offlineRecoverySeedHex: String
}

enum DnisJson {
    static func int64(_ v: Any?) -> Int64? {
        if let n = v as? Int64 { return n }
        if let n = v as? Int { return Int64(n) }
        if let n = v as? Double { return Int64(n) }
        if let n = v as? NSNumber { return n.int64Value }
        return nil
    }

    /// JSON.stringify-compatible string quoting.
    static func quote(_ s: String) -> String {
        var out = "\""
        for u in s.unicodeScalars {
            switch u {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case "\u{08}": out += "\\b"
            case "\u{0C}": out += "\\f"
            default:
                if u.value < 0x20 {
                    out += String(format: "\\u%04x", u.value)
                } else {
                    out.unicodeScalars.append(u)
                }
            }
        }
        return out + "\""
    }
}

enum DnisIdentity {
    /// CONTRACT-v2 §3.1 unified IRC host-ID derivation (identical on Android, iOS, elysiumx2-dnis-irc):
    /// base58Encode(SHA3-256("elysium-irc-address-v1:" || pubkeyBytes || ":" || lowercaseLabel)).prefix(14)
    static func deriveIrcHostId(pubkeyBytes: [UInt8], label: String) -> String {
        var preimage: [UInt8] = Array("elysium-irc-address-v1:".utf8)
        preimage.append(contentsOf: pubkeyBytes)
        preimage.append(contentsOf: Array(":\(label.lowercased())".utf8))
        return String(DnisBase58.encode(DnisPrimitives.sha3_256(preimage)).prefix(14))
    }

    static func deriveIrcHostAddress(pubkeyBytes: [UInt8], label: String) -> String {
        let cleanLabel = label.lowercased()
        return "\(cleanLabel).\(deriveIrcHostId(pubkeyBytes: pubkeyBytes, label: cleanLabel))"
    }

    static func createBrowserHandshake(swarm: DnisSwarmConfig = .publicSwarm, ttlDays: Int = 365, suiteId: String = DnisPch.defaultSuiteId, nowMs: Int64 = DnisPrimitives.nowMs()) -> DnisBrowserHandshakeBundle {
        let keyPair = DnisHybrid.generateKeyPair(suiteId: suiteId)
        let recoverySeed = DnisPrimitives.randomBytes(48)
        let recoveryCommit = DnisPrimitives.domainHash("ElysiumX2/BHC/OfflineRecovery/SLH-DSA-128s", [recoverySeed, Array(keyPair.pqcPublicKeyHex.utf8)])
        let pchGlobal = DnisPch.computePchGlobal(swarm, .rollup)
        let metric = DnisPrimitives.domainHash("ElysiumX2/BHC/NetworkMetric/v1", [pchGlobal, Array(swarm.networkName.utf8), Array(keyPair.pqcPublicKeyHex.utf8)])
        let issuedAt = nowMs
        let expiresAt = issuedAt + Int64(ttlDays) * 86_400_000
        let bhcId = DnisBase58.encode(Array(DnisPrimitives.domainHash("ElysiumX2/BHC/ID", [Array(keyPair.classicalPublicKeyPem.utf8), Array(keyPair.pqcPublicKeyHex.utf8)]).prefix(16)))
        var cert = DnisBrowserHandshakeCertificate(
            bhcId: bhcId, issuedAt: issuedAt, expiresAt: expiresAt, swarmName: swarm.networkName,
            pchGlobalHex: DnisHex.encode(pchGlobal), networkMetricHex: DnisHex.encode(metric), suiteId: suiteId,
            classicalPublicKeyPem: keyPair.classicalPublicKeyPem, pqcPublicKeyHex: keyPair.pqcPublicKeyHex,
            offlineRecoveryCommitmentHex: DnisHex.encode(recoveryCommit),
            selfSignature: DnisHybridSignature(suiteId: suiteId, classicalSigBase64: "", pqcTranscriptTagHex: "", pqcPublicKeyHex: "")
        )
        cert.selfSignature = DnisHybrid.sign(Array(cert.unsignedPayload.utf8), keyPair: keyPair)
        return DnisBrowserHandshakeBundle(certificate: cert, privateKeyPair: keyPair, offlineRecoverySeedHex: DnisHex.encode(recoverySeed))
    }

    static func verifyBrowserHandshake(_ cert: DnisBrowserHandshakeCertificate, swarm: DnisSwarmConfig = .publicSwarm, nowMs: Int64 = DnisPrimitives.nowMs()) -> (valid: Bool, reason: String) {
        if cert.version != 1 { return (false, "Unsupported BHC version") }
        if nowMs < cert.issuedAt - 60_000 || nowMs > cert.expiresAt { return (false, "BHC expired or not yet valid") }
        let expected = DnisPch.computePchGlobal(swarm, .rollup)
        if !DnisPrimitives.constantTimeEqualHex(cert.pchGlobalHex, DnisHex.encode(expected)) { return (false, "BHC PCH_GLOBAL binding mismatch") }
        let metric = DnisPrimitives.domainHash("ElysiumX2/BHC/NetworkMetric/v1", [expected, Array(swarm.networkName.utf8), Array(cert.pqcPublicKeyHex.utf8)])
        if !DnisPrimitives.constantTimeEqualHex(cert.networkMetricHex, DnisHex.encode(metric)) { return (false, "BHC distributed network metric mismatch") }
        let ok = DnisHybrid.verify(Array(cert.unsignedPayload.utf8), envelope: cert.selfSignature, classicalPublicKeyPem: cert.classicalPublicKeyPem, expectedPqcPublicKeyHex: cert.pqcPublicKeyHex)
        return ok ? (true, "BHC verified") : (false, "BHC hybrid signature invalid")
    }

    static func leadingZeroBits(_ buf: [UInt8]) -> Int {
        var bits = 0
        for byte in buf {
            if byte == 0 { bits += 8 } else { bits += byte.leadingZeroBitCount; break }
        }
        return bits
    }

    /// Deterministic 14-char Base58 node ID from IC_container via HKDF-SHA3-256.
    static func derive14CharBase58NodeId(_ ic: [UInt8]) -> String {
        let derived = DnisPrimitives.hkdfSha3_256(ikm: ic, tag: "ElysiumX2/DNIS/NodeIdB58/v1", context: Array("14-char".utf8), length: 16)
        let encoded = DnisBase58.encode(derived)
        if encoded.count >= 14 { return String(encoded.prefix(14)) }
        return String(repeating: "1", count: 14 - encoded.count) + encoded
    }

    struct Ceremony {
        var label: String
        var nodeIdB58: String
        var distributedId: String
        var icFingerprintHex: String
        var powNonce: UInt64
        var powDifficultyBits: Int
        var powDigestHex: String
        var blindedOwnerHandleHex: String
        var containerPublicKeyPem: String
        var containerPqcPublicKeyHex: String
        var csrChallengeHex: String
        var csrSignature: DnisHybridSignature
        var pchGlobalHex: String
        var pchNameHex: String
        var dualBindHex: String

        init?(json: [String: Any]) {
            guard let label = json["label"] as? String, let node = json["nodeIdB58"] as? String,
                  let id = json["distributedId"] as? String, let ic = json["icFingerprintHex"] as? String,
                  let digest = json["powDigestHex"] as? String, let blinded = json["blindedOwnerHandleHex"] as? String,
                  let cpk = json["containerPublicKeyPem"] as? String, let cpqc = json["containerPqcPublicKeyHex"] as? String,
                  let csr = json["csrChallengeHex"] as? String, let sigJ = json["csrSignature"] as? [String: Any],
                  let sig = DnisHybridSignature(json: sigJ), let g = json["pchGlobalHex"] as? String,
                  let n = json["pchNameHex"] as? String, let d = json["dualBindHex"] as? String else { return nil }
            self.label = label; self.nodeIdB58 = node; self.distributedId = id; self.icFingerprintHex = ic
            self.powNonce = UInt64(DnisJson.int64(json["powNonce"]) ?? 0)
            self.powDifficultyBits = Int(DnisJson.int64(json["powDifficultyBits"]) ?? 0)
            self.powDigestHex = digest; self.blindedOwnerHandleHex = blinded
            self.containerPublicKeyPem = cpk; self.containerPqcPublicKeyHex = cpqc
            self.csrChallengeHex = csr; self.csrSignature = sig
            self.pchGlobalHex = g; self.pchNameHex = n; self.dualBindHex = d
        }

        init(label: String, nodeIdB58: String, distributedId: String, icFingerprintHex: String, powNonce: UInt64, powDifficultyBits: Int, powDigestHex: String, blindedOwnerHandleHex: String, containerPublicKeyPem: String, containerPqcPublicKeyHex: String, csrChallengeHex: String, csrSignature: DnisHybridSignature, pchGlobalHex: String, pchNameHex: String, dualBindHex: String) {
            self.label = label; self.nodeIdB58 = nodeIdB58; self.distributedId = distributedId; self.icFingerprintHex = icFingerprintHex
            self.powNonce = powNonce; self.powDifficultyBits = powDifficultyBits; self.powDigestHex = powDigestHex
            self.blindedOwnerHandleHex = blindedOwnerHandleHex; self.containerPublicKeyPem = containerPublicKeyPem
            self.containerPqcPublicKeyHex = containerPqcPublicKeyHex; self.csrChallengeHex = csrChallengeHex; self.csrSignature = csrSignature
            self.pchGlobalHex = pchGlobalHex; self.pchNameHex = pchNameHex; self.dualBindHex = dualBindHex
        }
    }

    struct CeremonyBundle {
        var ceremony: Ceremony
        var containerKeyPair: DnisHybridKeyPair
        var ownerBlindingFactorHex: String
    }

    /// Cryptographic self-unique DNIS name registration: <label>.<14-char-Base58-ID> derived from
    /// the 512-bit IC_container. No central or persistent registry is ever queried.
    static func runBusyBoxPowCeremony(label: String, bhc: DnisBrowserHandshakeCertificate, swarm: DnisSwarmConfig = .publicSwarm, powDifficultyBits: Int = 10, kdfCost: Int = 1024) -> CeremonyBundle? {
        let cleanLabel = label.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard DnisAddress.isValidLabel(cleanLabel) else { return nil }
        let containerKeyPair = DnisHybrid.generateKeyPair(suiteId: bhc.suiteId)
        let pchGlobal = DnisPch.computePchGlobal(swarm, .web)
        let kdfMaterial = DnisScrypt.derive(
            password: Array(containerKeyPair.classicalPublicKeyPem.utf8) + (DnisHex.decode(containerKeyPair.pqcPublicKeyHex) ?? []),
            salt: pchGlobal, n: kdfCost, r: 8, p: 1, length: 32
        )
        var powNonce: UInt64 = 0
        var powDigest = [UInt8]()
        while true {
            var nonceBuf = [UInt8](repeating: 0, count: 8)
            for i in 0..<8 { nonceBuf[i] = UInt8((powNonce >> (8 * UInt64(7 - i))) & 0xff) }
            powDigest = DnisPrimitives.sha3_256(Array("ElysiumX2/BusyBox/PoW/v1".utf8) + kdfMaterial + Array(cleanLabel.utf8) + nonceBuf)
            if leadingZeroBits(powDigest) >= powDifficultyBits { break }
            powNonce += 1
        }
        let ic = DnisPrimitives.sha512Squared(
            Array("ElysiumX2/DNIS/IC_container/v1".utf8) + pchGlobal + kdfMaterial + powDigest + (DnisHex.decode(containerKeyPair.pqcPublicKeyHex) ?? [])
        )
        let nodeId = derive14CharBase58NodeId(ic)
        guard let distributedId = DnisAddress.normalizeDistributedId("\(cleanLabel).\(nodeId)"),
              let dual = DnisPch.computeDualMatchBundle(swarm: swarm, namespace: .web, distributedId: distributedId, icFingerprint: ic, suiteId: containerKeyPair.suiteId) else { return nil }
        let blinding = DnisPrimitives.randomBytes(32)
        let blinded = DnisPrimitives.domainHash("ElysiumX2/DNIS/BlindedOwner/v1", [Array(bhc.bhcId.utf8), Array(bhc.pqcPublicKeyHex.utf8), blinding, ic])
        let csr = DnisPrimitives.domainHash("ElysiumX2/BusyBox/CSRChallenge/v1", [Array(distributedId.utf8), ic, dual.dualBind, blinded])
        let csrSig = DnisHybrid.sign(csr, keyPair: containerKeyPair)
        let ceremony = Ceremony(
            label: cleanLabel, nodeIdB58: nodeId, distributedId: distributedId, icFingerprintHex: DnisHex.encode(ic),
            powNonce: powNonce, powDifficultyBits: powDifficultyBits, powDigestHex: DnisHex.encode(powDigest),
            blindedOwnerHandleHex: DnisHex.encode(blinded), containerPublicKeyPem: containerKeyPair.classicalPublicKeyPem,
            containerPqcPublicKeyHex: containerKeyPair.pqcPublicKeyHex, csrChallengeHex: DnisHex.encode(csr), csrSignature: csrSig,
            pchGlobalHex: DnisHex.encode(dual.pchGlobal), pchNameHex: DnisHex.encode(dual.pchName), dualBindHex: DnisHex.encode(dual.dualBind)
        )
        return CeremonyBundle(ceremony: ceremony, containerKeyPair: containerKeyPair, ownerBlindingFactorHex: DnisHex.encode(blinding))
    }

    /// Verify a BusyBox PoW ceremony (PoW digest, difficulty, IC_container recomputation is not possible
    /// without kdf material, so this checks the dual-match binding, node ID derivation and CSR signature).
    static func verifyCeremonyBinding(_ c: Ceremony, swarm: DnisSwarmConfig = .publicSwarm) -> Bool {
        guard let ic = DnisHex.decode(c.icFingerprintHex), ic.count == 64,
              DnisAddress.normalizeDistributedId(c.distributedId) == c.distributedId,
              c.distributedId == "\(c.label).\(c.nodeIdB58)",
              derive14CharBase58NodeId(ic) == c.nodeIdB58,
              let digest = DnisHex.decode(c.powDigestHex), leadingZeroBits(digest) >= c.powDifficultyBits,
              let dual = DnisPch.computeDualMatchBundle(swarm: swarm, namespace: .web, distributedId: c.distributedId, icFingerprint: ic, suiteId: c.csrSignature.suiteId) else { return false }
        guard DnisPrimitives.constantTimeEqualHex(c.pchGlobalHex, DnisHex.encode(dual.pchGlobal)),
              DnisPrimitives.constantTimeEqualHex(c.pchNameHex, DnisHex.encode(dual.pchName)),
              DnisPrimitives.constantTimeEqualHex(c.dualBindHex, DnisHex.encode(dual.dualBind)) else { return false }
        let csr = DnisPrimitives.domainHash("ElysiumX2/BusyBox/CSRChallenge/v1", [Array(c.distributedId.utf8), ic, dual.dualBind, DnisHex.decode(c.blindedOwnerHandleHex) ?? []])
        guard DnisPrimitives.constantTimeEqualHex(c.csrChallengeHex, DnisHex.encode(csr)) else { return false }
        return DnisHybrid.verify(csr, envelope: c.csrSignature, classicalPublicKeyPem: c.containerPublicKeyPem, expectedPqcPublicKeyHex: c.containerPqcPublicKeyHex)
    }

    struct OwnerDelegation {
        var version = 1
        var distributedId: String
        var icFingerprintHex: String
        var blindedOwnerHandleHex: String
        var bhcId: String
        var delegatedAt: Int64
        var delegationCommitmentHex: String
        var ownerSignature: DnisHybridSignature
    }

    static func createOwnerDelegation(bhc: DnisBrowserHandshakeBundle, ceremony: Ceremony, ownerBlindingFactorHex: String, nowMs: Int64 = DnisPrimitives.nowMs()) -> OwnerDelegation? {
        guard let blinding = DnisHex.decode(ownerBlindingFactorHex), let ic = DnisHex.decode(ceremony.icFingerprintHex) else { return nil }
        let expected = DnisPrimitives.domainHash("ElysiumX2/DNIS/BlindedOwner/v1", [Array(bhc.certificate.bhcId.utf8), Array(bhc.certificate.pqcPublicKeyHex.utf8), blinding, ic])
        guard DnisPrimitives.constantTimeEqualHex(DnisHex.encode(expected), ceremony.blindedOwnerHandleHex) else { return nil }
        let commit = DnisPrimitives.domainHash("ElysiumX2/DNIS/OwnerDelegation/v1", [ceremony.distributedId, ceremony.icFingerprintHex, DnisHex.encode(expected), bhc.certificate.bhcId, String(nowMs)])
        let sig = DnisHybrid.sign(commit, keyPair: bhc.privateKeyPair)
        return OwnerDelegation(distributedId: ceremony.distributedId, icFingerprintHex: ceremony.icFingerprintHex, blindedOwnerHandleHex: DnisHex.encode(expected), bhcId: bhc.certificate.bhcId, delegatedAt: nowMs, delegationCommitmentHex: DnisHex.encode(commit), ownerSignature: sig)
    }
}

// MARK: - ZK rollup acceptance proof (offline verification against the Genesis Leaf 0 root)

struct DnisMerkleStep: Equatable {
    var siblingHex: String
    /// "left" | "right"
    var position: String
}

struct DnisZkAcceptanceProof {
    var version = 1
    var epochNumber: Int
    var epochRootHex: String
    var distributedId: String
    var icFingerprintHex: String
    var blindedOwnerHandleHex: String
    var leafHashHex: String
    var merklePath: [DnisMerkleStep]
    var fiatShamirChallengeHex: String
    var zkWitnessResponseHex: String
    var settledAt: Int64

    init?(json: [String: Any]) {
        guard let epoch = DnisJson.int64(json["epochNumber"]), let root = json["epochRootHex"] as? String,
              let id = json["distributedId"] as? String, let ic = json["icFingerprintHex"] as? String,
              let blinded = json["blindedOwnerHandleHex"] as? String, let leaf = json["leafHashHex"] as? String,
              let path = json["merklePath"] as? [[String: Any]], let ch = json["fiatShamirChallengeHex"] as? String,
              let resp = json["zkWitnessResponseHex"] as? String else { return nil }
        version = Int(DnisJson.int64(json["version"]) ?? 1)
        epochNumber = Int(epoch); epochRootHex = root; distributedId = id; icFingerprintHex = ic
        blindedOwnerHandleHex = blinded; leafHashHex = leaf
        merklePath = path.compactMap { step in
            guard let s = step["siblingHex"] as? String, let p = step["position"] as? String else { return nil }
            return DnisMerkleStep(siblingHex: s, position: p)
        }
        if merklePath.count != path.count { return nil }
        fiatShamirChallengeHex = ch; zkWitnessResponseHex = resp
        settledAt = DnisJson.int64(json["settledAt"]) ?? 0
    }

    init(version: Int = 1, epochNumber: Int, epochRootHex: String, distributedId: String, icFingerprintHex: String, blindedOwnerHandleHex: String, leafHashHex: String, merklePath: [DnisMerkleStep], fiatShamirChallengeHex: String, zkWitnessResponseHex: String, settledAt: Int64) {
        self.version = version; self.epochNumber = epochNumber; self.epochRootHex = epochRootHex
        self.distributedId = distributedId; self.icFingerprintHex = icFingerprintHex
        self.blindedOwnerHandleHex = blindedOwnerHandleHex; self.leafHashHex = leafHashHex
        self.merklePath = merklePath; self.fiatShamirChallengeHex = fiatShamirChallengeHex
        self.zkWitnessResponseHex = zkWitnessResponseHex; self.settledAt = settledAt
    }
}

/// Settled epoch header. Optional locally cached rollup state; carries the recursive
/// accumulator needed to re-derive the ZK witness response.
struct DnisEpochHeader {
    var epochNumber: Int
    var genesisLeaf0Hex: String
    var prevEpochRootHex: String
    var stateRootHex: String
    var recursiveAccumulatorHex: String
    var operationCount: Int
    var settledAt: Int64

    init?(json: [String: Any]) {
        guard let epoch = DnisJson.int64(json["epochNumber"]), let g = json["genesisLeaf0Hex"] as? String,
              let prev = json["prevEpochRootHex"] as? String, let state = json["stateRootHex"] as? String,
              let acc = json["recursiveAccumulatorHex"] as? String else { return nil }
        epochNumber = Int(epoch); genesisLeaf0Hex = g; prevEpochRootHex = prev; stateRootHex = state
        recursiveAccumulatorHex = acc
        operationCount = Int(DnisJson.int64(json["operationCount"]) ?? 0)
        settledAt = DnisJson.int64(json["settledAt"]) ?? 0
    }

    init(epochNumber: Int, genesisLeaf0Hex: String, prevEpochRootHex: String, stateRootHex: String, recursiveAccumulatorHex: String, operationCount: Int, settledAt: Int64) {
        self.epochNumber = epochNumber; self.genesisLeaf0Hex = genesisLeaf0Hex; self.prevEpochRootHex = prevEpochRootHex
        self.stateRootHex = stateRootHex; self.recursiveAccumulatorHex = recursiveAccumulatorHex
        self.operationCount = operationCount; self.settledAt = settledAt
    }
}

enum DnisRollup {
    static func hashNode(_ left: [UInt8], _ right: [UInt8]) -> [UInt8] {
        DnisPrimitives.sha3_256([0x01] + left + right)
    }

    static func verifyMerklePath(leafHashHex: String, path: [DnisMerkleStep], expectedRootHex: String) -> Bool {
        guard var acc = DnisHex.decode(leafHashHex), let expected = DnisHex.decode(expectedRootHex) else { return false }
        for step in path {
            guard let sibling = DnisHex.decode(step.siblingHex) else { return false }
            if step.position == "left" { acc = hashNode(sibling, acc) }
            else if step.position == "right" { acc = hashNode(acc, sibling) }
            else { return false }
        }
        return DnisPrimitives.constantTimeEqual(acc, expected)
    }

    /// Offline ZK acceptance check.
    /// Returns (settled, hardFailure, reason).
    static func verifyAcceptance(_ proof: DnisZkAcceptanceProof, epochHeader: DnisEpochHeader?) -> (settled: Bool, hardFailure: Bool, reason: String) {
        guard DnisGenesis.verifyCanonical() else {
            return (false, true, "Genesis Anchor constants failed offline recomputation")
        }
        if proof.version != 1 { return (false, true, "Unsupported ZK acceptance proof version") }
        if !verifyMerklePath(leafHashHex: proof.leafHashHex, path: proof.merklePath, expectedRootHex: proof.epochRootHex) {
            return (false, true, "Merkle inclusion path invalid")
        }
        // Genesis Leaf 0 anchoring: the first operation of epoch 1 sits at leaf index 1, so its
        // single left sibling must be the immutable MERKLE_GENESIS_ROOT.
        if proof.epochNumber == 1, proof.merklePath.count == 1, proof.merklePath[0].position == "left",
           !DnisPrimitives.constantTimeEqualHex(proof.merklePath[0].siblingHex, DnisGenesis.merkleRootHex) {
            return (false, true, "Epoch 1 Leaf 0 is not the Dec 23, 2026 MERKLE_GENESIS_ROOT")
        }
        let challenge = DnisPrimitives.domainHash("ElysiumX2/ZKAccept/Challenge/v1", [
            String(proof.epochNumber), proof.epochRootHex, proof.distributedId, proof.icFingerprintHex,
            proof.blindedOwnerHandleHex, proof.leafHashHex
        ])
        if !DnisPrimitives.constantTimeEqualHex(DnisHex.encode(challenge), proof.fiatShamirChallengeHex) {
            return (false, true, "Fiat-Shamir challenge mismatch")
        }
        guard let header = epochHeader else {
            // Parity with elysiumx2-dnis-container: with no local rollup attached the proof cannot be
            // settled locally, so an otherwise valid certificate shows Amber (pending epoch sync).
            return (false, false, "No local rollup engine attached (pending epoch sync)")
        }
        if header.epochNumber != proof.epochNumber { return (false, false, "Epoch \(proof.epochNumber) not settled") }
        if !DnisPrimitives.constantTimeEqualHex(header.genesisLeaf0Hex, DnisGenesis.merkleRootHex) {
            return (false, true, "Epoch header Leaf 0 is not the Dec 23, 2026 MERKLE_GENESIS_ROOT")
        }
        if !DnisPrimitives.constantTimeEqualHex(header.stateRootHex, proof.epochRootHex) {
            return (false, true, "Epoch state root mismatch")
        }
        let resp = DnisPrimitives.domainHash("ElysiumX2/ZKAccept/Response/v1", [
            proof.fiatShamirChallengeHex, header.recursiveAccumulatorHex, proof.icFingerprintHex, proof.blindedOwnerHandleHex
        ])
        if !DnisPrimitives.constantTimeEqualHex(DnisHex.encode(resp), proof.zkWitnessResponseHex) {
            return (false, true, "ZK witness response mismatch")
        }
        return (true, false, "Settled ZK acceptance proof verified")
    }
}

// MARK: - Internal High-Level ZK-TLS certificate + Green / Amber / Red padlock

struct DnisZkTlsCertificate {
    var version = 1
    var certSerialHex: String
    var distributedId: String
    var icFingerprintHex: String
    var swarmName: String
    var pchGlobalHex: String
    var pchNameHex: String
    var dualBindHex: String
    var notBefore: Int64
    var notAfter: Int64
    var ecdsaP384PublicKeyPem: String
    var hybridPublicKeyPem: String
    var hybridPqcPublicKeyHex: String
    var zkAcceptanceProof: DnisZkAcceptanceProof
    var ecdsaP384SignatureBase64: String
    var hybridBindingSignature: DnisHybridSignature
    var certFingerprintHex: String
    // CONTRACT-v2 §4.3 optional role-bound certificate fields
    var roleRecordDigestHex: String?
    var containerRole: String?
    var containerMode: String?
    var visibility: String?

    init?(json: [String: Any]) {
        guard let serial = json["certSerialHex"] as? String, let id = json["distributedId"] as? String,
              let ic = json["icFingerprintHex"] as? String, let swarm = json["swarmName"] as? String,
              let g = json["pchGlobalHex"] as? String, let n = json["pchNameHex"] as? String, let d = json["dualBindHex"] as? String,
              let nb = DnisJson.int64(json["notBefore"]), let na = DnisJson.int64(json["notAfter"]),
              let ec = json["ecdsaP384PublicKeyPem"] as? String, let hp = json["hybridPublicKeyPem"] as? String,
              let hq = json["hybridPqcPublicKeyHex"] as? String, let proofJ = json["zkAcceptanceProof"] as? [String: Any],
              let proof = DnisZkAcceptanceProof(json: proofJ), let sig = json["ecdsaP384SignatureBase64"] as? String,
              let bindJ = json["hybridBindingSignature"] as? [String: Any], let bind = DnisHybridSignature(json: bindJ),
              let fp = json["certFingerprintHex"] as? String else { return nil }
        version = Int(DnisJson.int64(json["version"]) ?? 1)
        certSerialHex = serial; distributedId = id; icFingerprintHex = ic; swarmName = swarm
        pchGlobalHex = g; pchNameHex = n; dualBindHex = d; notBefore = nb; notAfter = na
        ecdsaP384PublicKeyPem = ec; hybridPublicKeyPem = hp; hybridPqcPublicKeyHex = hq
        zkAcceptanceProof = proof; ecdsaP384SignatureBase64 = sig; hybridBindingSignature = bind; certFingerprintHex = fp
        roleRecordDigestHex = json["roleRecordDigestHex"] as? String
        containerRole = json["containerRole"] as? String
        containerMode = json["containerMode"] as? String
        visibility = json["visibility"] as? String
    }

    init(version: Int = 1, certSerialHex: String, distributedId: String, icFingerprintHex: String, swarmName: String, pchGlobalHex: String, pchNameHex: String, dualBindHex: String, notBefore: Int64, notAfter: Int64, ecdsaP384PublicKeyPem: String, hybridPublicKeyPem: String, hybridPqcPublicKeyHex: String, zkAcceptanceProof: DnisZkAcceptanceProof, ecdsaP384SignatureBase64: String, hybridBindingSignature: DnisHybridSignature, certFingerprintHex: String, roleRecordDigestHex: String? = nil, containerRole: String? = nil, containerMode: String? = nil, visibility: String? = nil) {
        self.version = version; self.certSerialHex = certSerialHex; self.distributedId = distributedId
        self.icFingerprintHex = icFingerprintHex; self.swarmName = swarmName; self.pchGlobalHex = pchGlobalHex
        self.pchNameHex = pchNameHex; self.dualBindHex = dualBindHex; self.notBefore = notBefore; self.notAfter = notAfter
        self.ecdsaP384PublicKeyPem = ecdsaP384PublicKeyPem; self.hybridPublicKeyPem = hybridPublicKeyPem
        self.hybridPqcPublicKeyHex = hybridPqcPublicKeyHex; self.zkAcceptanceProof = zkAcceptanceProof
        self.ecdsaP384SignatureBase64 = ecdsaP384SignatureBase64; self.hybridBindingSignature = hybridBindingSignature
        self.certFingerprintHex = certFingerprintHex; self.roleRecordDigestHex = roleRecordDigestHex
        self.containerRole = containerRole; self.containerMode = containerMode; self.visibility = visibility
    }

    static func parse(jsonText: String) -> DnisZkTlsCertificate? {
        guard let obj = (try? JSONSerialization.jsonObject(with: Data(jsonText.utf8))) as? [String: Any] else { return nil }
        if let inner = obj["certificate"] as? [String: Any] { return DnisZkTlsCertificate(json: inner) }
        return DnisZkTlsCertificate(json: obj)
    }
}

struct DnisPadlockChecks: Equatable {
    var ecdsaP384Valid = false
    var hybridBindingValid = false
    var dualMatchValid = false
    var icPinValid = false
    var timeWindowValid = false
    var zkRollupSettled = false
    var genesisAnchorValid = false
    var roleBindingValid = true
}

struct DnisPadlockResult {
    /// green | amber | red
    var lockState: String
    var reason: String
    var distributedId: String
    var icFingerprint: String
    var certFingerprint: String
    var checks: DnisPadlockChecks
}

enum DnisZkTls {
    static func tbsDigest(_ cert: DnisZkTlsCertificate) -> [UInt8] {
        let v1Fields = [
            cert.certSerialHex, cert.distributedId, cert.icFingerprintHex, cert.swarmName, cert.pchGlobalHex,
            cert.pchNameHex, cert.dualBindHex, String(cert.notBefore), String(cert.notAfter), cert.ecdsaP384PublicKeyPem,
            cert.hybridPublicKeyPem, cert.hybridPqcPublicKeyHex, String(cert.zkAcceptanceProof.epochNumber),
            cert.zkAcceptanceProof.epochRootHex, cert.zkAcceptanceProof.leafHashHex
        ]
        if let roleDigest = cert.roleRecordDigestHex, !roleDigest.isEmpty {
            return DnisPrimitives.domainHash("ElysiumX2/HighLevelZkTLS/TBS/v2", v1Fields + [
                roleDigest,
                cert.containerRole ?? "",
                cert.containerMode ?? "",
                cert.visibility ?? ""
            ])
        }
        return DnisPrimitives.domainHash("ElysiumX2/HighLevelZkTLS/TBS/v1", v1Fields)
    }

    /// Native browser verifier. The namespace follows the scheme (dnis-gopher for gopher, elysium-irc for IRC).
    static func verify(
        certificate cert: DnisZkTlsCertificate,
        expectedDistributedId: String,
        epochHeader: DnisEpochHeader? = nil,
        swarm: DnisSwarmConfig = .publicSwarm,
        namespace: DnisNamespace = .web,
        nowMs: Int64 = DnisPrimitives.nowMs()
    ) -> DnisPadlockResult {
        var checks = DnisPadlockChecks()
        checks.genesisAnchorValid = DnisGenesis.verifyCanonical()
        // Accept both the bare distributed ID and full scheme URLs (https://<id>/path, gopher://..., dnis://...).
        guard let canonical = DnisAddress.parse(expectedDistributedId)?.canonical ?? DnisAddress.normalizeDistributedId(expectedDistributedId) else {
            return DnisPadlockResult(lockState: "red", reason: "Invalid distributed address format", distributedId: expectedDistributedId, icFingerprint: cert.icFingerprintHex, certFingerprint: cert.certFingerprintHex, checks: checks)
        }
        let icBuf = DnisHex.decode(cert.icFingerprintHex) ?? []
        let proofIc = DnisHex.decode(cert.zkAcceptanceProof.icFingerprintHex) ?? []
        checks.icPinValid = icBuf.count == 64 && cert.distributedId == canonical
            && cert.zkAcceptanceProof.distributedId == canonical && DnisPrimitives.constantTimeEqual(icBuf, proofIc)

        if icBuf.count == 64, let dual = DnisPch.computeDualMatchBundle(swarm: swarm, namespace: namespace, distributedId: canonical, icFingerprint: icBuf, suiteId: cert.hybridBindingSignature.suiteId) {
            checks.dualMatchValid = DnisPrimitives.constantTimeEqualHex(DnisHex.encode(dual.pchGlobal), cert.pchGlobalHex)
                && DnisPrimitives.constantTimeEqualHex(DnisHex.encode(dual.pchName), cert.pchNameHex)
                && DnisPrimitives.constantTimeEqualHex(DnisHex.encode(dual.dualBind), cert.dualBindHex)
        }

        let tbs = tbsDigest(cert)
        checks.ecdsaP384Valid = DnisEcdsaP384.verify(publicKeyPem: cert.ecdsaP384PublicKeyPem, message: tbs, signatureBase64: cert.ecdsaP384SignatureBase64)
        checks.hybridBindingValid = DnisHybrid.verify(tbs, envelope: cert.hybridBindingSignature, classicalPublicKeyPem: cert.hybridPublicKeyPem, expectedPqcPublicKeyHex: cert.hybridPqcPublicKeyHex)
        checks.timeWindowValid = nowMs >= cert.notBefore - 60_000 && nowMs <= cert.notAfter
        let nearingExpiry = checks.timeWindowValid && cert.notAfter - nowMs < 7 * 86_400_000

        let rollup = DnisRollup.verifyAcceptance(cert.zkAcceptanceProof, epochHeader: epochHeader)
        checks.zkRollupSettled = rollup.settled

        if !checks.ecdsaP384Valid || !checks.hybridBindingValid || !checks.dualMatchValid || !checks.icPinValid || !checks.timeWindowValid || rollup.hardFailure || !checks.genesisAnchorValid {
            var reasons: [String] = []
            if !checks.icPinValid { reasons.append("512-bit IC pin or distributed ID mismatch") }
            if !checks.dualMatchValid { reasons.append("Dual-matched PCH_GLOBAL/PCH_NAME/DUAL_BIND mismatch") }
            if !checks.ecdsaP384Valid { reasons.append("ECDSA P-384 leaf signature invalid") }
            if !checks.hybridBindingValid { reasons.append("Hybrid Ed25519/ML-DSA-65 binding signature invalid") }
            if !checks.timeWindowValid { reasons.append("Certificate expired or not yet valid") }
            if rollup.hardFailure { reasons.append(rollup.reason) }
            if !checks.genesisAnchorValid { reasons.append("Genesis Anchor verification failed") }
            return DnisPadlockResult(lockState: "red", reason: reasons.joined(separator: "; "), distributedId: canonical, icFingerprint: cert.icFingerprintHex, certFingerprint: cert.certFingerprintHex, checks: checks)
        }
        if !checks.zkRollupSettled || nearingExpiry {
            return DnisPadlockResult(lockState: "amber", reason: !checks.zkRollupSettled ? rollup.reason : "High-Level ZK-TLS valid but expires within 7 days", distributedId: canonical, icFingerprint: cert.icFingerprintHex, certFingerprint: cert.certFingerprintHex, checks: checks)
        }
        return DnisPadlockResult(lockState: "green", reason: "ElysiumX² High-Level ZK-TLS verified (dual-matched PCH + ECDSA P-384 + hybrid PQC + settled ZK rollup)", distributedId: canonical, icFingerprint: cert.icFingerprintHex, certFingerprint: cert.certFingerprintHex, checks: checks)
    }
}

/// Local certificate store for distributed addresses (imported ZK-TLS certs + optional epoch headers).
final class DnisCertificateStore {
    static let shared = DnisCertificateStore()
    private var certs: [String: DnisZkTlsCertificate] = [:]
    private var headers: [String: DnisEpochHeader] = [:]
    private let mutex = NSLock()

    @discardableResult
    func importCertificate(jsonText: String) -> String? {
        guard let obj = (try? JSONSerialization.jsonObject(with: Data(jsonText.utf8))) as? [String: Any],
              let cert = DnisZkTlsCertificate.parse(jsonText: jsonText),
              let canonical = DnisAddress.normalizeDistributedId(cert.distributedId) else { return nil }
        mutex.lock(); defer { mutex.unlock() }
        certs[canonical] = cert
        if let h = obj["epochHeader"] as? [String: Any], let header = DnisEpochHeader(json: h) { headers[canonical] = header }
        return canonical
    }

    func certificate(for canonical: String) -> (DnisZkTlsCertificate, DnisEpochHeader?)? {
        mutex.lock(); defer { mutex.unlock() }
        guard let c = certs[canonical] else { return nil }
        return (c, headers[canonical])
    }

    func removeAll() {
        mutex.lock(); defer { mutex.unlock() }
        certs.removeAll(); headers.removeAll()
    }
}

/// Padlock evaluation for a distributed address as typed/navigated in the browser.
enum DnisPadlock {
    static func evaluate(address: String, store: DnisCertificateStore = .shared, daemon: DnisDaemonController = .shared, nowMs: Int64 = DnisPrimitives.nowMs()) -> DnisPadlockResult? {
        guard let parsed = DnisAddress.parse(address) else { return nil }
        guard let (cert, header) = store.certificate(for: parsed.canonical) else {
            var checks = DnisPadlockChecks()
            checks.genesisAnchorValid = DnisGenesis.verifyCanonical()
            return DnisPadlockResult(lockState: "amber", reason: "No Internal High-Level ZK-TLS certificate imported yet for \(parsed.canonical)", distributedId: parsed.canonical, icFingerprint: "", certFingerprint: "", checks: checks)
        }
        var result = DnisZkTls.verify(certificate: cert, expectedDistributedId: parsed.canonical, epochHeader: header, namespace: DnisNamespace.forScheme(parsed.scheme), nowMs: nowMs)
        let daemonOnline = InAppDnisDaemon.shared.isRunning || (daemon.enabled && daemon.reconnectState != "OFFLINE")
        if result.lockState == "green" && !daemonOnline {
            result.lockState = "amber"
            result.reason = daemon.enabled
                ? "ZK-TLS certificate valid; DNIS daemon is offline (fail-closed, zero clearnet fallback)"
                : "ZK-TLS certificate valid; optional DNIS daemon is off"
        }
        return result
    }
}

// MARK: - Optional DNIS daemon + Zero-IP-Leak Intermittent Reconnect & Resume Protocol
//
// DNIS has zero persistent network nodes. When the local daemon idles or loses connectivity the
// hosted site goes offline fail-closed with zero clearnet IP fallback.
//   OFFLINE -> VALIDATING_LOCAL -> REBUILDING_CLOVES -> ONLINE | SOLO_LOCAL

struct DnisLocalDaemonState {
    var distributedId: String
    var handle: String
    var icFingerprintHex: String
    var bhc: DnisBrowserHandshakeCertificate
    var ceremony: DnisIdentity.Ceremony
    var containerKeyPair: DnisHybridKeyPair
    var genesisAnchorHex: String
    var merkleGenesisRootHex: String
    var lastEpoch: Int
    var swarm: DnisSwarmConfig = .publicSwarm
    /// "2+2" (4 hops) or "3+3" (6 hops)
    var hopProfile: String = "2+2"
}

struct DnisSshBinding {
    var handle: String
    var distributedId: String
    var bindHost = "127.0.0.1"
    var port: Int
    var sshUser = "elysium"
    var identityFilePath: String
    var configFilePath: String
    var sshCommand: String
    var termuxProxyCommand: String
    var passwordAuthDisabled = true
}

/// Localhost-only (127.0.0.1:2222, 2223, ...) key-only SSH multiplexer.
final class DnisLocalhostSshMultiplexer {
    static let basePort = 2222
    private var nextPort = DnisLocalhostSshMultiplexer.basePort
    private var bindings: [String: DnisSshBinding] = [:]

    func allocateBinding(handle: String, distributedId: String, homeDir: String = "~") -> DnisSshBinding? {
        let clean = handle.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().map { ch -> Character in
            let s = ch.unicodeScalars.first!
            let ok = (s.value >= 0x61 && s.value <= 0x7a) || (s.value >= 0x30 && s.value <= 0x39) || s.value == 0x2d
            return ok ? ch : "-"
        }
        let cleanHandle = String(clean)
        guard let canonical = DnisAddress.normalizeDistributedId(distributedId) else { return nil }
        if var existing = bindings[cleanHandle] {
            if existing.distributedId == canonical { return existing }
            // Same label registered again with a new distributed ID: keep the port, rebind the ID.
            existing.distributedId = canonical
            existing.termuxProxyCommand = "dnis-termux proxy --id \(canonical) --port \(existing.port)"
            bindings[cleanHandle] = existing
            return existing
        }
        let port = nextPort
        nextPort += 1
        let config = "\(homeDir)/.ssh/config.d/elysium-\(cleanHandle).conf"
        let b = DnisSshBinding(
            handle: cleanHandle, distributedId: canonical, port: port,
            identityFilePath: "\(homeDir)/.ssh/elysium_\(cleanHandle)_ed25519",
            configFilePath: config,
            sshCommand: "ssh -F \(config) elysium-\(cleanHandle)",
            termuxProxyCommand: "dnis-termux proxy --id \(canonical) --port \(port)"
        )
        bindings[cleanHandle] = b
        return b
    }

    static func renderSshConfig(_ b: DnisSshBinding) -> String {
        [
            "# ElysiumX² DNIS Localhost-Only SSH Binding for \(b.distributedId)",
            "Host elysium-\(b.handle)",
            "  HostName \(b.bindHost)",
            "  Port \(b.port)",
            "  User \(b.sshUser)",
            "  IdentityFile \(b.identityFilePath)",
            "  IdentitiesOnly yes",
            "  PasswordAuthentication no",
            "  KbdInteractiveAuthentication no",
            "  StrictHostKeyChecking accept-new",
            "  ServerAliveInterval 20",
            "  ServerAliveCountMax 3",
            "  # Termux optional ProxyCommand: \(b.termuxProxyCommand)",
            ""
        ].joined(separator: "\n")
    }
}

struct DnisGarlicLease: Equatable {
    var leaseId: String
    var gatewayHopId: String
    var tunnelId: String
    var expiresAt: Int64
}

/// ChaCha20-Poly1305 encrypted 6-lease garlic lease set (parity with elysiumx2-dnis-container transport/garlic.ts).
struct DnisEncryptedLeaseSet: Equatable {
    var distributedId: String
    var dayBucket: String
    var publishedAt: Int64
    var expiresAt: Int64
    var leaseCount: Int
    var nonceHex: String
    var authTagHex: String
    var encryptedLeases: [UInt8]
}

struct DnisLeaseAnnouncement {
    var epoch: Int
    var distributedId: String
    var icFingerprintHex: String
    var genesisAnchorHex: String
    var leaseSet: DnisEncryptedLeaseSet
    var announcedAt: Int64
    var signature: DnisHybridSignature
}

struct DnisReconnectAudit {
    var state: String
    var stateHistory: [String]
    var socketsOpenedBeforeValidation: Int
    var clearnetProbesAttempted = 0
    var clearnetFallbackUsed = false
    var localValidationPassed: Bool
    var freshHopIds: [String]
    var epochBroadcast: DnisLeaseAnnouncement?
    var syntheticIpv4: String?
    var localhostSsh: DnisSshBinding?
    var soloBootstrapOperational: Bool
    var backoffMs: Int
    var reason: String
}

final class DnisReconnectManager {
    private(set) var state = "OFFLINE"
    private(set) var currentEpoch: Int
    private var reconnectAttempts = 0
    private(set) var activeHopIds: [String] = []
    private var bridgePins: [String: (ipv4: String, ic: String)] = [:]
    private var nextBridgeOffset = 0
    let sshMux: DnisLocalhostSshMultiplexer

    init(initialEpoch: Int = 1, sshMux: DnisLocalhostSshMultiplexer = DnisLocalhostSshMultiplexer()) {
        currentEpoch = initialEpoch
        self.sshMux = sshMux
    }

    /// Jittered exponential backoff (base 1s, max 60s, +/-25% jitter). Zero clearnet DNS/IP probes.
    static func computeJitteredBackoffMs(attempt: Int, baseMs: Double = 1000, maxMs: Double = 60_000, jitterFraction: Double = Double.random(in: 0..<1)) -> Int {
        let safe = Double(max(0, attempt))
        let exp = min(maxMs, baseMs * pow(2, safe))
        let clamped = max(0, min(1, jitterFraction))
        let factor = 0.75 + clamped * 0.5
        return Int((min(maxMs, exp * factor)).rounded())
    }

    /// Fail-closed idle/disconnect transition: drops active garlic hops immediately, zero clearnet fallback.
    @discardableResult
    func goOffline() -> String {
        activeHopIds = []
        state = "OFFLINE"
        return state
    }

    private func syntheticIpv4(for canonical: String, ic: String) -> String? {
        if let existing = bridgePins[canonical] {
            return existing.ic == ic ? existing.ipv4 : nil
        }
        let offset = nextBridgeOffset
        nextBridgeOffset += 1
        let third = offset / 254
        let fourth = (offset % 254) + 1
        let second = 64 + third / 256
        let ip = "100.\(second).\(third % 256).\(fourth)"
        bridgePins[canonical] = (ip, ic)
        return ip
    }

    func resumeFromLocalState(localState: DnisLocalDaemonState, onlinePeerCount: Int, nowMs: Int64 = DnisPrimitives.nowMs(), jitterFraction: Double? = nil) -> DnisReconnectAudit {
        var history = [state]
        let socketsBefore = 0
        let jitter = jitterFraction ?? Double.random(in: 0..<1)

        func failClosed(_ reason: String, _ hist: inout [String]) -> DnisReconnectAudit {
            state = "OFFLINE"
            hist.append(state)
            activeHopIds = []
            let backoff = DnisReconnectManager.computeJitteredBackoffMs(attempt: reconnectAttempts, jitterFraction: jitter)
            reconnectAttempts += 1
            return DnisReconnectAudit(state: state, stateHistory: hist, socketsOpenedBeforeValidation: socketsBefore, localValidationPassed: false, freshHopIds: [], soloBootstrapOperational: false, backoffMs: backoff, reason: reason)
        }

        // Step 1: VALIDATING_LOCAL — strictly before opening any network socket.
        state = "VALIDATING_LOCAL"
        history.append(state)

        let bhcCheck = DnisIdentity.verifyBrowserHandshake(localState.bhc, swarm: localState.swarm, nowMs: nowMs)
        if !bhcCheck.valid {
            return failClosed("FAIL_CLOSED_LOCAL_VALIDATION: Browser Handshake Certificate invalid (\(bhcCheck.reason))", &history)
        }
        let genesisCheck = DnisGenesis.verify(
            pchGlobal: DnisPch.computePchGlobal(localState.swarm, .rollup),
            presentedGenesisAnchorHex: localState.genesisAnchorHex,
            presentedMerkleGenesisRootHex: localState.merkleGenesisRootHex
        )
        if !genesisCheck.valid {
            return failClosed("FAIL_CLOSED_LOCAL_VALIDATION: \(genesisCheck.reason)", &history)
        }
        guard let icBuf = DnisHex.decode(localState.icFingerprintHex), icBuf.count == 64,
              let canonical = DnisAddress.normalizeDistributedId(localState.distributedId),
              let dual = DnisPch.computeDualMatchBundle(swarm: localState.swarm, namespace: .web, distributedId: canonical, icFingerprint: icBuf) else {
            return failClosed("FAIL_CLOSED_LOCAL_VALIDATION: Dual-match PCH or IC pin mismatch (malformed local state)", &history)
        }
        let dualOk = DnisPrimitives.constantTimeEqualHex(localState.ceremony.pchGlobalHex, DnisHex.encode(dual.pchGlobal))
            && DnisPrimitives.constantTimeEqualHex(localState.ceremony.pchNameHex, DnisHex.encode(dual.pchName))
            && DnisPrimitives.constantTimeEqualHex(localState.ceremony.dualBindHex, DnisHex.encode(dual.dualBind))
            && localState.ceremony.icFingerprintHex == localState.icFingerprintHex
            && localState.ceremony.distributedId == canonical
        if !dualOk {
            return failClosed("FAIL_CLOSED_LOCAL_VALIDATION: Dual-match PCH or IC pin mismatch (DUAL_BIND_MISMATCH)", &history)
        }

        // Step 2: REBUILDING_CLOVES — rotate fresh ephemeral garlic hops & rebind local bridge + SSH.
        state = "REBUILDING_CLOVES"
        history.append(state)
        let hopCount = localState.hopProfile == "3+3" ? 6 : 4
        let epochSeed = DnisHex.encode(DnisPrimitives.randomBytes(6))
        activeHopIds = (0..<hopCount).map { "ephemeral-hop-\(epochSeed)-\($0)" }
        let freshHopIds = activeHopIds
        guard let ipv4 = syntheticIpv4(for: canonical, ic: localState.icFingerprintHex) else {
            return failClosed("FAIL_CLOSED_LOCAL_VALIDATION: IDENTITY_PIN_MISMATCH on synthetic bridge", &history)
        }
        let ssh = sshMux.allocateBinding(handle: localState.handle, distributedId: canonical)

        // Step 3: SOLO_LOCAL vs ONLINE
        if onlinePeerCount <= 0 {
            state = "SOLO_LOCAL"
            history.append(state)
            let backoff = DnisReconnectManager.computeJitteredBackoffMs(attempt: reconnectAttempts, jitterFraction: jitter)
            reconnectAttempts += 1
            return DnisReconnectAudit(state: state, stateHistory: history, socketsOpenedBeforeValidation: socketsBefore, localValidationPassed: true, freshHopIds: freshHopIds, syntheticIpv4: ipv4, localhostSsh: ssh, soloBootstrapOperational: true, backoffMs: backoff, reason: "SOLO_LOCAL: 0 swarm peers online; silent jittered backoff active with zero clearnet probes while localhost BusyBox SSH & Solo Bootstrap remain operational")
        }

        currentEpoch = max(currentEpoch, localState.lastEpoch) + 1
        reconnectAttempts = 0
        let genesis = DnisGenesis.deriveSwarm(localState.swarm)
        guard let built = DnisReconnectManager.buildEncryptedLeaseSet(distributedId: localState.distributedId, icFingerprintHex: localState.icFingerprintHex, gatewayHopIds: freshHopIds, nowMs: nowMs) else {
            return failClosed("FAIL_CLOSED_LOCAL_VALIDATION: IDENTITY_PIN_MISMATCH on encrypted lease set", &history)
        }
        let leaseSet = built.leaseSet
        let digest = DnisPrimitives.domainHash("ElysiumX2/Reconnect/LeaseAnnounce/v1", [
            String(currentEpoch), localState.distributedId, localState.icFingerprintHex, genesis.genesisAnchorHex, leaseSet.dayBucket, leaseSet.nonceHex
        ])
        let signature = DnisHybrid.sign(digest, keyPair: localState.containerKeyPair)
        let announcement = DnisLeaseAnnouncement(epoch: currentEpoch, distributedId: localState.distributedId, icFingerprintHex: localState.icFingerprintHex, genesisAnchorHex: genesis.genesisAnchorHex, leaseSet: leaseSet, announcedAt: nowMs, signature: signature)
        state = "ONLINE"
        history.append(state)
        return DnisReconnectAudit(state: state, stateHistory: history, socketsOpenedBeforeValidation: socketsBefore, localValidationPassed: true, freshHopIds: freshHopIds, epochBroadcast: announcement, syntheticIpv4: ipv4, localhostSsh: ssh, soloBootstrapOperational: true, backoffMs: 0, reason: "ONLINE: Resumed at epoch \(currentEpoch) over \(hopCount) fresh ephemeral garlic hops with zero clearnet IP leakage")
    }

    static let leaseCount = 6
    static let leaseTtlMs: Int64 = 10 * 60 * 1000

    static func leasesJson(_ leases: [DnisGarlicLease]) -> String {
        "[" + leases.map { l in
            "{\"leaseId\":\(DnisJson.quote(l.leaseId)),\"gatewayHopId\":\(DnisJson.quote(l.gatewayHopId)),\"tunnelId\":\(DnisJson.quote(l.tunnelId)),\"expiresAt\":\(l.expiresAt)}"
        }.joined(separator: ",") + "]"
    }

    /// Builds the ChaCha20-Poly1305 encrypted lease set; its nonce is what the gossip lease announcement signs.
    static func buildEncryptedLeaseSet(distributedId: String, icFingerprintHex: String, gatewayHopIds: [String], nowMs: Int64 = DnisPrimitives.nowMs()) -> (leaseSet: DnisEncryptedLeaseSet, leases: [DnisGarlicLease])? {
        guard let ic = DnisHex.decode(icFingerprintHex) else { return nil }
        let dayBucket = utcDayBucket(nowMs)
        var leases: [DnisGarlicLease] = []
        for i in 0..<leaseCount {
            let leaseId = DnisHex.encode(Array(DnisPrimitives.domainHash("ElysiumX2/Lease", [distributedId, dayBucket, String(i)]).prefix(8)))
            let hop = gatewayHopIds.isEmpty ? "hop-\(i)" : gatewayHopIds[i % gatewayHopIds.count]
            leases.append(DnisGarlicLease(leaseId: leaseId, gatewayHopId: hop, tunnelId: DnisHex.encode(DnisPrimitives.randomBytes(8)), expiresAt: nowMs + leaseTtlMs))
        }
        let key = DnisPrimitives.hkdfSha3_256(ikm: ic, tag: "ElysiumX2/LeaseSet/DailyKey/v1", context: Array("\(distributedId):\(dayBucket)".utf8), length: 32)
        let nonce = DnisPrimitives.randomBytes(12)
        let sealed = Aead.chaSeal(key: key, nonce: nonce, plain: Array(leasesJson(leases).utf8), aad: Array("\(distributedId):\(dayBucket)".utf8))
        let set = DnisEncryptedLeaseSet(distributedId: distributedId, dayBucket: dayBucket, publishedAt: nowMs, expiresAt: nowMs + leaseTtlMs, leaseCount: leases.count, nonceHex: DnisHex.encode(nonce), authTagHex: DnisHex.encode(Array(sealed.suffix(16))), encryptedLeases: Array(sealed.dropLast(16)))
        return (set, leases)
    }

    /// Decrypts and authenticates a lease set; returns nil on authentication failure.
    static func decryptLeaseSet(_ leaseSet: DnisEncryptedLeaseSet, icFingerprintHex: String) -> [DnisGarlicLease]? {
        guard let ic = DnisHex.decode(icFingerprintHex), let nonce = DnisHex.decode(leaseSet.nonceHex), let tag = DnisHex.decode(leaseSet.authTagHex) else { return nil }
        let key = DnisPrimitives.hkdfSha3_256(ikm: ic, tag: "ElysiumX2/LeaseSet/DailyKey/v1", context: Array("\(leaseSet.distributedId):\(leaseSet.dayBucket)".utf8), length: 32)
        guard let plain = Aead.chaOpen(key: key, nonce: nonce, sealed: leaseSet.encryptedLeases + tag, aad: Array("\(leaseSet.distributedId):\(leaseSet.dayBucket)".utf8)),
              let arr = (try? JSONSerialization.jsonObject(with: Data(plain))) as? [[String: Any]] else { return nil }
        return arr.compactMap { o in
            guard let a = o["leaseId"] as? String, let b = o["gatewayHopId"] as? String, let c = o["tunnelId"] as? String, let d = DnisJson.int64(o["expiresAt"]) else { return nil }
            return DnisGarlicLease(leaseId: a, gatewayHopId: b, tunnelId: c, expiresAt: d)
        }
    }

    static func utcDayBucket(_ ms: Int64) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: Date(timeIntervalSince1970: Double(ms) / 1000))
    }

    /// Verify a received epoch lease announcement (hybrid signature + Genesis binding).
    static func verifyLeaseAnnouncement(_ a: DnisLeaseAnnouncement, containerPublicKeyPem: String, containerPqcPublicKeyHex: String) -> Bool {
        guard DnisPrimitives.constantTimeEqualHex(a.genesisAnchorHex, DnisGenesis.anchorHex) else { return false }
        let digest = DnisPrimitives.domainHash("ElysiumX2/Reconnect/LeaseAnnounce/v1", [
            String(a.epoch), a.distributedId, a.icFingerprintHex, a.genesisAnchorHex, a.leaseSet.dayBucket, a.leaseSet.nonceHex
        ])
        return DnisHybrid.verify(digest, envelope: a.signature, classicalPublicKeyPem: containerPublicKeyPem, expectedPqcPublicKeyHex: containerPqcPublicKeyHex)
    }
}

/// Browser-level optional DNIS daemon toggle. Off by default; persisted locally.
final class DnisDaemonController {
    static let shared = DnisDaemonController()
    static let defaultsKey = "elysiumx2.dnis.daemonEnabled"
    private let mutex = NSLock()
    private var enabledFlag: Bool
    let reconnect = DnisReconnectManager()
    private(set) var lastAudit: DnisReconnectAudit?
    var localState: DnisLocalDaemonState?

    init() {
        enabledFlag = UserDefaults.standard.bool(forKey: DnisDaemonController.defaultsKey)
    }

    var enabled: Bool {
        mutex.lock(); defer { mutex.unlock() }
        return enabledFlag
    }

    var reconnectState: String {
        mutex.lock(); defer { mutex.unlock() }
        return reconnect.state
    }

    /// Live confirmation: daemon is "running" only when enabled and the Genesis Anchor verifies offline.
    func setEnabled(_ on: Bool) {
        mutex.lock()
        enabledFlag = on
        mutex.unlock()
        UserDefaults.standard.set(on, forKey: DnisDaemonController.defaultsKey)
        if !on { goOffline() }
    }

    func goOffline() {
        mutex.lock(); defer { mutex.unlock() }
        reconnect.goOffline()
    }

    @discardableResult
    func resume(onlinePeerCount: Int) -> DnisReconnectAudit? {
        mutex.lock(); defer { mutex.unlock() }
        guard enabledFlag, let local = localState else { return nil }
        let audit = reconnect.resumeFromLocalState(localState: local, onlinePeerCount: onlinePeerCount)
        lastAudit = audit
        return audit
    }

    func confirmation() -> (running: Bool, message: String) {
        if let h = DnisOnboardingSession.shared.dnisHealth {
            if h.ok {
                return (true, "DNIS daemon confirmed running on 127.0.0.1:\(DnisGateway.routerPort) (HTTP 200).")
            } else {
                return (false, "DNIS daemon not responding on 127.0.0.1:\(DnisGateway.routerPort) (\(h.error ?? "unreachable")).")
            }
        }
        let genesisOk = DnisGenesis.verifyCanonical()
        if !enabled {
            return (false, "DNIS daemon not yet confirmed on 127.0.0.1:\(DnisGateway.routerPort). Press Run Daemon or Confirm Daemon.")
        }
        let st = reconnectState
        if genesisOk && (st == "ONLINE" || st == "SOLO_LOCAL") {
            return (true, "Local DNIS daemon confirmed running (\(st)) with Dec 23, 2026 Genesis Anchor verified (zero persistent network nodes required).")
        }
        if st == "OFFLINE" {
            return (false, "DNIS daemon toggle enabled; daemon is offline fail-closed (zero clearnet IP fallback) until local BHC / IC_container / PCHMessageStart / Genesis validation passes.")
        }
        return (false, "DNIS daemon toggle enabled; reconnect state \(st).")
    }
}

// MARK: - Guided 6-Step In-Browser Onboarding & BusyBox SSH Credential Pack

struct DnisNameCard {
    var containerHandle: String
    var distributedId: String
    var icShortFingerprint: String
    var localhostEndpoint: String
    var sshCommand: String
    var termuxCommand: String
    var sshConfigSnippet: String
    var tierMb: Int
    var flavor: String
}

struct DnisSshCredentialPack {
    /// Ed25519 SSH client private key (PKCS8 PEM) — saved locally for the user's SSH login.
    var clientPrivateKeyPem: String
    /// Ed25519 SSH client public key (SPKI PEM) — injected into BusyBox authorized_keys.
    var clientPublicKeyPem: String
    /// OpenSSH-format public key line for authorized_keys.
    var clientAuthorizedKeyLine: String
    /// SHA-256 pinned BusyBox SSH host key fingerprint ("SHA256:<base64>").
    var pinnedHostKeyFingerprint: String
    var binding: DnisSshBinding
    var sshConfigSnippet: String
    var nameCard: DnisNameCard
}

struct DnisImportDescriptor {
    let repository = "mickpister/elysiumx2-dnis-container"
    let repositoryUrl = "https://github.com/mickpister/elysiumx2-dnis-container"
    let branch = "main"
    var genesisAnchorHex: String
    var merkleGenesisRootHex: String
    var distributedId: String
    var issuedAt: Int64
    var descriptorDigestHex: String
    var signature: DnisHybridSignature
}

struct DnisOnboardingResult {
    // Step 1
    var daemonEnabledByUser: Bool
    var daemonRunning: Bool
    var daemonMessage: String
    var genesisVerified: Bool
    // Step 2
    var networkToken: DnisBrowserHandshakeBundle
    // Step 3
    var distributedId: String
    var icFingerprintHex: String
    var pchGlobalHex: String
    var pchNameHex: String
    var dualBindHex: String
    var ceremony: DnisIdentity.Ceremony
    var containerKeyPair: DnisHybridKeyPair
    var delegation: DnisIdentity.OwnerDelegation?
    let centralRegistryQueried = false
    let persistentNodesRequired = false
    // Step 4
    var importDescriptor: DnisImportDescriptor
    // Step 5
    var sshCredentials: DnisSshCredentialPack
    // Step 6
    var flavorAlias: String
    var canonicalFlavor: String
    var installCommand: String
}

enum DnisOnboarding {
    static let flavorAliases = ["alpine", "void", "debian", "ubuntu", "devuan"]
    static let flavorMap: [String: String] = [
        "alpine": "alpine", "void": "void-musl", "debian": "debian-slim", "ubuntu": "ubuntu-minimal", "devuan": "devuan-slim"
    ]
    static let tierSizes = [150, 250, 500]

    static func canonicalFlavor(_ alias: String) -> String? { flavorMap[alias.lowercased()] }

    /// Step 6: ready-to-paste install command for inside the BusyBox SSH shell.
    static func installCommand(flavor alias: String, webStack: String = "nginx", mailStack: String = "none") -> String? {
        guard let canonical = canonicalFlavor(alias) else { return nil }
        return "./scripts/elysium-install.sh \(canonical) \(webStack) \(mailStack)"
    }

    /// OpenSSH wire-format public key blob: string "ssh-ed25519" || string key.
    static func sshEd25519Blob(_ pub: [UInt8]) -> [UInt8] {
        let name = Array("ssh-ed25519".utf8)
        func str(_ b: [UInt8]) -> [UInt8] {
            [UInt8(b.count >> 24), UInt8((b.count >> 16) & 0xff), UInt8((b.count >> 8) & 0xff), UInt8(b.count & 0xff)] + b
        }
        return str(name) + str(pub)
    }

    /// Step 5: complete BusyBox SSH Ed25519 credential bundle.
    static func sshCredentialPack(handle: String, distributedId: String, icFingerprintHex: String, tierMb: Int, flavor: String, mux: DnisLocalhostSshMultiplexer) -> DnisSshCredentialPack? {
        guard let binding = mux.allocateBinding(handle: handle, distributedId: distributedId) else { return nil }
        let clientSeed = DnisEd25519.generateSeed()
        let clientPub = DnisEd25519.publicKey(seed: clientSeed)
        let hostSeed = DnisEd25519.generateSeed()
        let hostPub = DnisEd25519.publicKey(seed: hostSeed)
        let hostDer = DnisPem.ed25519SpkiPrefix + hostPub
        let fp = "SHA256:" + Data(DnisPrimitives.sha256(hostDer)).base64EncodedString().replacingOccurrences(of: "=", with: "")
        let config = DnisLocalhostSshMultiplexer.renderSshConfig(binding)
        let card = DnisNameCard(
            containerHandle: "elysium-\(binding.handle)",
            distributedId: binding.distributedId,
            icShortFingerprint: String(icFingerprintHex.prefix(16)),
            localhostEndpoint: "\(binding.bindHost):\(binding.port)",
            sshCommand: binding.sshCommand,
            termuxCommand: "ssh -o ProxyCommand=\"\(binding.termuxProxyCommand)\" \(binding.sshUser)@\(binding.distributedId)",
            sshConfigSnippet: config,
            tierMb: tierMb,
            flavor: flavor
        )
        return DnisSshCredentialPack(
            clientPrivateKeyPem: DnisPem.ed25519PrivatePem(seed: clientSeed),
            clientPublicKeyPem: DnisPem.ed25519PublicPem(clientPub),
            clientAuthorizedKeyLine: "ssh-ed25519 " + Data(sshEd25519Blob(clientPub)).base64EncodedString() + " elysium-\(binding.handle)",
            pinnedHostKeyFingerprint: fp,
            binding: binding,
            sshConfigSnippet: config,
            nameCard: card
        )
    }

    /// Runs the complete guided flow offline with zero central registries and zero persistent nodes.
    static func run(
        label: String,
        tierMb: Int = 250,
        flavor: String = "alpine",
        daemon: DnisDaemonController = .shared,
        sshMux: DnisLocalhostSshMultiplexer = DnisLocalhostSshMultiplexer(),
        powDifficultyBits: Int = 10,
        kdfCost: Int = 1024,
        webStack: String = "nginx",
        mailStack: String = "none"
    ) -> DnisOnboardingResult? {
        guard let canonicalFlavor = canonicalFlavor(flavor), tierSizes.contains(tierMb) else { return nil }
        let swarm = DnisSwarmConfig.publicSwarm

        // Step 1: optional DNIS daemon toggle & live confirmation
        let confirm = daemon.confirmation()
        let genesisOk = DnisGenesis.verifyCanonical()

        // Step 2: network-wide token issuance (Browser Handshake Certificate)
        let token = DnisIdentity.createBrowserHandshake(swarm: swarm)

        // Step 3: cryptographic self-unique DNIS name registration
        guard let bundle = DnisIdentity.runBusyBoxPowCeremony(label: label, bhc: token.certificate, swarm: swarm, powDifficultyBits: powDifficultyBits, kdfCost: kdfCost) else { return nil }
        let delegation = DnisIdentity.createOwnerDelegation(bhc: token, ceremony: bundle.ceremony, ownerBlindingFactorHex: bundle.ownerBlindingFactorHex)
        let genesis = DnisGenesis.deriveSwarm(swarm)
        guard let ic = DnisHex.decode(bundle.ceremony.icFingerprintHex),
              let dual = DnisPch.computeDualMatchBundle(swarm: swarm, namespace: .web, distributedId: bundle.ceremony.distributedId, icFingerprint: ic) else { return nil }

        // Step 4: signed in-browser import descriptor for mickpister/elysiumx2-dnis-container
        let issuedAt = DnisPrimitives.nowMs()
        let digest = DnisPrimitives.domainHash("ElysiumX2/Onboarding/ImportDescriptor/v1", [
            "mickpister/elysiumx2-dnis-container", "main", genesis.genesisAnchorHex, genesis.merkleGenesisRootHex,
            bundle.ceremony.distributedId, String(issuedAt)
        ])
        let digestHex = DnisHex.encode(digest)
        let descriptor = DnisImportDescriptor(
            genesisAnchorHex: genesis.genesisAnchorHex, merkleGenesisRootHex: genesis.merkleGenesisRootHex,
            distributedId: bundle.ceremony.distributedId, issuedAt: issuedAt, descriptorDigestHex: digestHex,
            signature: DnisHybrid.sign(Array(digestHex.utf8), keyPair: token.privateKeyPair)
        )

        // Step 5: complete BusyBox SSH credential pack
        guard let ssh = sshCredentialPack(handle: label, distributedId: bundle.ceremony.distributedId, icFingerprintHex: bundle.ceremony.icFingerprintHex, tierMb: tierMb, flavor: canonicalFlavor, mux: sshMux) else { return nil }

        // Step 6: ready-to-paste flavor install command
        let command = installCommand(flavor: flavor, webStack: webStack, mailStack: mailStack) ?? ""

        // Persist the local daemon state so the reconnect protocol can resume local-first.
        daemon.localState = DnisLocalDaemonState(
            distributedId: bundle.ceremony.distributedId, handle: bundle.ceremony.label, icFingerprintHex: bundle.ceremony.icFingerprintHex,
            bhc: token.certificate, ceremony: bundle.ceremony, containerKeyPair: bundle.containerKeyPair,
            genesisAnchorHex: genesis.genesisAnchorHex, merkleGenesisRootHex: genesis.merkleGenesisRootHex, lastEpoch: 1
        )

        return DnisOnboardingResult(
            daemonEnabledByUser: daemon.enabled, daemonRunning: confirm.running, daemonMessage: confirm.message, genesisVerified: genesisOk,
            networkToken: token,
            distributedId: bundle.ceremony.distributedId, icFingerprintHex: bundle.ceremony.icFingerprintHex,
            pchGlobalHex: DnisHex.encode(dual.pchGlobal), pchNameHex: DnisHex.encode(dual.pchName), dualBindHex: DnisHex.encode(dual.dualBind),
            ceremony: bundle.ceremony, containerKeyPair: bundle.containerKeyPair, delegation: delegation,
            importDescriptor: descriptor, sshCredentials: ssh,
            flavorAlias: flavor.lowercased(), canonicalFlavor: canonicalFlavor, installCommand: command
        )
    }

    static func verifyImportDescriptor(_ d: DnisImportDescriptor, bhc: DnisBrowserHandshakeCertificate) -> Bool {
        let digest = DnisPrimitives.domainHash("ElysiumX2/Onboarding/ImportDescriptor/v1", [
            d.repository, d.branch, d.genesisAnchorHex, d.merkleGenesisRootHex, d.distributedId, String(d.issuedAt)
        ])
        guard DnisPrimitives.constantTimeEqualHex(DnisHex.encode(digest), d.descriptorDigestHex),
              DnisPrimitives.constantTimeEqualHex(d.genesisAnchorHex, DnisGenesis.anchorHex),
              DnisPrimitives.constantTimeEqualHex(d.merkleGenesisRootHex, DnisGenesis.merkleRootHex) else { return false }
        return DnisHybrid.verify(Array(d.descriptorDigestHex.utf8), envelope: d.signature, classicalPublicKeyPem: bhc.classicalPublicKeyPem, expectedPqcPublicKeyHex: bhc.pqcPublicKeyHex)
    }
}

/// Holds the latest guided onboarding run for the elysium://dnis page.
final class DnisOnboardingSession {
    static let shared = DnisOnboardingSession()
    private let mutex = NSLock()
    private var latest: DnisOnboardingResult?
    private var lastError: String?
    let sshMux = DnisLocalhostSshMultiplexer()
    var selectedFlavor = "alpine"
    var selectedTier = 250

    // Wizard overhaul: user checkmarks for the "All Modules Go" Connect gate, plus native side effects.
    var moduleChecks: [Bool] = Array(repeating: false, count: DnisWizard.modules.count)
    var connectStatus: String?
    var pendingExport: DnisExportFile?
    var pendingClipboardScript: String?
    var scrollToWizardScript = false
    var lastExportNote: String?

    var allModulesChecked: Bool { moduleChecks.allSatisfy { $0 } }

    func takePendingExport() -> DnisExportFile? {
        mutex.lock(); defer { mutex.unlock() }
        let e = pendingExport
        pendingExport = nil
        return e
    }

    func takePendingClipboardScript() -> String? {
        mutex.lock(); defer { mutex.unlock() }
        let c = pendingClipboardScript
        pendingClipboardScript = nil
        return c
    }

    struct PendingConfirmation: Equatable {
        let action: String
        let label: String?
    }

    static let mainTabId = "main"

    struct PendingExternalPrompt: Equatable {
        let origin: String
        let action: String
        let url: String
        let tabId: String
    }

    private var _pendingConfirmation: PendingConfirmation?
    private var _pendingExternalPrompts: [String: PendingExternalPrompt] = [:]
    var activeTabId: String = DnisOnboardingSession.mainTabId

    var dnisHealth: DnisGateway.HealthResult?
    var ircHealth: DnisGateway.HealthResult?
    var zkDiscoverable: Bool?
    var discoverabilityNote: String?
    var vpnActive: Bool = false
    var proxyActive: Bool = false
    var ircLabel: String = IrcWizard.defaultLabel
    var ircPort: Int = DnisGateway.ircPort
    var daemonStatusNote: String?
    var pendingRoleSelection: String?
    var pendingModeSelection: String?
    var pendingVisibilitySelection: String?
    var showDeleteContainerConfirm: Bool = false
    var ircStatusNote: String?
    var pendingStartInAppDaemon: Bool = false
    var pendingOpenIshFallback: String?
    var pendingPollTarget: String?
    var pendingOpenUrl: String?

    func takePendingOpenIshFallback() -> String? {
        mutex.lock(); defer { mutex.unlock() }
        let s = pendingOpenIshFallback; pendingOpenIshFallback = nil; return s
    }

    func takePendingPollTarget() -> String? {
        mutex.lock(); defer { mutex.unlock() }
        let s = pendingPollTarget; pendingPollTarget = nil; return s
    }

    func takePendingOpenUrl() -> String? {
        mutex.lock(); defer { mutex.unlock() }
        let s = pendingOpenUrl; pendingOpenUrl = nil; return s
    }

    @discardableResult
    func probeDnisHealth() -> DnisGateway.HealthResult {
        let h = DnisGateway.dnisHealth()
        mutex.lock()
        dnisHealth = h
        if h.ok {
            if let disc = h.payload?["zkDiscoverable"] as? Bool { zkDiscoverable = disc }
            daemonStatusNote = "Confirmed live on 127.0.0.1:\(DnisGateway.routerPort) (HTTP 200)."
        } else {
            daemonStatusNote = "Daemon not reachable on 127.0.0.1:\(DnisGateway.routerPort): \(h.error ?? "no response")"
        }
        mutex.unlock()
        if h.ok { DnisDaemonController.shared.setEnabled(true) }
        return h
    }

    @discardableResult
    func probeIrcHealth() -> DnisGateway.HealthResult {
        let h = DnisGateway.ircHealth()
        mutex.lock()
        ircHealth = h
        ircStatusNote = h.ok
            ? "Confirmed live on 127.0.0.1:\(DnisGateway.ircPort) (HTTP 200)."
            : "IRC daemon not reachable on 127.0.0.1:\(DnisGateway.ircPort): \(h.error ?? "no response")"
        mutex.unlock()
        return h
    }

    func refreshGatewayState() {
        let h = probeDnisHealth()
        if h.ok && zkDiscoverable == nil {
            zkDiscoverable = DnisGateway.getDiscoverability()
        }
    }

    var pendingConfirmation: PendingConfirmation? {
        get { mutex.lock(); defer { mutex.unlock() }; return _pendingConfirmation }
        set { mutex.lock(); defer { mutex.unlock() }; _pendingConfirmation = newValue }
    }

    var pendingExternalPrompt: PendingExternalPrompt? {
        get { mutex.lock(); defer { mutex.unlock() }; return _pendingExternalPrompts[activeTabId] }
        set {
            mutex.lock(); defer { mutex.unlock() }
            if let v = newValue { _pendingExternalPrompts[activeTabId] = v } else { _pendingExternalPrompts.removeValue(forKey: activeTabId) }
        }
    }

    func pendingExternalPromptFor(_ tabId: String) -> PendingExternalPrompt? {
        mutex.lock(); defer { mutex.unlock() }
        return _pendingExternalPrompts[tabId]
    }

    func requestExternalPrompt(origin: String, action: String, url: String, tabId: String? = nil) {
        let sanitized = DnisActionGuard.stripExternalConfirmation(url)
        if DnisActionGuard.isExportAction(sanitized) { return }
        mutex.lock(); defer { mutex.unlock() }
        let targetTab = tabId ?? activeTabId
        _pendingExternalPrompts[targetTab] = PendingExternalPrompt(origin: origin, action: action, url: sanitized, tabId: targetTab)
    }

    func resetWizard() {
        mutex.lock(); defer { mutex.unlock() }
        moduleChecks = Array(repeating: false, count: DnisWizard.modules.count)
        connectStatus = nil
        pendingExport = nil
        pendingClipboardScript = nil
        scrollToWizardScript = false
        lastExportNote = nil
        latest = nil
        lastError = nil
        _pendingConfirmation = nil
        _pendingExternalPrompts.removeAll()
    }

    var result: DnisOnboardingResult? {
        mutex.lock(); defer { mutex.unlock() }
        return latest
    }

    var error: String? {
        mutex.lock(); defer { mutex.unlock() }
        return lastError
    }

    func register(label: String) {
        let r = DnisOnboarding.run(label: label, tierMb: selectedTier, flavor: selectedFlavor, sshMux: sshMux)
        mutex.lock(); defer { mutex.unlock() }
        latest = r
        lastError = r == nil ? "Invalid label '\(label)'. Use 1–32 lowercase letters, digits or hyphens." : nil
    }

    func selectFlavor(_ f: String) {
        guard DnisOnboarding.flavorAliases.contains(f) else { return }
        mutex.lock(); defer { mutex.unlock() }
        selectedFlavor = f
        if var r = latest, let cmd = DnisOnboarding.installCommand(flavor: f), let canonical = DnisOnboarding.canonicalFlavor(f) {
            r.flavorAlias = f
            r.canonicalFlavor = canonical
            r.installCommand = cmd
            r.sshCredentials.nameCard.flavor = canonical
            latest = r
        }
    }

    func selectTier(_ t: Int) {
        guard DnisOnboarding.tierSizes.contains(t) else { return }
        mutex.lock(); defer { mutex.unlock() }
        selectedTier = t
        if var r = latest {
            r.sshCredentials.nameCard.tierMb = t
            latest = r
        }
    }

    static func escapeHtml(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
    }


    private func wizardAct(_ token: String, _ query: String) -> String {
        "elysium://dnis?token=\(DnisOnboardingSession.escapeHtml(token))&amp;\(query)"
    }

    private func preparationBannerHtml() -> String {
        let e = DnisOnboardingSession.escapeHtml
        return "<div class='card' style='border:2px solid #c47b00'><h3 style='color:#c47b00'>&#9888; The browser prepares parameters only — it does not build the container</h3><p><strong>\(e(DnisWizard.upfrontBanner))</strong></p><p class='muted'>\(e(DnisWizard.preparationNotice))</p></div>"
    }

    private func exportButtonsHtml(_ token: String) -> String {
        "<div class='dnis-btn-row'><a class='dnis-btn primary' href='\(wizardAct(token, "action=export&amp;what=private"))'>Export Private Key</a><a class='dnis-btn' href='\(wizardAct(token, "action=export&amp;what=public"))'>Export Public Key (.pub)</a><a class='dnis-btn' href='\(wizardAct(token, "action=export&amp;what=script"))'>Export Complete Script (.sh)</a></div>"
    }

    private func placementGuideHtml(_ label: String) -> String {
        let e = DnisOnboardingSession.escapeHtml
        let l = (try? DnisWizard.sanitizeLabel(label)) ?? "dnis"
        var h = "<h3>Where each key and file goes in iSH Shell</h3><p class='muted'>The Wizard Complete Script places all of these automatically. If you exported the files yourself, put them here:</p><table style='width:100%;border-collapse:collapse;font-size:12px'>"
        for g in DnisWizard.keyPlacementGuide(label) {
            h += "<tr><td style='vertical-align:top;padding:4px 6px 4px 0'><strong>\(e(g.title))</strong><br><span class='muted'>\(e(g.purpose))</span></td><td style='vertical-align:top;padding:4px 0'><code>\(e(g.path))</code><br><span class='muted'>\(e(g.permissions))</span></td></tr>"
        }
        h += "</table><p class='muted'>Also run <code>chmod 700 ~/.ssh ~/.ssh/config.d</code>. Private key &rarr; <code>~/.ssh/elysium_\(e(l))_ed25519</code>; public key &rarr; <code>~/.ssh/elysium_\(e(l))_ed25519.pub</code> and the container's <code>authorized_keys</code>. Tip: in iSH, the Files app can reach iSH files under On My iPhone/iPad &rsaquo; iSH.</p>"
        return h
    }

    private func moduleChecklistHtml(_ token: String) -> String {
        let e = DnisOnboardingSession.escapeHtml
        var h = "<div class='card' id='modules'><h3>Module Checklist · All Modules Go</h3><p class='muted'>Check off each module yourself. The Connect button unlocks only when every module is checkmarked. Checking modules does not build anything: the local container is built only when you run the Wizard Complete Script in iSH Shell.</p>"
        for (i, m) in DnisWizard.modules.enumerated() {
            let n = i + 1
            if moduleChecks[i] {
                h += "<p><a href='\(wizardAct(token, "action=module&amp;m=\(n)&amp;checked=0"))' style='color:#1f8a3b;font-weight:700'>&#9745;</a> \(e(m))</p>"
            } else {
                h += "<p><a href='\(wizardAct(token, "action=module&amp;m=\(n)&amp;checked=1"))'>&#9744;</a> \(e(m))</p>"
            }
        }
        let count = moduleChecks.filter { $0 }.count
        if allModulesChecked && result != nil {
            h += "<p><a href='\(wizardAct(token, "action=connect"))' style='display:inline-block;padding:8px 14px;border-radius:999px;background:#1f8a3b;color:#fff;font-weight:700'>All Modules Go — Connect</a></p>"
        } else {
            h += "<p><span aria-disabled='true' style='display:inline-block;padding:8px 14px;border-radius:999px;opacity:.5;border:1px solid #888'>Connect (locked — \(count)/\(DnisWizard.modules.count) modules checked)</span></p>"
        }
        if let st = connectStatus {
            h += "<p style='color:#1f8a3b;font-weight:700'>\(e(st))</p><p class='muted'>The Wizard Complete Script was copied to the clipboard and is shown below. Nothing is listening on 127.0.0.1:\(result?.sshCredentials.binding.port ?? 2222) until the script has run in iSH Shell.</p>"
        }
        h += "</div>"
        return h
    }

    private func wizardCompleteScriptHtml(_ token: String) -> String {
        let e = DnisOnboardingSession.escapeHtml
        let highlight = scrollToWizardScript || connectStatus != nil
        scrollToWizardScript = false
        var h = "<div class='card' id='wizard-complete-script'\(highlight ? " style='border:2px solid #1f8a3b'" : "")><h3>Wizard Complete Script · iSH Shell (iOS)</h3>"
        h += "<div style='border:2px solid #c62828;border-radius:8px;padding:8px;margin:6px 0'><strong style='color:#e5534b'>\(e(DnisWizard.clipboardWarning))</strong></div>"
        guard let r = result else {
            h += "<p class='muted'>Available after Steps 2 &amp; 3. Once your DNIS identity, SSH keys and container parameters are prepared, the single all-inclusive iSH Shell script appears here for copy-paste.</p></div>"
            return h
        }
        let p = DnisWizard.paramsFor(r, flavor: selectedFlavor, tierMb: r.sshCredentials.nameCard.tierMb)
        let script = DnisWizard.buildScript(p)
        h += "<p>This one script installs iSH (Alpine) dependencies (<code>openssh git nodejs npm busybox curl tar</code>), places your SSH keys and config, clones and builds <code>elysiumx2-dnis-container</code>, writes your prepared container parameters, starts the localhost <code>127.0.0.1:\(p.port)</code> SSH listener, and connects. Copy it and paste it into iSH Shell, or export it as <code>\(e(DnisWizard.scriptFilename(p.label)))</code>. Termux is Android-only; on iOS the equivalent terminal is iSH Shell (Alpine Linux, uses <code>apk</code>).</p>"
        h += "<div class='dnis-btn-row'><a class='dnis-btn primary' href='\(wizardAct(token, "action=copy-script"))'>Copy Complete Script</a><a class='dnis-btn' href='\(wizardAct(token, "action=export&amp;what=script"))'>Export .sh</a></div>"
        if let note = lastExportNote { h += "<p style='color:#1f8a3b'>\(e(note))</p>" }
        h += "<pre id='wizard-script-text'>\(e(script))</pre>"
        h += "<p class='muted'>Prefer files? Save <code>\(e(DnisWizard.scriptFilename(p.label)))</code> with Export .sh into the iSH folder in the Files app, then in iSH run <code>sh /root/\(e(DnisWizard.scriptFilename(p.label)))</code> (files saved under iSH's Documents appear in its home or /root depending on your iSH version; use <code>ls</code> to locate it).</p>"
        h += "</div>"
        return h
    }

    /// HTML body for elysium://dnis (GUI toggle + 6 guided steps).
    func renderHtml(currentAddress: String?, actionToken: String = DnisActionGuard.token()) -> String {
        let e = DnisOnboardingSession.escapeHtml
        let daemon = DnisDaemonController.shared
        let confirm = daemon.confirmation()
        let genesis = DnisGenesis.deriveSwarm()
        var html = """
        <div class="card">
          <div class="badge">DNIS · Distributed Address Network ID</div>
          <h3>Optional DNIS Daemon &amp; BusyBox Container Onboarding</h3>
          <p class="muted">Additive to normal web surfing and the existing PQC overlay / Certbot lock tiers. Pure distributed network IDs use the form <code>&lt;label&gt;.&lt;14-char-Base58-ID&gt;</code> over <code>https://</code>, <code>gopher://</code>, <code>elysium-irc://</code> and <code>dnis://</code>. DNIS has no persistent network nodes and no central registry.</p>
          <p><strong>Genesis statement:</strong> \(e(genesis.statement))</p>
          <p style="word-break:break-all"><strong>GENESIS_ANCHOR:</strong> <code>\(genesis.genesisAnchorHex)</code><br><strong>MERKLE_GENESIS_ROOT (Leaf 0):</strong> <code>\(genesis.merkleGenesisRootHex)</code><br><strong>Offline verification:</strong> \(DnisGenesis.verifyCanonical() ? "✅ verified" : "❌ failed")</p>
        </div>
        """
        if let addr = currentAddress, let parsed = DnisAddress.parse(addr), let pad = DnisPadlock.evaluate(address: addr) {
            html += """
            <div class="card"><h3>DNIS ZK-TLS Padlock for \(e(parsed.canonical))</h3>
            <p>State: <strong style="color:\(pad.lockState)">\(pad.lockState.uppercased())</strong> — \(e(pad.reason))</p></div>
            """
        }
        if let rejected = DnisActionGuard.lastRejected {
            html += "<div class='card'><p style='color:#e5534b'><strong>DNIS action refused (\(e(rejected))).</strong> State-changing DNIS actions are accepted only from this internal page with its session action token.</p></div>"
        }
        if let prompt = pendingExternalPrompt {
            html += "<div class='card' id='dnis-external-prompt' style='border:2px solid #c47b00'><h3 style='color:#c47b00'>External website requested a DNIS action</h3><p>Website <code>\(e(prompt.origin))</code> asked to run DNIS action <strong>\(e(prompt.action))</strong>. Key export is never allowed from websites.</p><p><a href='\(wizardAct(actionToken, "action=approve-external"))'><strong>Allow</strong></a> · <a href='\(wizardAct(actionToken, "action=deny-external"))'>Cancel</a></p></div>"
        }
        if let conf = pendingConfirmation {
            let currentId = result?.distributedId ?? "current identity"
            let verb = conf.action == "reset" ? "reset and clear" : "replace"
            let confirmQuery: String
            if conf.action == "reset" {
                confirmQuery = "action=reset&amp;confirmed=1"
            } else {
                let enc = (conf.label ?? "").addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? (conf.label ?? "")
                confirmQuery = "register=1&amp;label=\(e(enc))&amp;confirmed=1"
            }
            html += "<div class='card' id='dnis-replace-confirm' style='border:2px solid #c62828'><h3 style='color:#e5534b'>Confirm replacing existing DNIS identity</h3><p>You already have an active DNIS identity (<code>\(e(currentId))</code>). Continuing will \(verb) your existing keys and credentials. Export your keys first if you want to keep a backup.</p>\(exportButtonsHtml(actionToken))<p><a href='\(wizardAct(actionToken, confirmQuery))'><strong>Confirm \(conf.action == "reset" ? "Reset Identity" : "Replace Identity")</strong></a> · <a href='\(wizardAct(actionToken, "action=cancel-confirm"))'>Cancel</a></p></div>"
        }
        html += vpnWarningHtml()
        html += discoverabilityToggleHtml(actionToken)
        html += "<p><a href='elysium://irc'><strong>Open isolated BusyBox IRC container wizard (elysium://irc)</strong></a></p>"
        html += preparationBannerHtml()
        let r = result
        let liveOk = dnisHealth?.ok == true
        let bgOn = InAppDnisDaemon.shared.keepAliveBackground
        html += """
        <div class="card">
          <h3>Step 1 · DNIS Daemon (In-App + iSH Fallback)</h3>
          <p>Live /health (127.0.0.1:17777): <strong style="color:\(liveOk ? "#1F8A3B" : "#e5534b")">\(liveOk ? "CONFIRMED RUNNING (HTTP 200)" : "NOT REACHABLE")</strong> · Clearnet IP fallback: <strong>disabled</strong></p>
          <p class="muted">\(e(confirm.message))</p>
          \(daemonStatusNote.map { "<p class='muted'>" + e($0) + "</p>" } ?? "")
          <div class="dnis-btn-row">
            <a class="dnis-btn primary" href="\(wizardAct(actionToken, "action=run-daemon"))">Run Daemon</a>
            <a class="dnis-btn" href="\(wizardAct(actionToken, "action=confirm-daemon"))">Confirm Daemon</a>
            <a class="dnis-btn" href="\(wizardAct(actionToken, "action=refresh-status"))">Refresh status</a>
          </div>
          <p>
            Keep daemon running in background: <strong>\(bgOn ? "ON" : "OFF (default)")</strong> —
            <a href="\(wizardAct(actionToken, "action=toggle-bg-keepalive&amp;enabled=" + (bgOn ? "0" : "1")))">\(bgOn ? "Turn OFF" : "Turn ON")</a>
          </p>
          <p class="muted">Battery note: keeping the daemon active in background uses extra battery on sideloaded iOS. When OFF, ElysiumX² uses iOS BGAppRefreshTask to renew temporary Zero-Knowledge liveness proofs automatically.</p>
          <div class="dnis-btn-row">
            <a class="dnis-btn" href="\(wizardAct(actionToken, "action=run-ish-fallback"))">Open iSH (fallback)</a>
            <a class="dnis-btn" href="\(wizardAct(actionToken, "action=export&amp;what=script"))">Export install.sh</a>
            <a class="dnis-btn" href="\(wizardAct(actionToken, "action=copy-script"))">Copy script</a>
          </div>
          <p class="muted">Primary mode runs the DNIS &amp; IRC daemon automatically inside ElysiumX². iSH fallback (iOS forbids one app from auto-launching another app's process): tapping Open iSH copies <code>install.sh</code> and opens iSH — paste into <code>install.sh</code> and run <code>sh install.sh</code>, then press Confirm Daemon.</p>
        """
        if let a = daemon.lastAudit, daemon.enabled {
            html += "<pre>state history: \(e(a.stateHistory.joined(separator: " → ")))\nsockets opened before local validation: \(a.socketsOpenedBeforeValidation)\nclearnet probes: \(a.clearnetProbesAttempted) · clearnet fallback: \(a.clearnetFallbackUsed)\nfresh ephemeral garlic hops: \(a.freshHopIds.count)\nbackoff: \(a.backoffMs) ms\n\(e(a.reason))</pre>"
        }
        html += "</div>"

        let dmn = InAppDnisDaemon.shared
        let curRole = dmn.containerRole
        let curMode = dmn.containerMode
        let curVis = dmn.visibility
        let assignedBanner = dmn.activeRoleRecord?.alreadyAssignedBanner ?? ""
        let pendingRole = pendingRoleSelection ?? curRole
        let pendingMode = pendingModeSelection ?? curMode
        let pendingVis = pendingVisibilitySelection ?? curVis
        html += """
        <div class="card">
          <h3>Format Container Role &amp; Visibility</h3>
          \(assignedBanner.isEmpty ? "" : "<p style='color:#1f8a3b'><strong>" + e(assignedBanner) + "</strong></p>")
          <p><strong>Format container as:</strong></p>
          <div class="dnis-btn-row">
            <a class="dnis-btn \(pendingRole == "irc-forum" ? "primary" : "")" href="\(wizardAct(actionToken, "action=select-role&amp;role=irc-forum&amp;mode=irc-forum&amp;visibility=" + pendingVis))">\(pendingRole == "irc-forum" ? "✓ " : "")1) IRC chat forum</a>
            <a class="dnis-btn \(pendingRole == "linux-kernel" ? "primary" : "")" href="\(wizardAct(actionToken, "action=select-role&amp;role=linux-kernel&amp;mode=" + (pendingMode == "private-desktop" ? "private-desktop" : "web-server") + "&amp;visibility=" + (pendingMode == "private-desktop" ? "private" : pendingVis)))">\(pendingRole == "linux-kernel" ? "✓ " : "")2) Linux kernel</a>
          </div>
        """
        if pendingRole == "linux-kernel" {
            html += """
          <p><strong>Linux kernel mode:</strong></p>
          <div class="dnis-btn-row">
            <a class="dnis-btn \(pendingMode == "web-server" ? "primary" : "")" href="\(wizardAct(actionToken, "action=select-role&amp;role=linux-kernel&amp;mode=web-server&amp;visibility=" + pendingVis))">\(pendingMode == "web-server" ? "☑ " : "☐ ")Web server (public site)</a>
            <a class="dnis-btn \(pendingMode == "private-desktop" ? "primary" : "")" href="\(wizardAct(actionToken, "action=select-role&amp;role=linux-kernel&amp;mode=private-desktop&amp;visibility=private"))">\(pendingMode == "private-desktop" ? "☑ " : "☐ ")Private container (desktop environment, owner-only, VNC-style)</a>
          </div>
          """
        }
        let visHtml: String
        if pendingMode == "private-desktop" {
            visHtml = "<span class='muted'>Private container mode is always Private (owner-only).</span>"
        } else {
            let pubCls = pendingVis == "public" ? "dnis-btn primary" : "dnis-btn"
            let privCls = pendingVis == "private" ? "dnis-btn primary" : "dnis-btn"
            let pubUrl = wizardAct(actionToken, "action=select-role&amp;role=\(pendingRole)&amp;mode=\(pendingMode)&amp;visibility=public")
            let privUrl = wizardAct(actionToken, "action=select-role&amp;role=\(pendingRole)&amp;mode=\(pendingMode)&amp;visibility=private")
            let pubLbl = pendingVis == "public" ? "✓ Public" : "Public"
            let privLbl = pendingVis == "private" ? "✓ Private (owner-only)" : "Private (owner-only)"
            visHtml = "<a class='\(pubCls)' href='\(pubUrl)'>\(pubLbl)</a><a class='\(privCls)' href='\(privUrl)'>\(privLbl)</a>"
        }
        html += "<p><strong>Visibility:</strong></p><div class='dnis-btn-row'>" + visHtml + "</div>"
        if dmn.roleVerified && (pendingRole != curRole || pendingMode != curMode || pendingVis != curVis) {
            html += """
          <div class="card" style="border:1px solid #c47b00;margin-top:8px">
            <p><strong>Reformat confirmation required:</strong> Changing from <code>\(e(curRole))/\(e(curMode)) (\(e(curVis)))</code> to <code>\(e(pendingRole))/\(e(pendingMode)) (\(e(pendingVis)))</code> exports a key backup snapshot and signs sequence + 1.</p>
            <div class="dnis-btn-row">
              <a class="dnis-btn" href="\(wizardAct(actionToken, "action=export&amp;what=private"))">Export keys first</a>
              <a class="dnis-btn primary" href="\(wizardAct(actionToken, "action=set-role&amp;role=" + pendingRole + "&amp;mode=" + pendingMode + "&amp;visibility=" + pendingVis + "&amp;reformat=1&amp;confirm=1"))">Confirm Reformat</a>
            </div>
          </div>
          """
        }
        html += """
          <p class="muted">Active signed role: <code>\(e(curRole))/\(e(curMode))</code> · Visibility: <code>\(e(curVis))</code> · Role signature: <strong>\(dmn.roleVerified ? "Verified (Ed25519+ML-DSA-65)" : "Unverified")</strong>. Containers persist across app restarts in Application Support + Keychain.</p>
          \(Self.persistentContainersCardHtml(actionToken: actionToken, confirmingDelete: showDeleteContainerConfirm))
        """
        html += """
        </div>
        """
        html += """
        <div class="card">
          <h3>Step 2 &amp; 3 · Network-Wide Token + Cryptographic DNIS Name</h3>
          <form action="elysium://dnis" method="get">
            <input type="hidden" name="token" value="\(DnisOnboardingSession.escapeHtml(actionToken))">
            <input type="hidden" name="register" value="1">
            <input name="label" placeholder="Choose a label, e.g. johnsmith" maxlength="32" style="padding:8px;min-width:220px">
            <button type="submit" style="padding:8px 14px">Issue token &amp; register name</button>
          </form>
          <p class="muted">The full address <code>&lt;label&gt;.&lt;14-char-Base58-ID&gt;</code> is cryptographically bound to your PCHMessageStart, PoW and IC_container, so it is self-unique without any registry lookup.</p>
        """
        if let err = error { html += "<p style='color:#e5534b'>\(e(err))</p>" }
        if let r {
            html += """
            <p><strong>Step 2 · Browser Handshake Certificate (network-wide token):</strong> <code>\(e(r.networkToken.certificate.bhcId))</code> · self-signature \(DnisIdentity.verifyBrowserHandshake(r.networkToken.certificate).valid ? "✅ verified" : "❌ invalid")</p>
            <p style="word-break:break-all"><strong>Step 3 · Distributed address:</strong> <code>\(e(r.distributedId))</code>\(UserDefaults.standard.bool(forKey: "elysium_developer_mode") ? "<br>IC_container (512-bit): <code>\(e(r.icFingerprintHex))</code><br>PCH_NAME: <code>\(e(r.pchNameHex))</code><br>DUAL_BIND: <code>\(e(r.dualBindHex))</code><br>PoW nonce: \(r.ceremony.powNonce) (\(r.ceremony.powDifficultyBits)-bit) · ceremony binding \(DnisIdentity.verifyCeremonyBinding(r.ceremony) ? "✅" : "❌")" : "")<br>Central registry queried: no · Persistent nodes required: no</p>
            """
        }
        html += "</div>"

        if let r {
            let d = r.importDescriptor
            html += """
            <div class="card">
              <h3>Step 4 · Container Repository Parameters (Signed Import of elysiumx2-dnis-container)</h3>
              <p class="muted"><strong>Parameters prepared — not yet built on device.</strong> The repository is cloned and built only when the Wizard Complete Script runs in iSH Shell.</p>
              <p>Repository: <a href="\(d.repositoryUrl)">\(d.repository)</a> (branch <code>\(d.branch)</code>)</p>
              <p style="word-break:break-all">Descriptor digest: <code>\(d.descriptorDigestHex)</code><br>Signature: \(DnisOnboarding.verifyImportDescriptor(d, bhc: r.networkToken.certificate) ? "✅ hybrid-signed by your network-wide token" : "❌")<br>Bound to: <code>\(e(d.distributedId))</code></p>
            </div>
            """
            let c = r.sshCredentials
            html += """
            <div class="card">
              <h3>Step 5 · Complete BusyBox localhost SSH Credential Pack (parameters)</h3>
              <p>Tier:
            """
            for t in DnisOnboarding.tierSizes {
                html += " <a href='elysium://dnis?token=\(DnisOnboardingSession.escapeHtml(actionToken))&tier=\(t)'>\(t == c.nameCard.tierMb ? "<strong>[\(t) MB]</strong>" : "\(t) MB")</a>"
            }
            html += """
              </p>
              <p>Pinned BusyBox host key: <code>\(e(c.pinnedHostKeyFingerprint))</code><br>Endpoint: <code>\(e(c.nameCard.localhostEndpoint))</code> (key-only, password authentication disabled)</p>
              <p><strong>Container Name Card</strong></p>
              <pre>container: \(e(c.nameCard.containerHandle))\ndistributed ID: \(e(c.nameCard.distributedId))\nIC short fingerprint: \(e(c.nameCard.icShortFingerprint))\nlocalhost endpoint: \(e(c.nameCard.localhostEndpoint))\nssh: \(e(c.nameCard.sshCommand))\ntier: \(c.nameCard.tierMb) MB · flavor: \(e(c.nameCard.flavor))</pre>
              <p><strong>SSH config</strong></p><pre>\(e(c.sshConfigSnippet))</pre>
              <p><strong>Client public key</strong></p><pre>\(e(c.clientPublicKeyPem))</pre>
              <p><strong>Client private key (keep local)</strong></p>\(exportButtonsHtml(actionToken))<pre>\(e(c.clientPrivateKeyPem))</pre>
              <p class="muted"><strong>SSH keys &amp; config prepared — run the Wizard Complete Script below to install, build, and start <code>127.0.0.1:\(c.binding.port)</code>.</strong> Nothing is listening on that port yet.</p>
              \(placementGuideHtml(r.distributedId.split(separator: ".").first.map(String.init) ?? "dnis"))
            </div>
            <div class="card">
              <h3>Step 6 · Install Your Linux Flavor Inside BusyBox SSH</h3>
              <p>
            """
            for f in DnisOnboarding.flavorAliases {
                html += " <a href='elysium://dnis?token=\(DnisOnboardingSession.escapeHtml(actionToken))&flavor=\(f)'>\(f == r.flavorAlias ? "<strong>[\(f)]</strong>" : f)</a>"
            }
            html += """
              </p>
              <p>Copy and paste inside the BusyBox SSH shell:</p>
              <pre>\(e(r.installCommand))</pre>
            </div>
            """
        }
        html += moduleChecklistHtml(actionToken)
        html += wizardCompleteScriptHtml(actionToken)
        html += "<p><a href='\(wizardAct(actionToken, "action=reset"))'>Reset DNIS onboarding</a> · <a href='https://github.com/mickpister/elysiumx2-dnis-container'>DNIS container repository</a></p>"
        return html
    }

    func vpnWarningHtml() -> String {
        let e = DnisOnboardingSession.escapeHtml
        let active = vpnActive || proxyActive
        let border = active ? "2px solid #c62828" : "1px solid #c47b00"
        let title = (vpnActive && proxyActive) ? "⚠ VPN and Proxy Detected" : (vpnActive ? "⚠ Active VPN Detected" : (proxyActive ? "⚠ Active Proxy Detected" : "VPN / Proxy Notice"))
        return "<div class='card' id='vpn-proxy-warning' style='border:\(border)'><h3 style='color:\(active ? "#e5534b" : "#c47b00")'>\(title)</h3><p>\(e(DnisGateway.vpnWarningText))</p></div>"
    }

    func discoverabilityToggleHtml(_ actionToken: String) -> String {
        let e = DnisOnboardingSession.escapeHtml
        let stateStr: String
        switch zkDiscoverable {
        case .some(true): stateStr = "Yes (discoverable)"
        case .some(false): stateStr = "No (local / direct-invite only)"
        case .none: stateStr = "unknown (local DNIS router not reachable)"
        }
        return """
        <div class="card" id="zk-discoverability">
          <h3>\(e(DnisGateway.discoverabilityToggleLabel))</h3>
          <p>Current state: <strong>\(stateStr)</strong></p>
          <p>
            <a href="\(wizardAct(actionToken, "action=discoverability&amp;approved=1"))"><strong>Yes</strong></a> ·
            <a href="\(wizardAct(actionToken, "action=discoverability&amp;approved=0"))"><strong>No</strong></a> ·
            <a href="\(wizardAct(actionToken, "action=discoverability-refresh"))">Refresh</a>
          </p>
          \(discoverabilityNote.map { "<p class='muted'>" + e($0) + "</p>" } ?? "")
          <p class="muted">Choosing Yes lets this node broadcast ZK-verified liveness and its node address through gossip; choosing No keeps it local / direct-invite only. <a href="\(DnisGateway.discoverabilityWikiUrl)">Learn more: Zero-Knowledge Discoverability and Gossip</a></p>
        </div>
        """
    }

    /// INT-GUI2: "Assigned Persistent Containers" list with per-container auto-restart status and Delete button +
    /// warning card, matching Android DnisPages.kt (PLAN-v2 §1b).
    static func wizardActStatic(_ token: String, _ query: String) -> String {
        "elysium://dnis?token=\(DnisOnboardingSession.escapeHtml(token))&amp;\(query)"
    }

    static func persistentContainersCardHtml(actionToken: String, confirmingDelete: Bool) -> String {
        let e = DnisOnboardingSession.escapeHtml
        let st = InAppDnisDaemon.shared.persistentContainerStatus()
        guard st.assigned else {
            if st.status.hasPrefix("Deleted") {
                return "<div class='card' id='persistent-containers'><h3>Assigned Persistent Containers</h3><p class='muted'>" + e(st.status) + "</p></div>"
            }
            return ""
        }
        let statusHtml = st.running
            ? "<span style='color:#1f8a3b;font-weight:700'>" + e(st.status) + "</span>"
            : "<span class='muted'>" + e(st.status) + "</span>"
        var h = "<div class='card' id='persistent-containers'><h3>Assigned Persistent Containers</h3>"
        h += "<p><strong>" + e(st.role + "/" + st.mode) + "</strong> (" + e(st.visibility) + ") · <code>elysium://" + e(st.nodeAddress) + ".elysium</code> · " + statusHtml + " "
        h += "<a class='dnis-btn' style='border-color:#c62828;color:#e5534b' href='" + wizardActStatic(actionToken, "action=prompt-delete-container") + "'>Delete container</a></p>"
        if confirmingDelete {
            h += "<div class='card' id='delete-container-warning' style='border:2px solid #c62828;margin-top:8px'>"
            h += "<p style='color:#e5534b'><strong>This permanently deletes " + e(st.role + "/" + st.mode) + " at " + e(st.nodeAddress) + ", its keys and data. Export keys first?</strong></p>"
            h += "<div class='dnis-btn-row'>"
            h += "<a class='dnis-btn' href='" + wizardActStatic(actionToken, "action=export&amp;what=private") + "'>Export keys</a>"
            h += "<a class='dnis-btn' style='background:#c62828;border-color:#c62828;color:#fff' href='" + wizardActStatic(actionToken, "action=confirm-delete-container") + "'>Delete permanently</a>"
            h += "<a class='dnis-btn' href='" + wizardActStatic(actionToken, "action=cancel-delete-container") + "'>Cancel</a>"
            h += "</div></div>"
        }
        h += "</div>"
        return h
    }

    func renderIrcWizardHtml(status: DnisGateway.IrcStatus, actionToken: String = DnisActionGuard.token()) -> String {
        let e = DnisOnboardingSession.escapeHtml
        func ircAct(_ q: String) -> String { "elysium://irc?token=\(e(actionToken))&amp;\(q)" }
        let healthy = (status.health?.ok == true) || status.running
        var html = vpnWarningHtml()
        if let err = lastError { html += "<div class='card' style='color:#e5534b'>\(e(err))</div>" }
        if let note = lastExportNote { html += "<div class='card' style='color:#1F8A3B'>\(e(note))</div>" }
        html += """
        <div class="card" style="border:2px solid #c47b00">
          <h3 style="color:#c47b00">⚠ \(e(IrcWizard.preparationNotice))</h3>
        </div>
        <div class="card">
          <h3>Isolated BusyBox IRC Container</h3>
          <p>Container root: <code>~/\(IrcWizard.containerDirname)/\(e(ircLabel))/busybox-root/</code> (completely separate from <code>~/.elysiumx2-dnis/&lt;label&gt;</code>).</p>
          <p>Node address: <code>\(e(IrcWizard.hostAddress(ircLabel)))</code></p>
          <p><strong>\(e(IrcWizard.soleAdminNotice))</strong></p>
          <p>\(e(IrcWizard.volatileFilesNotice))</p>
        </div>
        <div class="card">
          <h3>IRC Daemon Control &amp; Status (127.0.0.1:\(ircPort))</h3>
          <p>\(healthy ? "<strong style='color:#1F8A3B'>✓ IRC container confirmed running (HTTP 200).</strong>" : "<strong style='color:#e5534b'>" + e(status.health?.error ?? "No IRC container responding on 127.0.0.1:\(ircPort) yet.") + "</strong>")</p>
          \(ircStatusNote.map { "<p class='muted'>" + e($0) + "</p>" } ?? "")
          <p>
            <a href="\(ircAct("action=irc-run-daemon"))"><strong>Run Daemon</strong></a> ·
            <a href="\(ircAct("action=irc-confirm-daemon"))"><strong>Confirm Daemon</strong></a> ·
            <a href="\(ircAct("action=irc-refresh"))">Refresh status</a>
            \(healthy ? " · <a href='" + ircAct("action=irc-open-chat") + "'><strong>Open IRC Chat</strong></a>" : "")
          </p>
          <p>
            <a href="\(ircAct("action=irc-run-ish"))">Open iSH (fallback)</a> ·
            <a href="\(ircAct("action=irc-export-script"))">Export install.sh</a> ·
            <a href="\(ircAct("action=irc-copy-script"))">Copy script</a>
          </p>
          <ol class="muted">
            <li>Primary mode runs the isolated IRC daemon automatically inside ElysiumX².</li>
            <li>iSH fallback: tap Open iSH (copies <code>install.sh</code> and opens iSH), or tap Export install.sh / Copy script.</li>
            <li>In iSH Shell run: <code>cat &gt; install.sh</code>, paste, Ctrl-D, then <code>sh install.sh</code>, and press Confirm Daemon.</li>
          </ol>
        </div>
        <div class="card">
          <h3>Prepare IRC Parameters</h3>
          <form action="elysium://irc" method="get">
            <input type="hidden" name="token" value="\(e(actionToken))">
            <input type="hidden" name="action" value="irc-prepare">
            <input name="label" value="\(e(ircLabel))" placeholder="label">
            <input name="port" value="\(ircPort)">
            <button type="submit">Prepare</button>
          </form>
        </div>
        <div class="card">
          <h3>IRC install.sh (iOS - iSH Fallback)</h3>
          <pre>\(e(IrcWizard.buildIshScript(label: ircLabel, port: ircPort)))</pre>
        </div>
        <p><a href="elysium://dnis">Back to DNIS &amp; BusyBox onboarding</a></p>
        """
        return html
    }

    func handleWizardAction(_ action: String, _ v: (String) -> String?) {
        let session = self
        switch action {
        case "module":
            let idx = (Int(v("m") ?? "") ?? 0) - 1
            mutex.lock()
            if moduleChecks.indices.contains(idx) {
                moduleChecks[idx] = v("checked") != "0"
                connectStatus = nil
            }
            mutex.unlock()
        case "connect":
            mutex.lock()
            let r = latest
            let all = moduleChecks.allSatisfy { $0 }
            if let r, all {
                let p = DnisWizard.paramsFor(r, flavor: selectedFlavor, tierMb: r.sshCredentials.nameCard.tierMb)
                pendingClipboardScript = DnisWizard.buildScript(p)
                scrollToWizardScript = true
                connectStatus = "All modules go — paste into iSH Shell to build, start 127.0.0.1:\(p.port), and connect"
                lastError = nil
            } else if r == nil {
                lastError = "Register a cryptographic DNIS name first (Steps 2 & 3) so the container parameters can be prepared."
            } else {
                lastError = "Check off every module first. Connect unlocks only when all modules are checkmarked."
            }
            mutex.unlock()
            _ = session
        case "copy-script":
            mutex.lock()
            if let r = latest {
                pendingClipboardScript = DnisWizard.buildScript(DnisWizard.paramsFor(r, flavor: selectedFlavor, tierMb: r.sshCredentials.nameCard.tierMb))
                lastExportNote = "Wizard Complete Script copied. Paste it into iSH Shell, then clear your clipboard and keyboard / OS clipboard history."
            } else {
                lastError = "Register a cryptographic DNIS name first (Steps 2 & 3)."
            }
            mutex.unlock()
        case "export":
            mutex.lock()
            if let f = DnisWizard.exportFile(v("what"), latest, flavor: selectedFlavor, tierMb: latest?.sshCredentials.nameCard.tierMb ?? selectedTier) {
                pendingExport = f
                lastExportNote = "Choose Save to Files (or another app) in the share sheet to save \(f.filename)."
            } else {
                lastError = "Nothing to export yet. Register a cryptographic DNIS name first (Steps 2 & 3)."
            }
            mutex.unlock()
        case "reset":
            if result != nil && v("confirmed") != "1" {
                pendingConfirmation = PendingConfirmation(action: "reset", label: nil)
                return
            }
            resetWizard()
        case "cancel-confirm":
            pendingConfirmation = nil
        case "approve-external":
            let prompt = pendingExternalPrompt
            pendingExternalPrompt = nil
            if let prompt, !DnisActionGuard.isExportAction(prompt.url) {
                handle(url: DnisActionGuard.stripExternalConfirmation(prompt.url))
            }
        case "deny-external":
            pendingExternalPrompt = nil
        case "run-daemon":
            pendingStartInAppDaemon = true
            pendingPollTarget = "dnis"
            daemonStatusNote = "Starting in-app DNIS & IRC daemon (127.0.0.1:17777 / 17780) and polling /health..."
        case "select-role":
            pendingRoleSelection = v("role")
            pendingModeSelection = v("mode")
            pendingVisibilitySelection = v("visibility")
        case "set-role":
            let role = v("role") ?? "linux-kernel"
            let mode = v("mode") ?? "web-server"
            let vis = v("visibility") ?? "public"
            let reformat = v("reformat") == "1"
            let confirm = v("confirm") == "1"
            let res = InAppDnisDaemon.shared.updateContainerRole(role: role, mode: mode, visibility: vis, reformat: reformat, confirmReformat: confirm)
            daemonStatusNote = res.message
            if res.ok && !res.alreadyAssigned {
                pendingRoleSelection = nil; pendingModeSelection = nil; pendingVisibilitySelection = nil
            }
        case "prompt-delete-container":
            showDeleteContainerConfirm = true
        case "cancel-delete-container":
            showDeleteContainerConfirm = false
        case "confirm-delete-container":
            showDeleteContainerConfirm = false
            let delRes = InAppDnisDaemon.shared.deleteContainerWithSignedTombstone()
            daemonStatusNote = delRes.message
                case "confirm-daemon", "refresh-status":
            _ = probeDnisHealth()
        case "toggle-bg-keepalive":
            InAppDnisDaemon.shared.keepAliveBackground = (v("enabled") == "1")
            daemonStatusNote = InAppDnisDaemon.shared.keepAliveBackground
                ? "Background keep-alive enabled (uses extra battery on sideloaded iOS)."
                : "Background keep-alive disabled; BGAppRefreshTask renews ZK liveness proofs."
        case "run-ish-fallback":
            let script: String
            if let r = result {
                script = DnisWizard.buildScript(DnisWizard.paramsFor(r, flavor: selectedFlavor, tierMb: r.sshCredentials.nameCard.tierMb))
            } else {
                script = "curl -fsSL https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-container/main/scripts/install.sh | sh"
            }
            pendingClipboardScript = script
            pendingOpenIshFallback = script
            pendingPollTarget = "dnis"
            daemonStatusNote = "Copied install.sh and opening iSH (iOS cannot auto-run another app's process). Run sh install.sh in iSH, then wait for /health."
        case "discoverability":
            let approved = v("approved") == "1"
            let res = DnisGateway.setDiscoverability(approved)
            zkDiscoverable = res ?? DnisGateway.getDiscoverability()
            if let res {
                discoverabilityNote = res ? "Approved Network Discoverability over Zero-Knowledge: Yes" : "Approved Network Discoverability over Zero-Knowledge: No"
            } else {
                discoverabilityNote = "Local DNIS router at 127.0.0.1:17777 is not reachable; discoverability was not changed."
            }
        case "discoverability-refresh":
            zkDiscoverable = DnisGateway.getDiscoverability()
            discoverabilityNote = zkDiscoverable == nil ? "Local DNIS router at 127.0.0.1:17777 is not reachable." : nil
        case "irc-prepare":
            ircLabel = IrcWizard.sanitizeLabel(v("label") ?? ircLabel)
            ircPort = IrcWizard.normalizePort(v("port").flatMap { Int($0) })
        case "irc-run-daemon":
            pendingStartInAppDaemon = true
            pendingPollTarget = "irc"
            ircStatusNote = "Starting in-app isolated IRC daemon (127.0.0.1:\(ircPort)) and polling /health..."
        case "irc-confirm-daemon", "irc-refresh":
            _ = probeIrcHealth()
        case "irc-run-ish":
            let script = IrcWizard.buildIshScript(label: ircLabel, port: ircPort)
            pendingClipboardScript = script
            pendingOpenIshFallback = script
            pendingPollTarget = "irc"
            ircStatusNote = "Copied IRC install.sh and opening iSH (iOS cannot auto-run another app's process)."
        case "irc-copy-script":
            pendingClipboardScript = IrcWizard.buildIshScript(label: ircLabel, port: ircPort)
            lastExportNote = "IRC install.sh copied. Paste into iSH if using the external fallback, then clear your clipboard."
        case "irc-export-script":
            pendingExport = IrcWizard.exportInstallScript(label: ircLabel, port: ircPort)
            lastExportNote = "Choose Save to Files in the share sheet to save the IRC install.sh."
        case "irc-open-chat":
            let h = probeIrcHealth()
            if h.ok {
                if let hostAddr = h.payload?["hostAddress"] as? String, !hostAddr.isEmpty {
                    pendingOpenUrl = "elysium-irc://\(hostAddr)/"
                } else {
                    pendingOpenUrl = "http://127.0.0.1:\(ircPort)/"
                }
            } else {
                lastError = "IRC daemon is not responding on 127.0.0.1:\(ircPort). Press Run Daemon first."
            }
        default:
            break
        }
    }

    /// Handle elysium://dnis query actions from the GUI.
    func handle(url: String) {
        guard let items = URLComponents(string: url)?.queryItems else { return }
        func v(_ n: String) -> String? { items.first(where: { $0.name == n })?.value }
        if let d = v("daemon") { DnisDaemonController.shared.setEnabled(d == "on") }
        if v("offline") == "1" { DnisDaemonController.shared.goOffline() }
        if let rc = v("reconnect") { DnisDaemonController.shared.resume(onlinePeerCount: rc == "peers" ? 3 : 0) }
        if let f = v("flavor") { selectFlavor(f.lowercased()) }
        if let t = v("tier"), let n = Int(t) { selectTier(n) }
        if v("register") == "1", let label = v("label"), !label.isEmpty {
            if result != nil && v("confirmed") != "1" {
                pendingConfirmation = PendingConfirmation(action: "register", label: label)
            } else {
                pendingConfirmation = nil
                register(label: label)
            }
        }
        // Wizard overhaul actions (already authorized by the T11 session token guard before handle() runs).
        if let a = v("action") { handleWizardAction(a, v) }
        if let cert = v("cert"), let decoded = cert.removingPercentEncoding { DnisCertificateStore.shared.importCertificate(jsonText: decoded) }
    }
}

/// DNIS page rendering for a navigated distributed address (fail-closed when the daemon is off/offline).
enum DnisSiteRenderer {
    /// INT-GUI2: removes daemon-rendered technical detail (role digest, ZK liveness epoch, developer-only blocks)
    /// from end-user pages. Called only when Developer Mode is off.
    static func stripDeveloperOnlyHtml(_ html: String) -> String {
        var out = html
        let patterns = [
            #"<p class='dnis-dev-only' data-dnis-dev='1'>[\s\S]*?</p>"#,
            #"<p[^>]*>\s*ZK Liveness Epoch:[\s\S]*?</p>"#,
            #"<p[^>]*>\s*Role Digest:[\s\S]*?</p>"#,
        ]
        for p in patterns {
            if let re = try? NSRegularExpression(pattern: p, options: [.caseInsensitive]) {
                out = re.stringByReplacingMatches(in: out, options: [], range: NSRange(out.startIndex..., in: out), withTemplate: "")
            }
        }
        return out
    }

    static func renderLiveHtml(load: DnisGateway.LiveLoad, checks: DnisGateway.RouterChecks?, verification: DnisGateway.NodeVerification? = nil, developerMode: Bool = false) -> (title: String, html: String, isRawDocument: Bool) {
        let e = DnisOnboardingSession.escapeHtml
        if load.state != .failClosed, let resp = load.response {
            let ct = (resp.header("content-type") ?? "text/html").lowercased()
            let headersList = resp.dnisHeaders.sorted { $0.key < $1.key }.map { "\(e($0.key)): \(e($0.value))" }.joined(separator: " · ")
            var banner = ""
            if let v = verification {
                let bg = v.padlock == "green" ? "#163320" : (v.padlock == "red" ? "#3B1818" : "#3A2B12")
                let dot = v.padlock == "green" ? "🟢" : (v.padlock == "red" ? "🔴" : "🟠")
                let roleStr = (v.containerRole != nil && v.containerMode != nil) ? " · \(e(v.containerRole!))/\(e(v.containerMode!)) (\(e(v.visibility ?? "public")))" : ""
                banner += "<div style='background:\(bg);color:#E8EAED;padding:8px 12px;font-size:12px;font-family:-apple-system,sans-serif'>\(dot) <strong>\(e(v.endUserStatusLabel))</strong> · <code>\(e(v.displayAddress))</code>\(roleStr)</div>"
            }
            if developerMode && !headersList.isEmpty {
                banner += "<div style='background:#1B2028;color:#9AA0A6;padding:6px 12px;font-size:11px;font-family:-apple-system,sans-serif'>\(headersList)</div>"
            }
            if ct.contains("text/html") {
                var raw = resp.text()
                if !developerMode {
                    raw = DnisSiteRenderer.stripDeveloperOnlyHtml(raw)
                } else {
                    raw = raw.replacingOccurrences(of: "class='dnis-dev-only' data-dnis-dev='1'", with: "class='dnis-dev-only'")
                }
                if let bodyIdx = raw.range(of: "<body", options: .caseInsensitive),
                   let closeIdx = raw[bodyIdx.lowerBound...].range(of: ">") {
                    var injected = raw
                    injected.insert(contentsOf: banner, at: closeIdx.upperBound)
                    return ("DNIS · \(load.parsed.canonical)", injected, true)
                }
                return ("DNIS · \(load.parsed.canonical)", banner + raw, true)
            }
            return ("DNIS · \(load.parsed.canonical)", banner + "<pre>" + e(resp.text()) + "</pre>", false)
        }
        var body = "<div style='background:#3B1818;color:#E8EAED;padding:8px 12px;font-size:12px;font-family:-apple-system,sans-serif'>🔴 <strong>Blocked for this node only</strong> · <code>\(e(load.parsed.displayAddress))</code></div>"
        body += "<div class='card' id='dnis-fail-closed' style='border:2px solid #c62828'><h3 style='color:#e5534b'>Blocked for this node only: \(e(load.parsed.displayAddress))</h3>"
        body += "<p>\(e(load.reason))</p>"
        if developerMode, let resp = load.response {
            body += "<p class='muted'>Gateway HTTP status: \(resp.status)</p><pre>\(e(String(resp.text().prefix(1500))))</pre>"
        }
        body += "<p class='muted'>Only this node address is affected; every other DNIS node address, IRC container and normal website keeps working.</p></div>"
        if developerMode, let checks {
            body += "<div class='card'><h3>Local DNIS router checks (127.0.0.1:17777)</h3>"
            body += "<p><code>/api/verify-registration</code>: \(checks.registration == nil ? "unreachable" : "ok")</p>"
            body += "<p><code>/api/gossip-ping</code>: \(checks.gossip == nil ? "unreachable" : "ok")</p>"
            body += "<p><code>/api/ip-replacement-table</code>: \(checks.replacementTable == nil ? "unreachable" : "ok")</p></div>"
        }
        body += "<p><a href='elysium://dnis'>Open DNIS &amp; BusyBox onboarding</a></p>"
        return ("DNIS · \(load.parsed.canonical)", body, false)
    }

    static func statusHtml(address: String) -> (title: String, body: String) {
        let e = DnisOnboardingSession.escapeHtml
        guard let parsed = DnisAddress.parse(address) else {
            return ("DNIS", "<div class='card'><p>Invalid distributed address.</p></div>")
        }
        let daemon = DnisDaemonController.shared
        let pad = DnisPadlock.evaluate(address: address)
        let reachable = daemon.enabled && (daemon.reconnectState == "ONLINE" || daemon.reconnectState == "SOLO_LOCAL")
        let relay = parsed.scheme == "gopher" ? "DNIS ZK relay (gopher)" : (parsed.scheme == "elysium-irc" ? "DNIS ZK relay (elysium-irc)" : "DNIS ZK relay")
        var body = """
        <div class="card">
          <div class="badge">\(e(relay))</div>
          <h3>\(e(parsed.scheme))://\(e(parsed.canonical))\(e(parsed.pathAndRest))</h3>
          <p>Distributed address: <code>\(e(parsed.label))</code> · <code>\(e(parsed.nodeIdB58))</code></p>
          <p>ZK-TLS padlock: <strong>\(e((pad?.lockState ?? "amber").uppercased()))</strong> — \(e(pad?.reason ?? ""))</p>
        """
        if reachable {
            body += "<p>DNIS daemon state: <strong>\(e(daemon.reconnectState))</strong>.</p>"
        } else {
            body += "<p style='color:#e5534b'><strong>Offline (fail-closed).</strong> \(daemon.enabled ? "The DNIS daemon is offline or idle." : "The optional DNIS daemon is off.") No clearnet DNS or IP fallback is attempted, so this device's IP address is never exposed. <a href='elysium://dnis'>Open DNIS onboarding</a>.</p>"
        }
        body += "</div>"
        return ("DNIS · \(parsed.canonical)", body)
    }
}

/// T11: state-changing DNIS actions (elysium://dnis?daemon=..., register=1, ...) are accepted only when they
/// carry the one-time action token embedded into the internal elysium://dnis page render, and only when the
/// request is a top-level navigation that was not initiated by an external http(s) page or by embedded
/// / subresource content. Mirrors the macOS / Windows DnisActionTokenGuard.
enum DnisActionGuard {
    struct Decision: Equatable {
        let allowed: Bool
        let reason: String?
        let needsPrompt: Bool
        let requestingOrigin: String?

        init(allowed: Bool, reason: String?, needsPrompt: Bool = false, requestingOrigin: String? = nil) {
            self.allowed = allowed
            self.reason = reason
            self.needsPrompt = needsPrompt
            self.requestingOrigin = requestingOrigin
        }
    }

    struct Source {
        var isMainFrame: Bool = true
        var initiatorUrl: String? = nil
        var referrer: String? = nil
        var userInitiated: Bool = false
        var tabId: String = DnisOnboardingSession.mainTabId
    }

    /// Removes confirmed=1 (and any confirmed= parameter) from externally initiated DNIS URLs so
    /// an external website can never bypass the in-browser identity replacement confirmation.
    static func stripExternalConfirmation(_ url: String) -> String {
        guard var comps = URLComponents(string: url), let items = comps.queryItems, !items.isEmpty else { return url }
        let filtered = items.filter { $0.name.lowercased() != "confirmed" }
        comps.queryItems = filtered.isEmpty ? nil : filtered
        return comps.string ?? url
    }

    private static let mutex = NSLock()
    private static var current = newToken()
    /// Reason the last DNIS action was refused (nil when the last action was accepted).
    static var lastRejected: String?

    private static func newToken() -> String {
        VaultCrypto.random(32).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Current browser-session token, embedded only into the rendered internal elysium://dnis page.
    static func token() -> String {
        mutex.lock(); defer { mutex.unlock() }
        return current
    }

    @discardableResult
    static func rotate() -> String {
        mutex.lock(); defer { mutex.unlock() }
        current = newToken()
        return current
    }

    private static let actionNames: Set<String> = ["daemon", "offline", "reconnect", "flavor", "tier", "register", "cert", "action"]

    private static func queryItems(_ url: String) -> [URLQueryItem] {
        URLComponents(string: url)?.queryItems ?? []
    }

    static func isDnisUrl(_ url: String) -> Bool {
        let lower = url.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lower == "elysium://dnis" || lower.hasPrefix("elysium://dnis?") || lower.hasPrefix("elysium://dnis/") || lower.hasPrefix("elysium://dnis#")
            || lower == "elysium://irc" || lower.hasPrefix("elysium://irc?") || lower.hasPrefix("elysium://irc/") || lower.hasPrefix("elysium://irc#")
    }

    /// True for elysium://dnis URLs that request a state-changing action.
    static func isActionUrl(_ url: String) -> Bool {
        isDnisUrl(url) && queryItems(url).contains { actionNames.contains($0.name.lowercased()) }
    }

    static func actionSummary(_ url: String) -> String {
        let items = queryItems(url)
        if let a = items.first(where: { $0.name.lowercased() == "action" })?.value, !a.isEmpty {
            return a.lowercased()
        }
        for item in items {
            let n = item.name.lowercased()
            if actionNames.contains(n) { return n }
        }
        return "unknown"
    }

    static func isExportAction(_ url: String) -> Bool {
        let lower = url.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.contains("dnis-export") { return true }
        let act = actionSummary(url)
        return act == "export" || act == "copy-script"
    }

    static func actionToken(_ url: String) -> String? {
        queryItems(url).first(where: { $0.name == "token" })?.value.flatMap { $0.isEmpty ? nil : $0 }
    }

    static func isExternalWebUrl(_ raw: String?) -> Bool {
        guard let v = raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else { return false }
        guard v.hasPrefix("http://") || v.hasPrefix("https://") || v.hasPrefix("elysiumhttp://") || v.hasPrefix("elysiumhttps://") else { return false }
        var rest = String(v[v.range(of: "://")!.upperBound...])
        for sep in ["/", "?", "#"] {
            if let i = rest.firstIndex(of: Character(sep)) { rest = String(rest[..<i]) }
        }
        if let at = rest.lastIndex(of: "@") { rest = String(rest[rest.index(after: at)...]) }
        let host = rest
        // Internal pages are rendered with the https://elysium.local/ base URL.
        return host != "elysium.local" && !host.hasPrefix("elysium.local:")
    }

    private static func originOf(_ raw: String?) -> String {
        guard let raw, let comps = URLComponents(string: raw), let scheme = comps.scheme, let host = comps.host else {
            return raw ?? "external website"
        }
        if let port = comps.port { return "\(scheme.lowercased())://\(host.lowercased()):\(port)" }
        return "\(scheme.lowercased())://\(host.lowercased())"
    }

    private static func matches(_ candidate: String) -> Bool {
        let a = [UInt8](VaultCrypto.sha3_256(Data(candidate.utf8)))
        let b = [UInt8](VaultCrypto.sha3_256(Data(token().utf8)))
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }

    /// Checks a state-changing DNIS action. Keeps the session token stable across clicks (so Back
    /// and multiple views keep working). Blocks hidden/embedded loads and external key export outright;
    /// requests an explicit Allow prompt for visible top-level external website requests.
    static func authorize(_ url: String, source: Source) -> Decision {
        if !source.isMainFrame { return Decision(allowed: false, reason: "embedded-content") }
        let externalUrl: String? = if !source.userInitiated {
            if isExternalWebUrl(source.initiatorUrl) { source.initiatorUrl }
            else if isExternalWebUrl(source.referrer) { source.referrer }
            else { nil }
        } else { nil }
        if let externalUrl {
            let origin = originOf(externalUrl)
            if isExportAction(url) {
                return Decision(allowed: false, reason: "external-export-blocked", needsPrompt: false, requestingOrigin: origin)
            }
            return Decision(allowed: false, reason: "external-prompt", needsPrompt: true, requestingOrigin: origin)
        }
        guard let candidate = actionToken(url) else { return Decision(allowed: false, reason: "missing-token") }
        if !matches(candidate) { return Decision(allowed: false, reason: "invalid-token") }
        return Decision(allowed: true, reason: nil)
    }

    /// Applies the action only when authorized. Returns nil when the URL carries no state-changing action.
    @discardableResult
    static func applyIfAuthorized(_ url: String, source: Source) -> Decision? {
        guard isActionUrl(url) else { return nil }
        let decision = authorize(url, source: source)
        if decision.allowed {
            DnisOnboardingSession.shared.handle(url: url)
            lastRejected = nil
        } else if decision.needsPrompt {
            let sanitized = stripExternalConfirmation(url)
            DnisOnboardingSession.shared.requestExternalPrompt(
                origin: decision.requestingOrigin ?? "external website",
                action: actionSummary(sanitized),
                url: sanitized,
                tabId: source.tabId
            )
            lastRejected = nil
        } else {
            lastRejected = decision.reason
        }
        return decision
    }
}


// MARK: - CONTRACT-v2 §1 Signed Container Role Record & Chain

struct DnisIrcCrossSignature: Equatable {
    let ircHostAddress: String
    let ircRootClassicalPublicKeyPem: String
    let ircRootEd25519PublicKeyHex: String
    let ed25519SignatureBase64: String
    let mlDsaPublicKeyHex: String?
    let mlDsaSignatureHex: String?

    func toJson() -> [String: Any] {
        var out: [String: Any] = [
            "ircHostAddress": ircHostAddress,
            "ircRootClassicalPublicKeyPem": ircRootClassicalPublicKeyPem,
            "ircRootEd25519PublicKeyHex": ircRootEd25519PublicKeyHex,
            "ed25519SignatureBase64": ed25519SignatureBase64
        ]
        if let pk = mlDsaPublicKeyHex, !pk.isEmpty { out["mlDsaPublicKeyHex"] = pk }
        if let sig = mlDsaSignatureHex, !sig.isEmpty { out["mlDsaSignatureHex"] = sig }
        return out
    }

    init(
        ircHostAddress: String,
        ircRootClassicalPublicKeyPem: String,
        ircRootEd25519PublicKeyHex: String,
        ed25519SignatureBase64: String,
        mlDsaPublicKeyHex: String? = nil,
        mlDsaSignatureHex: String? = nil
    ) {
        self.ircHostAddress = ircHostAddress
        self.ircRootClassicalPublicKeyPem = ircRootClassicalPublicKeyPem
        self.ircRootEd25519PublicKeyHex = ircRootEd25519PublicKeyHex
        self.ed25519SignatureBase64 = ed25519SignatureBase64
        self.mlDsaPublicKeyHex = mlDsaPublicKeyHex
        self.mlDsaSignatureHex = mlDsaSignatureHex
    }

    init?(json: [String: Any]) {
        guard let host = json["ircHostAddress"] as? String,
              let pem = json["ircRootClassicalPublicKeyPem"] as? String,
              let sig = json["ed25519SignatureBase64"] as? String else { return nil }
        self.ircHostAddress = host
        self.ircRootClassicalPublicKeyPem = pem
        self.ircRootEd25519PublicKeyHex = (json["ircRootEd25519PublicKeyHex"] as? String) ?? ""
        self.ed25519SignatureBase64 = sig
        self.mlDsaPublicKeyHex = json["mlDsaPublicKeyHex"] as? String
        self.mlDsaSignatureHex = json["mlDsaSignatureHex"] as? String
    }
}

struct DnisContainerRoleRecord: Equatable {
    static let schemaVersion = "elysiumx2-dnis-container-role/1"
    static let zeroDigest = String(repeating: "0", count: 64)

    let schema: String
    let role: String        // "linux-kernel" | "irc-forum"
    let mode: String        // "web-server" | "private-desktop" | "irc-forum"
    let visibility: String  // "public" | "private"
    let sequence: Int
    let previousDigest: String
    let genesisAnchor: String
    let nodeAddress: String
    let ceremonyDigest: String
    let issuedAt: Int64
    let issuerClassicalPublicKeyPem: String
    let issuerPqcPublicKeyHex: String
    let signature: [String: Any]
    let ircCrossSignature: DnisIrcCrossSignature?
    let recordDigestHex: String

    static func == (lhs: DnisContainerRoleRecord, rhs: DnisContainerRoleRecord) -> Bool {
        lhs.schema == rhs.schema && lhs.role == rhs.role && lhs.mode == rhs.mode &&
        lhs.visibility == rhs.visibility && lhs.sequence == rhs.sequence &&
        lhs.previousDigest == rhs.previousDigest && lhs.genesisAnchor == rhs.genesisAnchor &&
        lhs.nodeAddress == rhs.nodeAddress && lhs.ceremonyDigest == rhs.ceremonyDigest &&
        lhs.issuedAt == rhs.issuedAt && lhs.recordDigestHex == rhs.recordDigestHex &&
        lhs.ircCrossSignature == rhs.ircCrossSignature
    }

    var alreadyAssignedBanner: String {
        "This container is cryptographically already assigned: \(role)/\(mode) at \(nodeAddress)"
    }

    static func isValidCombination(role: String, mode: String, visibility: String) -> Bool {
        guard visibility == "public" || visibility == "private" else { return false }
        if role == "linux-kernel" && mode == "web-server" { return true }
        if role == "linux-kernel" && mode == "private-desktop" { return visibility == "private" }
        if role == "irc-forum" && mode == "irc-forum" { return true }
        return false
    }

    static func normalizePem(_ pem: String) -> String {
        pem.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
    }

    static func signingTranscript(
        schema: String = schemaVersion,
        role: String,
        mode: String,
        visibility: String,
        sequence: Int,
        previousDigest: String,
        genesisAnchor: String,
        nodeAddress: String,
        ceremonyDigest: String,
        issuedAt: Int64,
        issuerClassicalPublicKeyPem: String,
        issuerPqcPublicKeyHex: String
    ) -> [UInt8] {
        DnisPrimitives.domainHash("ElysiumX2/DNIS/ContainerRole/v1", [
            schema,
            role,
            mode,
            visibility,
            String(sequence),
            previousDigest.lowercased(),
            genesisAnchor.lowercased(),
            nodeAddress,
            ceremonyDigest.lowercased(),
            String(issuedAt),
            normalizePem(issuerClassicalPublicKeyPem),
            issuerPqcPublicKeyHex.lowercased()
        ])
    }

    static func ircCrossTranscript(
        signingTranscriptHex: String,
        ircHostAddress: String,
        ircRootClassicalPublicKeyPem: String
    ) -> [UInt8] {
        DnisPrimitives.domainHash("ElysiumX2/DNIS/ContainerRoleIrcCrossSig/v1", [
            signingTranscriptHex.lowercased(),
            ircHostAddress,
            normalizePem(ircRootClassicalPublicKeyPem)
        ])
    }

    static func computeRecordDigestHex(
        signingTranscriptHex: String,
        classicalSigBase64: String,
        pqcSignatureHex: String,
        ircEd25519SigBase64: String,
        ircMlDsaSigHex: String
    ) -> String {
        DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/DNIS/ContainerRoleDigest/v1", [
            signingTranscriptHex.lowercased(),
            classicalSigBase64,
            pqcSignatureHex.lowercased(),
            ircEd25519SigBase64,
            ircMlDsaSigHex.lowercased()
        ]))
    }

    static func reformatChallengeTranscript(
        nodeAddress: String,
        currentRecordDigestHex: String,
        nonceHex: String,
        newRole: String,
        newMode: String,
        newVisibility: String
    ) -> [UInt8] {
        DnisPrimitives.domainHash("ElysiumX2/DNIS/RoleReformatChallenge/v1", [
            nodeAddress,
            currentRecordDigestHex.lowercased(),
            nonceHex.lowercased(),
            newRole,
            newMode,
            newVisibility
        ])
    }

    func toJson() -> [String: Any] {
        var out: [String: Any] = [
            "schema": schema,
            "role": role,
            "mode": mode,
            "visibility": visibility,
            "sequence": sequence,
            "previousDigest": previousDigest,
            "genesisAnchor": genesisAnchor,
            "nodeAddress": nodeAddress,
            "ceremonyDigest": ceremonyDigest,
            "issuedAt": issuedAt,
            "issuerClassicalPublicKeyPem": issuerClassicalPublicKeyPem,
            "issuerPqcPublicKeyHex": issuerPqcPublicKeyHex,
            "signature": signature,
            "recordDigestHex": recordDigestHex
        ]
        if let cross = ircCrossSignature {
            out["ircCrossSignature"] = cross.toJson()
        }
        return out
    }

    init(
        schema: String = DnisContainerRoleRecord.schemaVersion,
        role: String,
        mode: String,
        visibility: String,
        sequence: Int,
        previousDigest: String,
        genesisAnchor: String,
        nodeAddress: String,
        ceremonyDigest: String,
        issuedAt: Int64,
        issuerClassicalPublicKeyPem: String,
        issuerPqcPublicKeyHex: String,
        signature: [String: Any],
        ircCrossSignature: DnisIrcCrossSignature?,
        recordDigestHex: String
    ) {
        self.schema = schema
        self.role = role
        self.mode = mode
        self.visibility = visibility
        self.sequence = sequence
        self.previousDigest = previousDigest
        self.genesisAnchor = genesisAnchor
        self.nodeAddress = nodeAddress
        self.ceremonyDigest = ceremonyDigest
        self.issuedAt = issuedAt
        self.issuerClassicalPublicKeyPem = issuerClassicalPublicKeyPem
        self.issuerPqcPublicKeyHex = issuerPqcPublicKeyHex
        self.signature = signature
        self.ircCrossSignature = ircCrossSignature
        self.recordDigestHex = recordDigestHex
    }

    init?(json: [String: Any]) {
        guard let schema = json["schema"] as? String,
              let role = json["role"] as? String,
              let mode = json["mode"] as? String,
              let visibility = json["visibility"] as? String,
              let seq = DnisJson.int64(json["sequence"]),
              let prev = json["previousDigest"] as? String,
              let genesis = json["genesisAnchor"] as? String,
              let nodeAddr = json["nodeAddress"] as? String,
              let ceremony = json["ceremonyDigest"] as? String,
              let issued = DnisJson.int64(json["issuedAt"]),
              let edPem = json["issuerClassicalPublicKeyPem"] as? String,
              let pqcHex = json["issuerPqcPublicKeyHex"] as? String,
              let sig = json["signature"] as? [String: Any],
              let digest = json["recordDigestHex"] as? String else { return nil }
        self.schema = schema
        self.role = role
        self.mode = mode
        self.visibility = visibility
        self.sequence = Int(seq)
        self.previousDigest = prev
        self.genesisAnchor = genesis
        self.nodeAddress = nodeAddr
        self.ceremonyDigest = ceremony
        self.issuedAt = issued
        self.issuerClassicalPublicKeyPem = edPem
        self.issuerPqcPublicKeyHex = pqcHex
        self.signature = sig
        if let crossJson = json["ircCrossSignature"] as? [String: Any] {
            self.ircCrossSignature = DnisIrcCrossSignature(json: crossJson)
        } else {
            self.ircCrossSignature = nil
        }
        self.recordDigestHex = digest
    }

    func verify(expectedNodeAddress: String? = nil, verifySigFn: (Data, [String: Any], String, String) -> Bool) -> (valid: Bool, reason: String) {
        guard schema == Self.schemaVersion else { return (false, "Unsupported role schema: \(schema)") }
        guard Self.isValidCombination(role: role, mode: mode, visibility: visibility) else {
            return (false, "Invalid role/mode/visibility combination: \(role)/\(mode)/\(visibility)")
        }
        guard sequence >= 1 else { return (false, "Sequence must be >= 1") }
        if sequence == 1 && previousDigest.lowercased() != Self.zeroDigest {
            return (false, "Sequence 1 must have all-zero previousDigest")
        }
        if sequence > 1 && (previousDigest.count != 64 || previousDigest.lowercased() == Self.zeroDigest) {
            return (false, "Sequence > 1 must chain to previous 64-hex digest")
        }
        guard let normAddr = DnisAddress.normalizeDistributedId(nodeAddress), normAddr == nodeAddress else {
            return (false, "nodeAddress must be canonical label.nodeId without .elysium")
        }
        if let expected = expectedNodeAddress, expected != nodeAddress {
            return (false, "nodeAddress mismatch: expected \(expected), got \(nodeAddress)")
        }
        guard genesisAnchor.count == 128,
              genesisAnchor.lowercased() == DnisGenesis.anchorHex.lowercased(),
              ceremonyDigest.count == 64 else {
            return (false, "genesisAnchor must be 128-hex canonical DnisGenesis.anchorHex and ceremonyDigest must be 64-char hex")
        }
        if !GarlicPeerTransport.verifySiteIdentityBinding(distributedId: nodeAddress, classicalPublicKeyPem: issuerClassicalPublicKeyPem, pqcPublicKeyHex: issuerPqcPublicKeyHex) {
            return (false, "Issuer hybrid key does not bind to nodeAddress \(nodeAddress)")
        }

        let transcript = Self.signingTranscript(
            schema: schema, role: role, mode: mode, visibility: visibility,
            sequence: sequence, previousDigest: previousDigest, genesisAnchor: genesisAnchor,
            nodeAddress: nodeAddress, ceremonyDigest: ceremonyDigest, issuedAt: issuedAt,
            issuerClassicalPublicKeyPem: issuerClassicalPublicKeyPem,
            issuerPqcPublicKeyHex: issuerPqcPublicKeyHex
        )
        let transcriptHex = DnisHex.encode(transcript)

        guard verifySigFn(Data(transcript), signature, issuerClassicalPublicKeyPem, issuerPqcPublicKeyHex) else {
            return (false, "Hybrid Ed25519+ML-DSA-65 role signature verification failed")
        }

        let classicalSig = (signature["classicalSigBase64"] as? String) ?? ""
        let pqcSig = (signature["pqcSignatureHex"] as? String) ?? ""
        var ircEdSig = ""
        var ircMlSig = ""

        if role == "irc-forum" || mode == "irc-forum" {
            guard let cross = ircCrossSignature else {
                return (false, "IRC forum role requires ircCrossSignature")
            }
            guard let normIrc = DnisAddress.normalizeDistributedId(cross.ircHostAddress), normIrc == cross.ircHostAddress else {
                return (false, "ircCrossSignature.ircHostAddress must be canonical label.nodeId")
            }
            if let dotIdx = normIrc.firstIndex(of: "."),
               let rawIrcEd = GarlicPeerTransport.rawKeyFromPem32(cross.ircRootClassicalPublicKeyPem) {
                let ircLbl = String(normIrc[..<dotIdx])
                let expectedIrcAddr = DnisIdentity.deriveIrcHostAddress(pubkeyBytes: rawIrcEd, label: ircLbl)
                guard expectedIrcAddr == normIrc else {
                    return (false, "ircCrossSignature.ircHostAddress does not bind to ircRootClassicalPublicKeyPem")
                }
            } else {
                return (false, "Invalid ircRootClassicalPublicKeyPem for IRC cross-signature binding")
            }
            let crossT = Self.ircCrossTranscript(
                signingTranscriptHex: transcriptHex,
                ircHostAddress: cross.ircHostAddress,
                ircRootClassicalPublicKeyPem: cross.ircRootClassicalPublicKeyPem
            )
            guard DnisEd25519.verify(publicKeyPem: cross.ircRootClassicalPublicKeyPem, message: crossT, signatureBase64: cross.ed25519SignatureBase64) else {
                return (false, "IRC root Ed25519 cross-signature verification failed")
            }
            if let mlPk = cross.mlDsaPublicKeyHex, !mlPk.isEmpty, let mlSig = cross.mlDsaSignatureHex, !mlSig.isEmpty {
                let pkLower = mlPk.lowercased()
                let rawPkHex = pkLower.hasPrefix(InAppDnisDaemon.mlDsa65SpkiPrefixHex)
                    ? String(pkLower.dropFirst(InAppDnisDaemon.mlDsa65SpkiPrefixHex.count))
                    : pkLower
                guard let rawPk = DnisHex.decode(rawPkHex), rawPk.count == MlDsa.publicKeyLength,
                      let sigB = DnisHex.decode(mlSig),
                      MlDsa.verify(signature: sigB, message: crossT, publicKey: rawPk) else {
                    return (false, "IRC root ML-DSA-65 cross-signature verification failed")
                }
                ircMlSig = mlSig
            }
            ircEdSig = cross.ed25519SignatureBase64
        }

        let expectedDigest = Self.computeRecordDigestHex(
            signingTranscriptHex: transcriptHex,
            classicalSigBase64: classicalSig,
            pqcSignatureHex: pqcSig,
            ircEd25519SigBase64: ircEdSig,
            ircMlDsaSigHex: ircMlSig
        )
        guard DnisPrimitives.constantTimeEqualHex(expectedDigest, recordDigestHex) else {
            return (false, "recordDigestHex mismatch")
        }
        return (true, "Verified container role \(role)/\(mode) (\(visibility), seq=\(sequence))")
    }

    static func verifyChain(
        _ chain: [DnisContainerRoleRecord],
        active: DnisContainerRoleRecord,
        expectedNodeAddress: String? = nil,
        verifySigFn: (Data, [String: Any], String, String) -> Bool
    ) -> (valid: Bool, reason: String) {
        guard !chain.isEmpty else { return (false, "Role chain is empty") }
        for (i, rec) in chain.enumerated() {
            let check = rec.verify(expectedNodeAddress: expectedNodeAddress, verifySigFn: verifySigFn)
            guard check.valid else { return (false, "Chain entry \(i): \(check.reason)") }
            if i == 0 {
                guard rec.sequence == 1 && rec.previousDigest.lowercased() == Self.zeroDigest else {
                    return (false, "Chain entry 0 must start at sequence 1 with zero previousDigest")
                }
            } else {
                let prev = chain[i - 1]
                guard rec.sequence == prev.sequence + 1 else {
                    return (false, "Chain entry \(i) non-monotonic sequence (rollback/gap detected)")
                }
                guard DnisPrimitives.constantTimeEqualHex(rec.previousDigest, prev.recordDigestHex) else {
                    return (false, "Chain entry \(i) previousDigest mismatch")
                }
                guard rec.nodeAddress == prev.nodeAddress && rec.genesisAnchor.lowercased() == prev.genesisAnchor.lowercased() else {
                    return (false, "Chain entry \(i) nodeAddress/genesisAnchor changed")
                }
                guard rec.issuedAt >= prev.issuedAt else {
                    return (false, "Chain entry \(i) timestamp regressed")
                }
            }
        }
        guard let last = chain.last, last == active else {
            return (false, "Active container-role.json does not match chain tip (rollback/replay rejected)")
        }
        return (true, "Verified role chain (\(chain.count) record(s), active=\(active.role)/\(active.mode))")
    }
}


extension DnisZkAcceptanceProof {
    func toJson() -> [String: Any] {
        [
            "version": version,
            "epochNumber": epochNumber,
            "epochRootHex": epochRootHex,
            "distributedId": distributedId,
            "icFingerprintHex": icFingerprintHex,
            "blindedOwnerHandleHex": blindedOwnerHandleHex,
            "leafHashHex": leafHashHex,
            "merklePath": merklePath.map { ["siblingHex": $0.siblingHex, "position": $0.position] },
            "fiatShamirChallengeHex": fiatShamirChallengeHex,
            "zkWitnessResponseHex": zkWitnessResponseHex,
            "settledAt": settledAt
        ]
    }
}

extension DnisEpochHeader {
    func toJson() -> [String: Any] {
        [
            "epochNumber": epochNumber,
            "genesisLeaf0Hex": genesisLeaf0Hex,
            "prevEpochRootHex": prevEpochRootHex,
            "stateRootHex": stateRootHex,
            "recursiveAccumulatorHex": recursiveAccumulatorHex,
            "operationCount": operationCount,
            "settledAt": settledAt
        ]
    }
}

extension DnisZkTlsCertificate {
    func toJson() -> [String: Any] {
        var out: [String: Any] = [
            "version": version,
            "certSerialHex": certSerialHex,
            "distributedId": distributedId,
            "icFingerprintHex": icFingerprintHex,
            "swarmName": swarmName,
            "pchGlobalHex": pchGlobalHex,
            "pchNameHex": pchNameHex,
            "dualBindHex": dualBindHex,
            "notBefore": notBefore,
            "notAfter": notAfter,
            "ecdsaP384PublicKeyPem": ecdsaP384PublicKeyPem,
            "hybridPublicKeyPem": hybridPublicKeyPem,
            "hybridPqcPublicKeyHex": hybridPqcPublicKeyHex,
            "zkAcceptanceProof": zkAcceptanceProof.toJson(),
            "ecdsaP384SignatureBase64": ecdsaP384SignatureBase64,
            "hybridBindingSignature": [
                "suiteId": hybridBindingSignature.suiteId,
                "classicalSigBase64": hybridBindingSignature.classicalSigBase64,
                "pqcTranscriptTagHex": hybridBindingSignature.pqcTranscriptTagHex,
                "pqcPublicKeyHex": hybridBindingSignature.pqcPublicKeyHex
            ],
            "certFingerprintHex": certFingerprintHex
        ]
        if let r = roleRecordDigestHex, !r.isEmpty { out["roleRecordDigestHex"] = r }
        if let cr = containerRole, !cr.isEmpty { out["containerRole"] = cr }
        if let cm = containerMode, !cm.isEmpty { out["containerMode"] = cm }
        if let vis = visibility, !vis.isEmpty { out["visibility"] = vis }
        return out
    }
}

extension DnisZkTls {
    /// Issues a real, cryptographically valid High-Level ZK-TLS certificate + settled epoch header
    /// bound to the node's canonical address and active signed ContainerRoleRecord (CONTRACT-v2 §4.3).
    static func issueLocalCertificate(
        canonicalAddress: String,
        hybridKeyPair: DnisHybridKeyPair,
        roleRecord: DnisContainerRoleRecord?,
        swarm: DnisSwarmConfig = .publicSwarm,
        namespace: DnisNamespace = .web,
        nowMs: Int64 = DnisPrimitives.nowMs()
    ) -> (certificate: DnisZkTlsCertificate, epochHeader: DnisEpochHeader)? {
        guard let norm = DnisAddress.normalizeDistributedId(canonicalAddress) else { return nil }
        var icPre: [UInt8] = Array("ElysiumX2/DNIS/LocalIC/v2:".utf8)
        icPre += Array(norm.utf8)
        icPre += Array(hybridKeyPair.classicalPublicKeyPem.utf8)
        icPre += Array(hybridKeyPair.pqcPublicKeyHex.utf8)
        let icBuf = Keccak.sha3_512(icPre)
        let icHex = DnisHex.encode(icBuf)
        guard let dual = DnisPch.computeDualMatchBundle(swarm: swarm, namespace: namespace, distributedId: norm, icFingerprint: icBuf, suiteId: hybridKeyPair.suiteId) else { return nil }

        let blinded = DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/DNIS/BlindedOwner/v1", [norm, icHex, hybridKeyPair.classicalPublicKeyPem]))
        let leafHash = DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/ZKAccept/Leaf/v1", [norm, icHex, blinded]))
        let genesisLeaf0 = DnisGenesis.merkleRootHex
        let genesisBytes = DnisHex.decode(genesisLeaf0) ?? []
        let leafBytes = DnisHex.decode(leafHash) ?? []
        let epochRootHex = DnisHex.encode(DnisRollup.hashNode(genesisBytes, leafBytes))
        let recursiveAccHex = DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/Rollup/RecursiveEpoch/v1", [DnisGenesis.anchorHex, genesisLeaf0, epochRootHex, "1"]))
        let challengeHex = DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/ZKAccept/Challenge/v1", ["1", epochRootHex, norm, icHex, blinded, leafHash]))
        let witnessRespHex = DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/ZKAccept/Response/v1", [challengeHex, recursiveAccHex, icHex, blinded]))

        let proof = DnisZkAcceptanceProof(
            version: 1,
            epochNumber: 1,
            epochRootHex: epochRootHex,
            distributedId: norm,
            icFingerprintHex: icHex,
            blindedOwnerHandleHex: blinded,
            leafHashHex: leafHash,
            merklePath: [DnisMerkleStep(siblingHex: genesisLeaf0, position: "left")],
            fiatShamirChallengeHex: challengeHex,
            zkWitnessResponseHex: witnessRespHex,
            settledAt: nowMs
        )
        let header = DnisEpochHeader(
            epochNumber: 1,
            genesisLeaf0Hex: genesisLeaf0,
            prevEpochRootHex: genesisLeaf0,
            stateRootHex: epochRootHex,
            recursiveAccumulatorHex: recursiveAccHex,
            operationCount: 1,
            settledAt: nowMs
        )

        let p384Seed = Array(Keccak.sha3_512(Array("ElysiumX2/DNIS/P384Leaf/v2:".utf8) + hybridKeyPair.seed + Array(norm.utf8)).prefix(48))
        let p384 = DnisEcdsaP384.generateKeyPair(seed: p384Seed)
        let serialHex = DnisHex.encode(Array(DnisPrimitives.domainHash("ElysiumX2/DNIS/CertSerial/v2", [norm, String(nowMs), roleRecord?.recordDigestHex ?? ""]).prefix(16)))
        let notBefore = nowMs - 60_000
        let notAfter = nowMs + 90 * 86_400_000

        var cert = DnisZkTlsCertificate(
            version: roleRecord != nil ? 2 : 1,
            certSerialHex: serialHex,
            distributedId: norm,
            icFingerprintHex: icHex,
            swarmName: swarm.networkName,
            pchGlobalHex: DnisHex.encode(dual.pchGlobal),
            pchNameHex: DnisHex.encode(dual.pchName),
            dualBindHex: DnisHex.encode(dual.dualBind),
            notBefore: notBefore,
            notAfter: notAfter,
            ecdsaP384PublicKeyPem: p384.publicKeyPem,
            hybridPublicKeyPem: hybridKeyPair.classicalPublicKeyPem,
            hybridPqcPublicKeyHex: hybridKeyPair.pqcPublicKeyHex,
            zkAcceptanceProof: proof,
            ecdsaP384SignatureBase64: "",
            hybridBindingSignature: DnisHybridSignature(suiteId: hybridKeyPair.suiteId, classicalSigBase64: "", pqcTranscriptTagHex: "", pqcPublicKeyHex: hybridKeyPair.pqcPublicKeyHex),
            certFingerprintHex: "",
            roleRecordDigestHex: roleRecord?.recordDigestHex,
            containerRole: roleRecord?.role,
            containerMode: roleRecord?.mode,
            visibility: roleRecord?.visibility
        )
        let tbs = tbsDigest(cert)
        cert.ecdsaP384SignatureBase64 = DnisEcdsaP384.sign(privateScalar: p384.privateScalar, message: tbs)
        cert.hybridBindingSignature = DnisHybrid.sign(tbs, keyPair: hybridKeyPair)
        cert.certFingerprintHex = DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/HighLevelZkTLS/Fingerprint/v2", [
            DnisHex.encode(tbs), cert.ecdsaP384SignatureBase64, cert.hybridBindingSignature.classicalSigBase64
        ]))
        return (cert, header)
    }
}


// MARK: - CONTRACT-v2 Amendment 2 (§1b) Signed Container Tombstone

struct DnisContainerTombstone: Equatable {
    static let schemaVersion = "elysiumx2-dnis-container-tombstone/1"

    let schema: String
    let nodeAddress: String
    let role: String
    let mode: String
    let visibility: String
    let deletedRoleDigestHex: String
    let deletedSequence: Int
    let genesisAnchor: String
    let deletedAt: Int64
    let challengeId: String
    let nonceHex: String
    let issuerClassicalPublicKeyPem: String
    let issuerPqcPublicKeyHex: String
    let signature: [String: Any]
    let tombstoneDigestHex: String

    static func == (lhs: DnisContainerTombstone, rhs: DnisContainerTombstone) -> Bool {
        lhs.schema == rhs.schema && lhs.nodeAddress == rhs.nodeAddress && lhs.tombstoneDigestHex == rhs.tombstoneDigestHex
    }

    static func deleteChallengeTranscript(
        challengeId: String,
        nodeAddress: String,
        roleRecordDigestHex: String,
        nonceHex: String,
        expiresAt: Int64
    ) -> [UInt8] {
        DnisPrimitives.domainHash("ElysiumX2/DNIS/ContainerDeleteChallenge/v1", [
            challengeId, nodeAddress, roleRecordDigestHex.lowercased(), nonceHex.lowercased(), String(expiresAt)
        ])
    }

    static func signingTranscript(
        schema: String = schemaVersion,
        nodeAddress: String,
        role: String,
        mode: String,
        visibility: String,
        deletedRoleDigestHex: String,
        deletedSequence: Int,
        genesisAnchor: String,
        deletedAt: Int64,
        challengeId: String,
        nonceHex: String,
        issuerClassicalPublicKeyPem: String,
        issuerPqcPublicKeyHex: String
    ) -> [UInt8] {
        DnisPrimitives.domainHash("ElysiumX2/DNIS/ContainerTombstone/v1", [
            schema, nodeAddress, role, mode, visibility,
            deletedRoleDigestHex.lowercased(), String(deletedSequence),
            genesisAnchor.lowercased(), String(deletedAt), challengeId, nonceHex.lowercased(),
            DnisContainerRoleRecord.normalizePem(issuerClassicalPublicKeyPem),
            issuerPqcPublicKeyHex.lowercased()
        ])
    }

    static func computeDigestHex(signingTranscriptHex: String, classicalSigBase64: String, pqcSignatureHex: String) -> String {
        DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/DNIS/ContainerTombstoneDigest/v1", [
            signingTranscriptHex.lowercased(), classicalSigBase64, pqcSignatureHex.lowercased()
        ]))
    }

    func toJson() -> [String: Any] {
        [
            "schema": schema,
            "nodeAddress": nodeAddress,
            "role": role,
            "mode": mode,
            "visibility": visibility,
            "deletedRoleDigestHex": deletedRoleDigestHex,
            "deletedSequence": deletedSequence,
            "genesisAnchor": genesisAnchor,
            "deletedAt": deletedAt,
            "challengeId": challengeId,
            "nonceHex": nonceHex,
            "issuerClassicalPublicKeyPem": issuerClassicalPublicKeyPem,
            "issuerPqcPublicKeyHex": issuerPqcPublicKeyHex,
            "signature": signature,
            "tombstoneDigestHex": tombstoneDigestHex
        ]
    }

    init(
        schema: String = DnisContainerTombstone.schemaVersion,
        nodeAddress: String, role: String, mode: String, visibility: String,
        deletedRoleDigestHex: String, deletedSequence: Int, genesisAnchor: String,
        deletedAt: Int64, challengeId: String, nonceHex: String,
        issuerClassicalPublicKeyPem: String, issuerPqcPublicKeyHex: String,
        signature: [String: Any], tombstoneDigestHex: String
    ) {
        self.schema = schema; self.nodeAddress = nodeAddress; self.role = role; self.mode = mode
        self.visibility = visibility; self.deletedRoleDigestHex = deletedRoleDigestHex
        self.deletedSequence = deletedSequence; self.genesisAnchor = genesisAnchor
        self.deletedAt = deletedAt; self.challengeId = challengeId; self.nonceHex = nonceHex
        self.issuerClassicalPublicKeyPem = issuerClassicalPublicKeyPem
        self.issuerPqcPublicKeyHex = issuerPqcPublicKeyHex
        self.signature = signature; self.tombstoneDigestHex = tombstoneDigestHex
    }

    init?(json: [String: Any]) {
        guard let schema = json["schema"] as? String,
              let nodeAddress = json["nodeAddress"] as? String,
              let role = json["role"] as? String,
              let mode = json["mode"] as? String,
              let visibility = json["visibility"] as? String,
              let deletedRoleDigestHex = json["deletedRoleDigestHex"] as? String,
              let deletedSequence = DnisJson.int64(json["deletedSequence"]),
              let genesisAnchor = json["genesisAnchor"] as? String,
              let deletedAt = DnisJson.int64(json["deletedAt"]),
              let challengeId = json["challengeId"] as? String,
              let nonceHex = json["nonceHex"] as? String,
              let edPem = json["issuerClassicalPublicKeyPem"] as? String,
              let pqcHex = json["issuerPqcPublicKeyHex"] as? String,
              let sig = json["signature"] as? [String: Any],
              let digest = json["tombstoneDigestHex"] as? String else { return nil }
        self.init(
            schema: schema, nodeAddress: nodeAddress, role: role, mode: mode, visibility: visibility,
            deletedRoleDigestHex: deletedRoleDigestHex, deletedSequence: Int(deletedSequence),
            genesisAnchor: genesisAnchor, deletedAt: deletedAt, challengeId: challengeId, nonceHex: nonceHex,
            issuerClassicalPublicKeyPem: edPem, issuerPqcPublicKeyHex: pqcHex,
            signature: sig, tombstoneDigestHex: digest
        )
    }

    func verify(
        expectedClassicalPubPem: String? = nil,
        expectedPqcPubHex: String? = nil,
        verifySigFn: (Data, [String: Any], String, String) -> Bool
    ) -> Bool {
        guard schema == Self.schemaVersion,
              DnisAddress.normalizeDistributedId(nodeAddress) == nodeAddress,
              !issuerClassicalPublicKeyPem.isEmpty,
              !issuerPqcPublicKeyHex.isEmpty else { return false }
        // Pin tombstone issuer keys to nodeAddress (and expected role-record issuer when provided)
        guard GarlicPeerTransport.verifySiteIdentityBinding(
            distributedId: nodeAddress,
            classicalPublicKeyPem: issuerClassicalPublicKeyPem,
            pqcPublicKeyHex: issuerPqcPublicKeyHex
        ) else { return false }
        if let expEd = expectedClassicalPubPem, !expEd.isEmpty, issuerClassicalPublicKeyPem != expEd { return false }
        if let expPqc = expectedPqcPubHex, !expPqc.isEmpty, issuerPqcPublicKeyHex.lowercased() != expPqc.lowercased() { return false }
        let transcript = Self.signingTranscript(
            schema: schema, nodeAddress: nodeAddress, role: role, mode: mode, visibility: visibility,
            deletedRoleDigestHex: deletedRoleDigestHex, deletedSequence: deletedSequence,
            genesisAnchor: genesisAnchor, deletedAt: deletedAt, challengeId: challengeId, nonceHex: nonceHex,
            issuerClassicalPublicKeyPem: issuerClassicalPublicKeyPem, issuerPqcPublicKeyHex: issuerPqcPublicKeyHex
        )
        guard verifySigFn(Data(transcript), signature, issuerClassicalPublicKeyPem, issuerPqcPublicKeyHex) else { return false }
        let cSig = (signature["classicalSigBase64"] as? String) ?? ""
        let pSig = (signature["pqcSignatureHex"] as? String) ?? ""
        let expected = Self.computeDigestHex(signingTranscriptHex: DnisHex.encode(transcript), classicalSigBase64: cSig, pqcSignatureHex: pSig)
        return DnisPrimitives.constantTimeEqualHex(expected, tombstoneDigestHex)
    }
}
