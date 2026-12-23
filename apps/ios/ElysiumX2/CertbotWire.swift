import Foundation

struct RawJSON {
    let text: String
}

enum CertbotWire {
    static let firewallV2 = "ELYSIUMX2-ENDPOINT-FIREWALL-V2"
    static let firewallV6 = "ELYSIUMX2-ENDPOINT-FIREWALL-V6"
    static let firewallScope = "SESSION_AUTH_ONLY"
    static let delegationLabel = "ELYSIUMX2-CHILD-DELEGATION-V2"
    static let additive = ["alg_suite", "bound_ips", "bound_ipv6", "bound_ports", "bound_tcp6_ports", "expires_at", "ipfs_cid", "ipfs_epoch", "protocol_version"]

    private static let publicTwoLabelSuffixes: Set<String> = [
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.au", "net.au", "org.au", "edu.au",
        "co.nz", "co.jp", "ne.jp", "or.jp",
        "com.br", "net.br", "org.br",
        "co.za", "com.mx", "com.cn", "com.hk", "com.sg", "com.tw",
        "co.kr", "co.in", "com.ar", "com.tr",
    ]

    /// F4: Strictly bind advertised DNS anchor record to visited host or a valid non-public-suffix parent domain.
    static func isValidAnchorRecord(host: String, advertised: String?) -> Bool {
        let normalizedHost = host.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        let token = advertised?.trimmingCharacters(in: .whitespacesAndNewlines).split(whereSeparator: { $0.isWhitespace }).first.map(String.init)?.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased() ?? ""
        if normalizedHost.isEmpty || token.isEmpty { return false }
        let targetDomain: String
        if token.hasPrefix("_elysiumx2-pqc.") {
            targetDomain = String(token.dropFirst("_elysiumx2-pqc.".count))
        } else if token.hasPrefix("_elysiumx2.") {
            targetDomain = String(token.dropFirst("_elysiumx2.".count))
        } else {
            return false
        }
        if targetDomain.isEmpty || targetDomain.contains("..") || targetDomain.hasPrefix(".") { return false }
        if targetDomain == normalizedHost { return true }
        if !normalizedHost.hasSuffix("." + targetDomain) { return false }
        let labels = targetDomain.split(separator: ".")
        if labels.count < 2 { return false }
        if labels.count == 2 && publicTwoLabelSuffixes.contains(targetDomain) { return false }
        return true
    }

    static func anchorName(host: String, advertised: String?) -> String {
        let normalizedHost = host.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        let token = advertised?.trimmingCharacters(in: .whitespacesAndNewlines).split(whereSeparator: { $0.isWhitespace }).first.map(String.init)?.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        if let token, !token.isEmpty, isValidAnchorRecord(host: normalizedHost, advertised: token) { return token }
        return "_elysiumx2-pqc.\(normalizedHost)"
    }

    static func jsonStringify(_ value: Any?) -> String {
        guard let value, !(value is NSNull) else { return "null" }
        if let text = value as? String { return quote(text) }
        if let flag = value as? Bool { return flag ? "true" : "false" }
        if let number = value as? NSNumber {
            let objc = String(cString: number.objCType)
            if objc == "c" || objc == "B" { return number.boolValue ? "true" : "false" }
            let d = number.doubleValue
            if d.rounded() == d && d >= Double(Int64.min) && d <= Double(Int64.max) { return String(number.int64Value) }
            return number.stringValue
        }
        if let array = value as? [Any] { return "[" + array.map(jsonStringify).joined(separator: ",") + "]" }
        if let array = value as? NSArray { return "[" + array.map { jsonStringify($0) }.joined(separator: ",") + "]" }
        if let object = value as? [String: Any] {
            return "{" + object.keys.map { quote($0) + ":" + jsonStringify(object[$0]) }.joined(separator: ",") + "}"
        }
        if let object = value as? NSDictionary {
            let keys = object.allKeys.compactMap { $0 as? String }
            return "{" + keys.map { quote($0) + ":" + jsonStringify(object[$0]) }.joined(separator: ",") + "}"
        }
        if let strings = value as? [String] { return "[" + strings.map(quote).joined(separator: ",") + "]" }
        if let ints = value as? [Int] { return "[" + ints.map(String.init).joined(separator: ",") + "]" }
        if let raw = value as? RawJSON { return raw.text }
        return quote(String(describing: value))
    }

    static func jsonPairs(_ pairs: [(String, Any)]) -> String {
        "{" + pairs.map { quote($0.0) + ":" + jsonStringify($0.1) }.joined(separator: ",") + "}"
    }

    private static func quote(_ text: String) -> String {
        var out = "\""
        for scalar in text.unicodeScalars {
            switch scalar.value {
            case 0x22: out += "\\\""
            case 0x5c: out += "\\\\"
            case 0x08: out += "\\b"
            case 0x0c: out += "\\f"
            case 0x0a: out += "\\n"
            case 0x0d: out += "\\r"
            case 0x09: out += "\\t"
            case 0x00..<0x20: out += String(format: "\\u%04x", scalar.value)
            default: out.unicodeScalars.append(scalar)
            }
        }
        return out + "\""
    }

    static func strings(_ doc: [String: Any], _ key: String) -> [String] {
        if let values = doc[key] as? [String] { return values }
        if let values = doc[key] as? [Any] { return values.compactMap { $0 as? String } }
        return []
    }

    static func ints(_ doc: [String: Any], _ key: String) -> [Int] {
        if let values = doc[key] as? [Int] { return values }
        if let values = doc[key] as? [NSNumber] { return values.map(\.intValue) }
        if let values = doc[key] as? [Any] { return values.compactMap { ($0 as? NSNumber)?.intValue ?? ($0 as? Int) } }
        return []
    }

    static func normalizePolicy(_ input: [String: Any], fallbackDomain: String = "") -> [(String, Any)] {
        let rawRoot = ((input["root_domain"] as? String) ?? (input["domain"] as? String) ?? fallbackDomain)
        var root = rawRoot.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if root.hasPrefix("*.") { root = String(root.dropFirst(2)) }
        let hosts = sortedUnique(strings(input, "allowed_hosts") + strings(input, "subdomains"))
        let boundIpv6 = sortedUnique(strings(input, "bound_ipv6").map(CertFirewall.normalizeIpOrCidr))
        var policy: [(String, Any)] = [
            ("root_domain", root),
            ("allowed_hosts", hosts.isEmpty ? (root.isEmpty ? [] : [root]) : hosts),
            ("bound_ips", sortedUnique(strings(input, "bound_ips").map(CertFirewall.normalizeIpOrCidr))),
            ("bound_ports", sortedPorts(ints(input, "bound_ports"))),
            ("scope", firewallScope),
        ]
        if !boundIpv6.isEmpty {
            let ports6 = sortedPorts(ints(input, "bound_tcp6_ports"))
            policy.append(("bound_ipv6", boundIpv6))
            policy.append(("bound_tcp6_ports", ports6))
            policy.append(("ep_v6_sha3", v6Hash(root: root, ipv6: boundIpv6, ports: ports6)))
        }
        return policy
    }

    static func policyValue(_ policy: [(String, Any)], _ key: String) -> Any? {
        policy.first(where: { $0.0 == key })?.1
    }

    static func firewallCanonical(_ policy: [(String, Any)]) -> String {
        var canonical: [(String, Any)] = [
            ("root_domain", policyValue(policy, "root_domain") ?? ""),
            ("allowed_hosts", policyValue(policy, "allowed_hosts") ?? []),
            ("bound_ips", policyValue(policy, "bound_ips") ?? []),
            ("bound_ports", policyValue(policy, "bound_ports") ?? []),
            ("scope", policyValue(policy, "scope") ?? firewallScope),
        ]
        if let ipv6 = policyValue(policy, "bound_ipv6") as? [String], !ipv6.isEmpty {
            canonical.append(("bound_ipv6", ipv6))
            canonical.append(("bound_tcp6_ports", policyValue(policy, "bound_tcp6_ports") ?? []))
            canonical.append(("ep_v6_sha3", policyValue(policy, "ep_v6_sha3") ?? ""))
        }
        return jsonPairs(canonical)
    }

    static func firewallHash(_ policy: [(String, Any)]) -> String {
        VaultCrypto.sha3_256(Data("\(firewallV2)\n\(firewallCanonical(policy))".utf8)).hex
    }

    static func v6Canonical(root: String, ipv6: [String], ports: [Int]) -> String {
        jsonPairs([("root_domain", root), ("bound_ipv6", ipv6), ("bound_tcp6_ports", ports)])
    }

    static func v6Hash(root: String, ipv6: [String], ports: [Int]) -> String {
        VaultCrypto.sha3_256(Data("\(firewallV6)\n\(v6Canonical(root: root, ipv6: ipv6, ports: ports))".utf8)).hex
    }

    static func discoveryFirewall(_ doc: [String: Any]) -> [String: Any]? {
        let delegation = doc["child_delegation"] as? [String: Any]
        guard var raw = (doc["endpoint_firewall"] as? [String: Any]) ?? (doc["cert_firewall"] as? [String: Any]) ?? (delegation?["endpoint_firewall"] as? [String: Any]) else { return nil }
        let ep = (raw["ep_sha3"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? (doc["ep_sha3"] as? String)
            ?? (delegation?["ep_sha3"] as? String)
        guard let ep, !ep.isEmpty else { return nil }
        raw["ep_sha3"] = ep
        return raw
    }

    static func signedField(_ doc: [String: Any], _ key: String) -> Any? {
        (doc["child_delegation"] as? [String: Any])?[key]
    }

    static func field(_ doc: [String: Any], _ key: String) -> Any? {
        signedField(doc, key) ?? doc[key]
    }

    static func childHash(_ doc: [String: Any]) -> String? {
        let value = (field(doc, "pk_child_dsa_sha3_256") as? String) ?? (field(doc, "child_dsa_sha3") as? String) ?? (doc["child_pub_fp"] as? String)
        return value?.lowercased()
    }

    static func delegationPayload(_ doc: [String: Any]) -> [(String, Any)] {
        var payload: [(String, Any)] = [
            ("version", signedField(doc, "version") ?? field(doc, "version") ?? NSNull()),
            ("domain", signedField(doc, "domain") ?? field(doc, "domain") ?? NSNull()),
            ("pk_tls_sha3_256", signedField(doc, "pk_tls_sha3_256") ?? doc["pk_tls_sha3_256"] ?? NSNull()),
            ("pk_child_dsa_sha3_256", signedField(doc, "pk_child_dsa_sha3_256") ?? signedField(doc, "child_dsa_sha3") ?? field(doc, "pk_child_dsa_sha3_256") ?? NSNull()),
            ("ml_kem_suite", signedField(doc, "ml_kem_suite") ?? doc["ml_kem_suite"] ?? NSNull()),
            ("ml_kem_pk", signedField(doc, "ml_kem_pk") ?? doc["ml_kem_pk"] ?? NSNull()),
            ("ml_dsa_pk", signedField(doc, "ml_dsa_pk") ?? doc["ml_dsa_pk"] ?? NSNull()),
            ("zk_pub_y", signedField(doc, "zk_pub_y") ?? signedField(doc, "child_pk") ?? NSNull()),
            ("issued_at", signedField(doc, "issued_at") ?? field(doc, "issued_at") ?? NSNull()),
            ("valid_until", signedField(doc, "valid_until") ?? field(doc, "valid_until") ?? NSNull()),
            ("parent_alg", signedField(doc, "parent_alg") ?? field(doc, "parent_alg") ?? NSNull()),
        ]
        if let firewall = signedField(doc, "endpoint_firewall") as? [String: Any] { payload.append(("endpoint_firewall", firewall)) }
        if let ep = signedField(doc, "ep_sha3") as? String, !ep.isEmpty { payload.append(("ep_sha3", ep)) }
        if let spki = (signedField(doc, "parent_root_spki") as? String) ?? (doc["parent_root_spki"] as? String), !spki.isEmpty {
            payload.append(("parent_root_spki", spki))
        }
        for key in additive {
            if let value = signedField(doc, key) { payload.append((key, value)) }
        }
        return payload
    }

    static func payloadValue(_ payload: [(String, Any)], _ key: String) -> Any? {
        payload.first(where: { $0.0 == key })?.1
    }

    static func canonicalDelegationBytes(_ payload: [(String, Any)]) -> Data {
        var base: [(String, Any)] = [
            ("version", payloadValue(payload, "version") ?? NSNull()),
            ("domain", payloadValue(payload, "domain") ?? NSNull()),
            ("pk_tls_sha3_256", payloadValue(payload, "pk_tls_sha3_256") ?? NSNull()),
            ("pk_child_dsa_sha3_256", payloadValue(payload, "pk_child_dsa_sha3_256") ?? NSNull()),
            ("ml_kem_suite", payloadValue(payload, "ml_kem_suite") ?? NSNull()),
            ("ml_kem_pk", payloadValue(payload, "ml_kem_pk") ?? NSNull()),
            ("ml_dsa_pk", payloadValue(payload, "ml_dsa_pk") ?? NSNull()),
            ("zk_pub_y", payloadValue(payload, "zk_pub_y") ?? NSNull()),
            ("issued_at", payloadValue(payload, "issued_at") ?? NSNull()),
            ("valid_until", payloadValue(payload, "valid_until") ?? NSNull()),
            ("parent_alg", payloadValue(payload, "parent_alg") ?? NSNull()),
        ]
        if let firewall = payloadValue(payload, "endpoint_firewall") as? [String: Any] {
            base.append(("endpoint_firewall", RawJSON(text: jsonPairs(normalizePolicy(firewall)))))
        }
        if let ep = payloadValue(payload, "ep_sha3") as? String, !ep.isEmpty { base.append(("ep_sha3", ep)) }
        if let spki = payloadValue(payload, "parent_root_spki") as? String, !spki.isEmpty { base.append(("parent_root_spki", spki)) }
        for key in additive {
            if let value = payloadValue(payload, key) { base.append((key, value)) }
        }
        return Data("\(delegationLabel)\n\(jsonPairs(base))".utf8)
    }

    static func decodeSpki(_ text: String?, leaf: Data) -> Data {
        guard let text, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return leaf }
        var clean = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.contains("BEGIN") {
            clean = clean.replacingOccurrences(of: "-----BEGIN [^-]+-----", with: "", options: .regularExpression)
                .replacingOccurrences(of: "-----END [^-]+-----", with: "", options: .regularExpression)
                .replacingOccurrences(of: "\\s+", with: "", options: .regularExpression)
        }
        if clean.range(of: "^[0-9a-fA-F]+$", options: .regularExpression) != nil, clean.count % 2 == 0, let hex = Data(hex: clean) { return hex }
        return Data(base64Encoded: clean) ?? leaf
    }

    static func decodeKeyMaterial(_ text: String?) -> Data? {
        guard let text, !text.isEmpty else { return nil }
        let clean = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.range(of: "^[0-9a-fA-F]+$", options: .regularExpression) != nil, clean.count % 2 == 0 { return Data(hex: clean) }
        return Data(base64Encoded: clean)
    }

    static func verifyParentSig(alg: String, spki: Data, message: Data, signatureB64: String) -> Bool {
        guard let signature = Data(base64Encoded: signatureB64) else { return false }
        let name = alg.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.caseInsensitiveCompare("Ed25519") == .orderedSame {
            guard let key = spkiBitString(spki), key.count == 32 else { return false }
            return Ed25519.verify(publicKey: key, message: message, signature: signature)
        }
        if name.caseInsensitiveCompare("RSA-SHA256") == .orderedSame {
            return RsaSha256.verify(spki: spki, message: message, signature: signature)
        }
        if name.caseInsensitiveCompare("ECDSA-SHA256") == .orderedSame {
            guard let point = spkiBitString(spki) else { return false }
            return Schnorr.verifyEcdsa(publicKey: point, message: message, signature: signature)
        }
        return false
    }

    private static func sortedUnique(_ values: [String]) -> [String] {
        Array(Set(values.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })).sorted()
    }

    private static func sortedPorts(_ values: [Int]) -> [Int] {
        Array(Set(values.filter { $0 >= 1 && $0 <= 65535 })).sorted()
    }

    static func spkiBitString(_ spki: Data) -> Data? {
        let bytes = [UInt8](spki)
        guard bytes.count > 8, bytes[0] == 0x30 else { return nil }
        var offset = derLength(bytes, 1).1
        guard offset < bytes.count, bytes[offset] == 0x30 else { return nil }
        let alg = derLength(bytes, offset + 1)
        offset = alg.1 + alg.0
        guard offset < bytes.count, bytes[offset] == 0x03 else { return nil }
        let bits = derLength(bytes, offset + 1)
        let start = bits.1 + 1
        guard start + bits.0 - 1 <= bytes.count else { return nil }
        return Data(bytes[start..<(bits.1 + bits.0)])
    }

    static func derLength(_ bytes: [UInt8], _ offset: Int) -> (Int, Int) {
        guard offset < bytes.count else { return (0, offset) }
        if bytes[offset] & 0x80 == 0 { return (Int(bytes[offset]), offset + 1) }
        let count = Int(bytes[offset] & 0x7f)
        var length = 0
        for i in 0..<count where offset + 1 + i < bytes.count { length = (length << 8) | Int(bytes[offset + 1 + i]) }
        return (length, offset + 1 + count)
    }
}

enum RsaSha256 {
    static func verify(spki: Data, message: Data, signature: Data) -> Bool {
        guard let key = CertbotWire.spkiBitString(spki) else { return false }
        let bytes = [UInt8](key)
        guard bytes.first == 0x30 else { return false }
        var offset = CertbotWire.derLength(bytes, 1).1
        guard offset < bytes.count, bytes[offset] == 0x02 else { return false }
        let nLen = CertbotWire.derLength(bytes, offset + 1)
        let n = BigUInt(bytes: Array(bytes[nLen.1..<(nLen.1 + nLen.0)]))
        offset = nLen.1 + nLen.0
        guard offset < bytes.count, bytes[offset] == 0x02 else { return false }
        let eLen = CertbotWire.derLength(bytes, offset + 1)
        let e = BigUInt(bytes: Array(bytes[eLen.1..<(eLen.1 + eLen.0)]))
        let recovered = powMod(BigUInt(bytes: [UInt8](signature)).mod(n), e, n)
        var modulusBytes = nLen.0
        if nLen.0 > 0 && bytes[nLen.1] == 0 { modulusBytes -= 1 }
        let encoded = fixedBytes(recovered, modulusBytes)
        let digest = [UInt8](Sha256.hash(message))
        let prefix: [UInt8] = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20]
        let body = prefix + digest
        guard encoded.count >= body.count + 11, encoded[0] == 0x00, encoded[1] == 0x01 else { return false }
        var i = 2
        while i < encoded.count && encoded[i] == 0xff { i += 1 }
        guard i >= 10, i < encoded.count, encoded[i] == 0x00 else { return false }
        return Array(encoded[(i + 1)...]) == body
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

    private static func fixedBytes(_ value: BigUInt, _ length: Int) -> [UInt8] {
        var bytes: [UInt8] = []
        for limb in value.limbs.reversed() {
            bytes.append(UInt8((limb >> 24) & 0xff))
            bytes.append(UInt8((limb >> 16) & 0xff))
            bytes.append(UInt8((limb >> 8) & 0xff))
            bytes.append(UInt8(limb & 0xff))
        }
        while bytes.first == 0 && bytes.count > 1 { bytes.removeFirst() }
        if bytes.count > length { bytes = Array(bytes.suffix(length)) }
        while bytes.count < length { bytes.insert(0, at: 0) }
        return bytes
    }
}

enum Ed25519 {
    private static let p = BigUInt(hex: "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
    private static let l = BigUInt(hex: "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed")
    private static let d = BigUInt(hex: "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3")
    private static let bx = BigUInt(hex: "216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a")
    private static let by = BigUInt(hex: "6666666666666666666666666666666666666666666666666666666666666658")

    private struct Point {
        var x: BigUInt
        var y: BigUInt
        var z: BigUInt
        var t: BigUInt
    }

    static func verify(publicKey: Data, message: Data, signature: Data) -> Bool {
        let sig = [UInt8](signature)
        let pub = [UInt8](publicKey)
        guard sig.count == 64, pub.count == 32, let a = decode(pub), let r = decode(Array(sig[0..<32])) else { return false }
        let s = BigUInt(bytes: Array(sig[32..<64].reversed()))
        if s >= l { return false }
        var material = Array(sig[0..<32])
        material.append(contentsOf: pub)
        material.append(contentsOf: message)
        let h = BigUInt(bytes: [UInt8](Sha512.hash(Data(material))).reversed()).mod(l)
        let left = scalarmult(s, base())
        let right = add(r, scalarmult(h, a))
        return equal(left, right)
    }

    private static func base() -> Point { Point(x: bx, y: by, z: BigUInt(1), t: (bx * by).mod(p)) }

    private static func decode(_ bytes: [UInt8]) -> Point? {
        guard bytes.count == 32 else { return nil }
        var copy = bytes
        let sign = copy[31] >> 7
        copy[31] &= 0x7f
        let y = BigUInt(bytes: copy.reversed())
        if y >= p { return nil }
        let y2 = (y * y).mod(p)
        let u = (y2 + p - BigUInt(1)).mod(p)
        let v = ((d * y2).mod(p) + BigUInt(1)).mod(p)
        guard var x = recoverX(u, v) else { return nil }
        if x.isOdd != (sign == 1) { x = (p - x).mod(p) }
        if x.isZero && sign == 1 { return nil }
        return Point(x: x, y: y, z: BigUInt(1), t: (x * y).mod(p))
    }

    private static func recoverX(_ u: BigUInt, _ v: BigUInt) -> BigUInt? {
        let v3 = (((v * v).mod(p) * v).mod(p))
        let v7 = (((v3 * v3).mod(p) * v).mod(p))
        let uv7 = (u * v7).mod(p)
        var x = (u * v3).mod(p) * powMod(uv7, (p - BigUInt(5)) / BigUInt(8), p)
        x = x.mod(p)
        let vx2 = (v * ((x * x).mod(p))).mod(p)
        if vx2 == u { return x }
        if vx2 == (p - u).mod(p) {
            let sqrtM1 = powMod(BigUInt(2), (p - BigUInt(1)) / BigUInt(4), p)
            return (x * sqrtM1).mod(p)
        }
        return nil
    }

    private static func add(_ p1: Point, _ p2: Point) -> Point {
        let a = ((p1.y + p - p1.x).mod(p) * (p2.y + p - p2.x).mod(p)).mod(p)
        let b = ((p1.y + p1.x).mod(p) * (p2.y + p2.x).mod(p)).mod(p)
        let c = ((p1.t * ((d + d).mod(p))).mod(p) * p2.t).mod(p)
        let dd = ((p1.z * BigUInt(2)).mod(p) * p2.z).mod(p)
        let e = (b + p - a).mod(p)
        let f = (dd + p - c).mod(p)
        let g = (dd + c).mod(p)
        let h = (b + a).mod(p)
        return Point(x: (e * f).mod(p), y: (g * h).mod(p), z: (f * g).mod(p), t: (e * h).mod(p))
    }

    private static func scalarmult(_ scalar: BigUInt, _ point: Point) -> Point {
        var result = Point(x: BigUInt(0), y: BigUInt(1), z: BigUInt(1), t: BigUInt(0))
        var cur = point
        var n = scalar
        while !n.isZero {
            if n.isOdd { result = add(result, cur) }
            cur = add(cur, cur)
            n = n.shr1()
        }
        return result
    }

    private static func equal(_ a: Point, _ b: Point) -> Bool {
        ((a.x * b.z).mod(p) == (b.x * a.z).mod(p)) && ((a.y * b.z).mod(p) == (b.y * a.z).mod(p))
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
}


// MARK: - F14: Reverse-Compatible Taproot-Style ECDSA P-384 Verifier (ELYSIUMX2-MERGE-V1)

struct TaprootMergeObserved {
    let domain: String
    let ipv4: String
    let ipv6: String
    let port: Int
    let pqcMldsa65PubSha256: String
    let pqcMlkem768PubSha256: String
    let liveLeafPubKeyHex: String
}

struct TaprootMergeResult {
    let valid: Bool
    let reason: String?
    let computedMergedHex: String?
    let tweakHex: String?
}

enum TaprootMerge {
    static let scheme = "ELYSIUMX2-MERGE-V1"
    static let curve = "secp384r1"
    static let curveFailReason = "curve check failed: Q0 + t(domain, IP, port, PQC keys)*G does not equal the live TLS leaf public key (domain/IP/port/PQC mismatch or tampered key)"

    private static let p = BigUInt(hex: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff")
    private static let a = p - BigUInt(3)
    private static let b = BigUInt(hex: "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef")
    private static let n = BigUInt(hex: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973")
    private static let gx = BigUInt(hex: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7")
    private static let gy = BigUInt(hex: "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")
    private static let p384SpkiPrefix: [UInt8] = [
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
    ]

    private struct P384Point {
        var x: BigUInt
        var y: BigUInt
        var inf: Bool = false
        static let infinity = P384Point(x: .zero, y: .zero, inf: true)
    }

    private static func modSub(_ x: BigUInt, _ y: BigUInt, _ m: BigUInt) -> BigUInt {
        let xm = x.mod(m)
        let ym = y.mod(m)
        return xm >= ym ? (xm - ym) : (xm + m - ym)
    }

    private static func powMod(_ base: BigUInt, _ exp: BigUInt, _ m: BigUInt) -> BigUInt {
        var result = BigUInt(1)
        var bVal = base.mod(m)
        var e = exp
        while !e.isZero {
            if e.isOdd { result = (result * bVal).mod(m) }
            bVal = (bVal * bVal).mod(m)
            e = e.shr1()
        }
        return result
    }

    private static func invP(_ value: BigUInt) -> BigUInt {
        powMod(value.mod(p), p - BigUInt(2), p)
    }

    private static func isOnCurve(_ pt: P384Point) -> Bool {
        if pt.inf || pt.x >= p || pt.y >= p { return false }
        let lhs = (pt.y * pt.y).mod(p)
        let x2 = (pt.x * pt.x).mod(p)
        let x3 = (x2 * pt.x).mod(p)
        let rhs = (x3 + (a * pt.x).mod(p) + b).mod(p)
        return lhs == rhs
    }

    private static func pointDouble(_ p1: P384Point) -> P384Point {
        if p1.inf || p1.y.isZero { return .infinity }
        let num = (BigUInt(3) * ((p1.x * p1.x).mod(p)) + a).mod(p)
        let den = invP((BigUInt(2) * p1.y).mod(p))
        let lam = (num * den).mod(p)
        let x3 = modSub((lam * lam).mod(p), (BigUInt(2) * p1.x).mod(p), p)
        let y3 = modSub((lam * modSub(p1.x, x3, p)).mod(p), p1.y, p)
        return P384Point(x: x3, y: y3)
    }

    private static func pointAdd(_ p1: P384Point, _ p2: P384Point) -> P384Point {
        if p1.inf { return p2 }
        if p2.inf { return p1 }
        if p1.x == p2.x {
            if (p1.y + p2.y).mod(p).isZero { return .infinity }
            return pointDouble(p1)
        }
        let num = modSub(p2.y, p1.y, p)
        let den = invP(modSub(p2.x, p1.x, p))
        let lam = (num * den).mod(p)
        let x3 = modSub(modSub((lam * lam).mod(p), p1.x, p), p2.x, p)
        let y3 = modSub((lam * modSub(p1.x, x3, p)).mod(p), p1.y, p)
        return P384Point(x: x3, y: y3)
    }

    private static func scalarMul(_ k: BigUInt, _ pt: P384Point) -> P384Point {
        var scalar = k.mod(n)
        var res = P384Point.infinity
        var addend = pt
        while !scalar.isZero {
            if scalar.isOdd { res = pointAdd(res, addend) }
            addend = pointDouble(addend)
            scalar = scalar.shr1()
        }
        return res
    }

    private static func hexPad96(_ v: BigUInt) -> String {
        var out = ""
        for i in stride(from: 11, through: 0, by: -1) {
            let limb: UInt32 = i < v.limbs.count ? v.limbs[i] : 0
            out += String(format: "%08x", limb)
        }
        return out
    }

    private static func parseUncompressedPoint(_ hexStr: String) -> P384Point? {
        let clean = hexStr.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard clean.count == 194, clean.hasPrefix("04") else { return nil }
        for ch in clean {
            if !((ch >= "0" && ch <= "9") || (ch >= "a" && ch <= "f")) { return nil }
        }
        let xStart = clean.index(clean.startIndex, offsetBy: 2)
        let yStart = clean.index(clean.startIndex, offsetBy: 98)
        let x = BigUInt(hex: String(clean[xStart..<yStart]))
        let y = BigUInt(hex: String(clean[yStart...]))
        let pt = P384Point(x: x, y: y)
        return isOnCurve(pt) ? pt : nil
    }

    static func extractP384Uncompressed(from pkTls: Data) -> String? {
        let bytes = [UInt8](pkTls)
        // iOS SecKeyCopyExternalRepresentation for EC P-384 returns raw 97-byte uncompressed 04||X||Y directly
        if bytes.count == 97 && bytes[0] == 0x04 {
            return pkTls.hex
        }
        // Standard DER SPKI (120 bytes)
        if bytes.count == 120 && Array(bytes[0..<23]) == p384SpkiPrefix && bytes[23] == 0x04 {
            return Data(bytes[23..<120]).hex
        }
        return nil
    }

    static func buildTranscript(q0Hex: String, observed: TaprootMergeObserved) -> String {
        let domain = observed.domain.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        let ipv4 = observed.ipv4.trimmingCharacters(in: .whitespacesAndNewlines)
        let rawV6 = observed.ipv6.trimmingCharacters(in: .whitespacesAndNewlines)
        let ipv6 = rawV6.isEmpty ? "" : (CertFirewall.expandIpv6(CertFirewall.normalizeIp(rawV6)) ?? rawV6.lowercased())
        let port = String(observed.port)
        let dsa = observed.pqcMldsa65PubSha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let kem = observed.pqcMlkem768PubSha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return [scheme, q0Hex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), domain, ipv4, ipv6, port, dsa, kem].joined(separator: "|")
    }

    static func verify(meta: [String: Any]?, observed: TaprootMergeObserved) -> TaprootMergeResult {
        guard let meta else {
            return TaprootMergeResult(valid: false, reason: "no taproot_merge metadata", computedMergedHex: nil, tweakHex: nil)
        }
        guard (meta["scheme"] as? String) == scheme, (meta["curve"] as? String) == curve else {
            return TaprootMergeResult(valid: false, reason: "unsupported taproot_merge scheme or curve", computedMergedHex: nil, tweakHex: nil)
        }
        let q0Hex = (meta["base_public_key_q0_hex"] as? String) ?? ""
        guard let q0 = parseUncompressedPoint(q0Hex) else {
            return TaprootMergeResult(valid: false, reason: "invalid base_public_key_q0_hex on secp384r1", computedMergedHex: nil, tweakHex: nil)
        }
        let liveHex = observed.liveLeafPubKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard parseUncompressedPoint(liveHex) != nil else {
            return TaprootMergeResult(valid: false, reason: "invalid live TLS leaf public key on secp384r1", computedMergedHex: nil, tweakHex: nil)
        }
        let transcript = buildTranscript(q0Hex: q0Hex, observed: observed)
        let digest = Sha512.sha384(Data(transcript.utf8))
        let tweakHex = digest.hex
        let t = BigUInt(bytes: [UInt8](digest)).mod(n)
        if t.isZero {
            return TaprootMergeResult(valid: false, reason: "degenerate zero tweak", computedMergedHex: nil, tweakHex: tweakHex)
        }
        let tG = scalarMul(t, P384Point(x: gx, y: gy))
        let qExpected = pointAdd(q0, tG)
        if qExpected.inf {
            return TaprootMergeResult(valid: false, reason: curveFailReason, computedMergedHex: nil, tweakHex: tweakHex)
        }
        let computedHex = "04" + hexPad96(qExpected.x) + hexPad96(qExpected.y)
        let declaredHex = ((meta["merged_public_key_q_hex"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if computedHex != liveHex || (!declaredHex.isEmpty && computedHex != declaredHex) {
            return TaprootMergeResult(valid: false, reason: curveFailReason, computedMergedHex: computedHex, tweakHex: tweakHex)
        }
        return TaprootMergeResult(valid: true, reason: nil, computedMergedHex: computedHex, tweakHex: tweakHex)
    }
}
