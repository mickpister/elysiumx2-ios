import Foundation

enum VaultDerive {
    private static let splitA: [UInt8] = [
        0x9c, 0x14, 0x7a, 0xe1, 0x03, 0xb8, 0x55, 0x2d, 0x6f, 0xc0, 0x91, 0x48, 0xda, 0x27, 0xbe, 0x73,
        0x0e, 0xf4, 0x39, 0x86, 0x5b, 0xa2, 0x1d, 0xc7, 0x68, 0x30, 0xef, 0x94, 0x4a, 0xd1, 0x07, 0xbc,
    ]
    private static let splitB: [UInt8] = [
        0x51, 0xaa, 0x0c, 0x37, 0xe8, 0x6d, 0x92, 0xf0, 0x1b, 0x74, 0xc5, 0x29, 0x83, 0xde, 0x46, 0x0f,
        0xb3, 0x58, 0xe2, 0x1a, 0x97, 0x40, 0xcd, 0x65, 0x2e, 0xf9, 0x14, 0x8b, 0x70, 0x36, 0xa9, 0x5d,
    ]
    private static let splitC: [UInt8] = [
        0x2f, 0x63, 0xd8, 0x04, 0xbb, 0x19, 0x7e, 0xc4, 0x80, 0x3a, 0x56, 0xed, 0x11, 0x98, 0x4c, 0xa7,
        0x75, 0x0b, 0xe6, 0x32, 0xc9, 0x5f, 0x18, 0x84, 0xd0, 0x47, 0x9a, 0x21, 0x6c, 0xf5, 0x0d, 0xb2,
    ]

    static func normalizeOrigin(_ input: String) throws -> String {
        var raw = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { throw VaultError.badURL }
        if !raw.contains("://") { raw = "https://" + raw }
        let parsed = parseAuthority(raw)
        let scheme = parsed.scheme
        guard scheme == "http" || scheme == "https" else { throw VaultError.badURL }
        var host = parsed.host.lowercased()
        if host.hasPrefix("[") && host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        if host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty else { throw VaultError.badURL }
        if host.unicodeScalars.contains(where: { !$0.isASCII }) { host = toASCII(host) }
        let bracketed = host.contains(":") ? "[\(host)]" : host
        let port = parsed.port
        let drop = (scheme == "https" && (port == nil || port == 443)) || (scheme == "http" && (port == nil || port == 80))
        if drop || port == nil { return "\(scheme)://\(bracketed)" }
        return "\(scheme)://\(bracketed):\(port!)"
    }

    private static func parseAuthority(_ raw: String) -> (scheme: String, host: String, port: Int?) {
        let schemeSplit = raw.range(of: "://")
        let scheme = schemeSplit.map { String(raw[..<$0.lowerBound]).lowercased() } ?? "https"
        let rest = schemeSplit.map { String(raw[$0.upperBound...]) } ?? raw
        var authority = rest
        if let cut = authority.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) {
            authority = String(authority[..<cut])
        }
        let hostPort = authority.split(separator: "@").last.map(String.init) ?? authority
        if hostPort.hasPrefix("[") {
            let end = hostPort.firstIndex(of: "]") ?? hostPort.endIndex
            let host = String(hostPort[...end])
            var port: Int?
            if end < hostPort.endIndex {
                let after = hostPort.index(after: end)
                if after < hostPort.endIndex, hostPort[after] == ":" {
                    port = Int(hostPort[hostPort.index(after: after)...])
                }
            }
            return (scheme, host, port)
        }
        if let colon = hostPort.lastIndex(of: ":"), hostPort.firstIndex(of: ":") == colon {
            return (scheme, String(hostPort[..<colon]), Int(hostPort[hostPort.index(after: colon)...]))
        }
        if let url = URL(string: raw), let host = url.host {
            return (scheme, host, url.port)
        }
        return (scheme, hostPort, nil)
    }

    static func toASCII(_ host: String) -> String {
        host.split(separator: ".", omittingEmptySubsequences: false).map { label -> String in
            let text = String(label).lowercased()
            if text.unicodeScalars.allSatisfy({ $0.isASCII }) { return text }
            return "xn--" + punycode(text)
        }.joined(separator: ".")
    }

    private static func punycode(_ input: String) -> String {
        let scalars = Array(input.unicodeScalars.map { Int($0.value) })
        var output = scalars.filter { $0 < 0x80 }.map { Character(UnicodeScalar($0)!) }
        let basic = output.count
        if basic > 0 { output.append("-") }
        var n = 128
        var delta = 0
        var bias = 72
        var handled = basic
        let base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700
        func adapt(_ delta: Int, _ count: Int, _ first: Bool) -> Int {
            var d = first ? delta / damp : delta / 2
            d += d / count
            var k = 0
            while d > ((base - tmin) * tmax) / 2 {
                d /= (base - tmin)
                k += base
            }
            return k + (((base - tmin + 1) * d) / (d + skew))
        }
        func encodeDigit(_ d: Int) -> Character {
            Character(UnicodeScalar(d < 26 ? 97 + d : 22 + d)!)
        }
        while handled < scalars.count {
            let m = scalars.filter { $0 >= n }.min() ?? n
            delta += (m - n) * (handled + 1)
            n = m
            for code in scalars {
                if code < n { delta += 1 }
                if code == n {
                    var q = delta
                    var k = base
                    while true {
                        let t = k <= bias ? tmin : (k >= bias + tmax ? tmax : k - bias)
                        if q < t { break }
                        output.append(encodeDigit(t + (q - t) % (base - t)))
                        q = (q - t) / (base - t)
                        k += base
                    }
                    output.append(encodeDigit(q))
                    bias = adapt(delta, handled + 1, handled == basic)
                    delta = 0
                    handled += 1
                }
            }
            delta += 1
            n += 1
        }
        return String(output)
    }

    static func deriveSitePassword(password: String, siteUrl: String) throws -> String {
        let origin = try normalizeOrigin(siteUrl)
        var salt = siteSalt(origin)
        var passwordBytes = Array(password.utf8)
        let originBytes = Array(origin.utf8)
        var salted = Data()
        salted.append(contentsOf: passwordBytes)
        salted.append(0x1e)
        salted.append(salt)
        salted.append(0x1e)
        salted.append(contentsOf: originBytes)
        var digest = Sha512.hash(salted)
        for _ in 2...50 {
            digest = Sha512.hash(digest)
        }
        let hex = Md6.hash128Hex(digest)
        salted.resetBytes(in: 0..<salted.count)
        digest.resetBytes(in: 0..<digest.count)
        salt.resetBytes(in: 0..<salt.count)
        for i in passwordBytes.indices { passwordBytes[i] = 0 }
        return hex
    }

    private static func siteSalt(_ origin: String) -> Data {
        var secret = (0..<32).map { splitA[$0] ^ splitB[$0] ^ splitC[$0] }
        let reversed = Array(secret.reversed())
        let originBytes = Array(origin.utf8)
        var material = Data()
        material.append(contentsOf: secret)
        material.append(contentsOf: originBytes)
        material.append(contentsOf: reversed)
        material.append(UInt8(originBytes.count & 0xff))
        let salt = Sha512.hash(material)
        for i in secret.indices { secret[i] = 0 }
        return salt
    }
}

enum VaultError: Error {
    case badURL
    case locked
    case rejected
}
