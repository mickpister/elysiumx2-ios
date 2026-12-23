import Foundation

/// ML-DSA-65, FIPS 204. Pure signatures use an empty context.
enum MlDsa {
    static let publicKeyLength = 1952
    static let secretKeyLength = 4032
    static let signatureLength = 3309

    private static let q = 8380417
    private static let n = 256
    private static let d = 13
    private static let k = 6
    private static let l = 5
    private static let eta = 4
    private static let tau = 49
    private static let gamma1 = 1 << 19
    private static let gamma2 = (8380417 - 1) / 32
    private static let beta = 49 * 4
    private static let omega = 55

    static func keygen(seed: [UInt8]) -> (publicKey: [UInt8], secretKey: [UInt8]) {
        precondition(seed.count == 32)
        let expanded = Keccak.shake256(seed + [UInt8(k), UInt8(l)], outLen: 128)
        let rho = Array(expanded.prefix(32))
        let rhoPrime = Array(expanded[32..<96])
        let signingKey = Array(expanded.suffix(32))
        var s1 = [[Int]]()
        var s2 = [[Int]]()
        for i in 0..<l { s1.append(rejEta(rhoPrime + le16(i))) }
        for i in 0..<k { s2.append(rejEta(rhoPrime + le16(l + i))) }
        var t1 = [[Int]]()
        var t0 = [[Int]]()
        for i in 0..<k {
            var acc = [Int](repeating: 0, count: n)
            for j in 0..<l {
                let a = rejNTT(rho + [UInt8(j), UInt8(i)])
                let prod = mulNTT(a, ntt(s1[j]))
                for c in 0..<n { acc[c] = mod(acc[c] + prod[c]) }
            }
            let t = invNTT(acc).enumerated().map { mod($0.element + s2[i][$0.offset]) }
            var p1 = [Int]()
            var p0 = [Int]()
            for coeff in t {
                let rounded = power2Round(coeff)
                p1.append(rounded.0)
                p0.append(rounded.1)
            }
            t1.append(p1)
            t0.append(p0)
        }
        let publicKey = rho + packT1(t1)
        let tr = Keccak.shake256(publicKey, outLen: 64)
        let secretKey = rho + signingKey + tr + packSigned(s1, bits: 4, bias: eta) + packSigned(s2, bits: 4, bias: eta) + packSigned(t0, bits: 13, bias: 1 << (d - 1))
        return (publicKey, secretKey)
    }

    static func sign(message: [UInt8], secretKey: [UInt8], entropy: [UInt8]) -> [UInt8] {
        precondition(secretKey.count == secretKeyLength && entropy.count == 32)
        let rho = Array(secretKey.prefix(32))
        let signingKey = Array(secretKey[32..<64])
        let tr = Array(secretKey[64..<128])
        var offset = 128
        var s1 = [[Int]]()
        var s2 = [[Int]]()
        var t0 = [[Int]]()
        for _ in 0..<l {
            s1.append(unpackBits(Array(secretKey[offset..<(offset + 128)]), bits: 4, count: n, bias: eta))
            offset += 128
        }
        for _ in 0..<k {
            s2.append(unpackBits(Array(secretKey[offset..<(offset + 128)]), bits: 4, count: n, bias: eta))
            offset += 128
        }
        for _ in 0..<k {
            t0.append(unpackBits(Array(secretKey[offset..<(offset + 416)]), bits: 13, count: n, bias: 1 << (d - 1)))
            offset += 416
        }
        let matrix = expandA(rho)
        let mu = Keccak.shake256(tr + [0, 0] + message, outLen: 64)
        let rhoPrime = Keccak.shake256(signingKey + entropy + mu, outLen: 64)
        var kappa = 0
        for _ in 0..<1000 {
            var y = [[Int]]()
            for _ in 0..<l {
                let buf = Keccak.shake256(rhoPrime + le16(kappa), outLen: 640)
                y.append(unpackBits(buf, bits: 20, count: n, bias: gamma1))
                kappa += 1
            }
            let yHat = y.map(ntt)
            var w = [[Int]]()
            var w1 = [[Int]]()
            for i in 0..<k {
                var acc = [Int](repeating: 0, count: n)
                for j in 0..<l {
                    let prod = mulNTT(matrix[i][j], yHat[j])
                    for c in 0..<n { acc[c] = mod(acc[c] + prod[c]) }
                }
                let wi = invNTT(acc)
                w.append(wi)
                w1.append(wi.map(highBits))
            }
            let cTilde = Keccak.shake256(mu + packW1(w1), outLen: 48)
            let challenge = ntt(sampleInBall(cTilde))
            var z = [[Int]]()
            var bad = false
            for i in 0..<l {
                let cs = invNTT(mulNTT(challenge, ntt(s1[i])))
                let zi = y[i].enumerated().map { center($0.element + cs[$0.offset]) }
                if normInf(zi) >= gamma1 - beta { bad = true }
                z.append(zi)
            }
            if bad { continue }
            for i in 0..<k {
                let cs2 = invNTT(mulNTT(challenge, ntt(s2[i])))
                let r0 = w[i].enumerated().map { lowBits(mod($0.element - cs2[$0.offset])) }
                if normInf(r0) >= gamma2 - beta { bad = true }
            }
            if bad { continue }
            var hints = [[Int]]()
            var hintCount = 0
            for i in 0..<k {
                let cs2 = invNTT(mulNTT(challenge, ntt(s2[i])))
                let ct0 = invNTT(mulNTT(challenge, ntt(t0[i]))).map(center)
                if normInf(ct0) >= gamma2 { bad = true; break }
                var h = [Int]()
                for c in 0..<n {
                    let bit = makeHint(-ct0[c], mod(w[i][c] - cs2[c] + ct0[c]))
                    h.append(bit)
                    hintCount += bit
                }
                hints.append(h)
            }
            if bad || hintCount > omega { continue }
            var hintEnc = [UInt8](repeating: 0, count: omega + k)
            var cursor = 0
            for i in 0..<k {
                for c in 0..<n where hints[i][c] == 1 {
                    hintEnc[cursor] = UInt8(c)
                    cursor += 1
                }
                hintEnc[omega + i] = UInt8(cursor)
            }
            return cTilde + packZ(z) + hintEnc
        }
        return []
    }

    static func verify(signature: [UInt8], message: [UInt8], publicKey: [UInt8]) -> Bool {
        guard signature.count == signatureLength, publicKey.count == publicKeyLength else { return false }
        let rho = Array(publicKey.prefix(32))
        var t1 = [[Int]]()
        var offset = 32
        for _ in 0..<k {
            t1.append(unpackRaw(Array(publicKey[offset..<(offset + 320)]), bits: 10, count: n))
            offset += 320
        }
        let cTilde = Array(signature.prefix(48))
        let z = unpackZ(Array(signature[48..<(48 + l * 640)]))
        if z.contains(where: { normInf($0) >= gamma1 - beta }) { return false }
        let hintBytes = Array(signature.suffix(omega + k))
        var hints = Array(repeating: [Int](repeating: 0, count: n), count: k)
        var cursor = 0
        for i in 0..<k {
            let end = Int(hintBytes[omega + i])
            if end < cursor || end > omega { return false }
            var previous = -1
            while cursor < end {
                let index = Int(hintBytes[cursor])
                if index <= previous { return false }
                hints[i][index] = 1
                previous = index
                cursor += 1
            }
        }
        while cursor < omega {
            if hintBytes[cursor] != 0 { return false }
            cursor += 1
        }
        let matrix = expandA(rho)
        let tr = Keccak.shake256(publicKey, outLen: 64)
        let mu = Keccak.shake256(tr + [0, 0] + message, outLen: 64)
        let challenge = ntt(sampleInBall(cTilde))
        let zHat = z.map(ntt)
        var w1 = [[Int]]()
        for i in 0..<k {
            var acc = [Int](repeating: 0, count: n)
            for j in 0..<l {
                let prod = mulNTT(matrix[i][j], zHat[j])
                for c in 0..<n { acc[c] = mod(acc[c] + prod[c]) }
            }
            let ct1 = mulNTT(challenge, ntt(t1[i].map { $0 << d }))
            let approx = invNTT(acc.enumerated().map { mod($0.element - ct1[$0.offset]) })
            w1.append(approx.enumerated().map { useHint(hints[i][$0.offset], $0.element) })
        }
        return Keccak.shake256(mu + packW1(w1), outLen: 48) == cTilde
    }

    private static func expandA(_ rho: [UInt8]) -> [[[Int]]] {
        (0..<k).map { i in (0..<l).map { j in rejNTT(rho + [UInt8(j), UInt8(i)]) } }
    }

    private static func rejNTT(_ seed: [UInt8]) -> [Int] {
        var out = [Int]()
        let buf = Keccak.shake128(seed, outLen: 4096)
        var i = 0
        while i + 3 <= buf.count && out.count < n {
            let value = Int(buf[i]) | (Int(buf[i + 1]) << 8) | ((Int(buf[i + 2]) & 0x7f) << 16)
            if value < q { out.append(value) }
            i += 3
        }
        return out
    }

    private static func rejEta(_ seed: [UInt8]) -> [Int] {
        var out = [Int]()
        let buf = Keccak.shake256(seed, outLen: 4096)
        for byte in buf {
            for nibble in [Int(byte & 0x0f), Int(byte >> 4)] where nibble < 9 && out.count < n {
                out.append(eta - nibble)
            }
        }
        return out
    }

    private static func sampleInBall(_ seed: [UInt8]) -> [Int] {
        var c = [Int](repeating: 0, count: n)
        let buf = Keccak.shake256(seed, outLen: 272)
        var signs: UInt64 = 0
        for i in 0..<8 { signs |= UInt64(buf[i]) << (8 * i) }
        var pos = 8
        for i in (n - tau)..<n {
            var j = Int(buf[pos])
            pos += 1
            while j > i {
                j = Int(buf[pos])
                pos += 1
            }
            c[i] = c[j]
            c[j] = (signs & 1) == 1 ? -1 : 1
            signs >>= 1
        }
        return c
    }

    private static func ntt(_ poly: [Int]) -> [Int] {
        var f = poly.map(mod)
        var i = 1
        var len = 128
        while len >= 1 {
            var start = 0
            while start < n {
                let zeta = pow1753(bitRev8(i))
                i += 1
                for j in start..<(start + len) {
                    let t = mod(zeta * f[j + len])
                    f[j + len] = mod(f[j] - t)
                    f[j] = mod(f[j] + t)
                }
                start += 2 * len
            }
            len >>= 1
        }
        return f
    }

    private static func invNTT(_ poly: [Int]) -> [Int] {
        var f = poly.map(mod)
        var i = 255
        var len = 1
        while len <= 128 {
            var start = 0
            while start < n {
                let zeta = pow1753(bitRev8(i))
                i -= 1
                for j in start..<(start + len) {
                    let t = f[j]
                    f[j] = mod(t + f[j + len])
                    f[j + len] = mod(zeta * (f[j + len] - t))
                }
                start += 2 * len
            }
            len <<= 1
        }
        return f.map { mod($0 * 8347681) }
    }

    private static func mulNTT(_ a: [Int], _ b: [Int]) -> [Int] {
        (0..<n).map { mod(a[$0] * b[$0]) }
    }

    private static func power2Round(_ r: Int) -> (Int, Int) {
        let rp = mod(r)
        var r0 = rp & ((1 << d) - 1)
        if r0 > (1 << (d - 1)) { r0 -= 1 << d }
        return ((rp - r0) >> d, r0)
    }

    private static func decompose(_ r: Int) -> (Int, Int) {
        let rp = mod(r)
        var r0 = rp % (2 * gamma2)
        if r0 > gamma2 { r0 -= 2 * gamma2 }
        if rp - r0 == q - 1 { return (0, r0 - 1) }
        return ((rp - r0) / (2 * gamma2), r0)
    }

    private static func highBits(_ r: Int) -> Int { decompose(r).0 }
    private static func lowBits(_ r: Int) -> Int { decompose(r).1 }

    private static func makeHint(_ z: Int, _ r: Int) -> Int {
        highBits(r) != highBits(mod(r + z)) ? 1 : 0
    }

    private static func useHint(_ h: Int, _ r: Int) -> Int {
        let parts = decompose(r)
        let m = (q - 1) / (2 * gamma2)
        if h == 1 && parts.1 > 0 { return (parts.0 + 1) % m }
        if h == 1 && parts.1 <= 0 { return (parts.0 - 1 + m) % m }
        return parts.0
    }

    private static func packT1(_ polys: [[Int]]) -> [UInt8] {
        packRaw(polys.flatMap { $0 }, bits: 10)
    }

    private static func packW1(_ polys: [[Int]]) -> [UInt8] {
        packRaw(polys.flatMap { $0 }, bits: 4)
    }

    private static func packZ(_ polys: [[Int]]) -> [UInt8] {
        packRaw(polys.flatMap { $0.map { gamma1 - center($0) } }, bits: 20)
    }

    private static func packSigned(_ polys: [[Int]], bits: Int, bias: Int) -> [UInt8] {
        packRaw(polys.flatMap { $0.map { bias - $0 } }, bits: bits)
    }

    private static func packRaw(_ values: [Int], bits: Int) -> [UInt8] {
        var out = [UInt8]()
        var buf = 0
        var filled = 0
        let mask = (1 << bits) - 1
        for value in values {
            buf |= (value & mask) << filled
            filled += bits
            while filled >= 8 {
                out.append(UInt8(buf & 0xff))
                buf >>= 8
                filled -= 8
            }
        }
        return out
    }

    private static func unpackBits(_ bytes: [UInt8], bits: Int, count: Int, bias: Int) -> [Int] {
        var out = [Int]()
        var buf = 0
        var filled = 0
        var index = 0
        let mask = (1 << bits) - 1
        for _ in 0..<count {
            while filled < bits {
                buf |= Int(bytes[index]) << filled
                index += 1
                filled += 8
            }
            out.append(bias - (buf & mask))
            buf >>= bits
            filled -= bits
        }
        return out
    }

    private static func unpackRaw(_ bytes: [UInt8], bits: Int, count: Int) -> [Int] {
        var out = [Int]()
        var buf = 0
        var filled = 0
        var index = 0
        let mask = (1 << bits) - 1
        for _ in 0..<count {
            while filled < bits {
                buf |= Int(bytes[index]) << filled
                index += 1
                filled += 8
            }
            out.append(buf & mask)
            buf >>= bits
            filled -= bits
        }
        return out
    }

    private static func unpackZ(_ bytes: [UInt8]) -> [[Int]] {
        var polys = [[Int]]()
        var buf = 0
        var filled = 0
        var index = 0
        for _ in 0..<l {
            var poly = [Int]()
            for _ in 0..<n {
                while filled < 20 {
                    buf |= Int(bytes[index]) << filled
                    index += 1
                    filled += 8
                }
                poly.append(gamma1 - (buf & 0xfffff))
                buf >>= 20
                filled -= 20
            }
            polys.append(poly)
        }
        return polys
    }

    private static func normInf(_ poly: [Int]) -> Int {
        poly.map { abs(center($0)) }.max() ?? 0
    }

    private static func le16(_ value: Int) -> [UInt8] {
        [UInt8(value & 0xff), UInt8((value >> 8) & 0xff)]
    }

    private static func mod(_ x: Int) -> Int {
        var r = x % q
        if r < 0 { r += q }
        return r
    }

    private static func center(_ x: Int) -> Int {
        let r = mod(x)
        return r > q / 2 ? r - q : r
    }

    private static func bitRev8(_ value: Int) -> Int {
        var x = value
        var out = 0
        for _ in 0..<8 {
            out = (out << 1) | (x & 1)
            x >>= 1
        }
        return out
    }

    private static func pow1753(_ exp: Int) -> Int {
        var result = 1
        var base = 1753
        var e = exp
        while e > 0 {
            if e & 1 == 1 { result = mod(result * base) }
            base = mod(base * base)
            e >>= 1
        }
        return result
    }
}
