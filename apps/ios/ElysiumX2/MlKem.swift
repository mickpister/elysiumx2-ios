import Foundation

/// ML-KEM-768 and ML-KEM-1024, FIPS 203.
enum MlKem {
    struct Params {
        let k: Int
        let eta1: Int
        let du: Int
        let dv: Int
        var pkLen: Int { 384 * k + 32 }
        var skLen: Int { 768 * k + 96 }
        var ctLen: Int { 32 * (du * k + dv) }
    }

    static let kem768 = Params(k: 3, eta1: 2, du: 10, dv: 4)
    static let kem1024 = Params(k: 4, eta1: 2, du: 11, dv: 5)

    static func keygen(seed: [UInt8], params: Params) -> (publicKey: [UInt8], secretKey: [UInt8]) {
        precondition(seed.count == 64)
        let keys = pkeKeygen(Array(seed.prefix(32)), params)
        let h = Keccak.sha3_256(keys.publicKey)
        let secret = keys.secretKey + keys.publicKey + h + Array(seed.suffix(32))
        return (keys.publicKey, secret)
    }

    static func encapsulate(publicKey: [UInt8], message: [UInt8], params: Params) -> (cipherText: [UInt8], sharedSecret: [UInt8]) {
        precondition(publicKey.count == params.pkLen && message.count == 32)
        let h = Keccak.sha3_256(publicKey)
        let g = Keccak.sha3_512(message + h)
        let shared = Array(g.prefix(32))
        let coins = Array(g.suffix(32))
        let cipher = pkeEncrypt(publicKey, message, coins, params)
        return (cipher, shared)
    }

    static func decapsulate(cipherText: [UInt8], secretKey: [UInt8], params: Params) -> [UInt8] {
        precondition(cipherText.count == params.ctLen && secretKey.count == params.skLen)
        let dkLen = 384 * params.k
        let dk = Array(secretKey.prefix(dkLen))
        let ek = Array(secretKey[dkLen..<(dkLen + params.pkLen)])
        let h = Array(secretKey[(dkLen + params.pkLen)..<(dkLen + params.pkLen + 32)])
        let z = Array(secretKey.suffix(32))
        let message = pkeDecrypt(dk, cipherText, params)
        let g = Keccak.sha3_512(message + h)
        var shared = Array(g.prefix(32))
        let coins = Array(g.suffix(32))
        let expected = pkeEncrypt(ek, message, coins, params)
        let reject = Keccak.shake256(z + cipherText, outLen: 32)
        if !equal(expected, cipherText) { shared = reject }
        return shared
    }

    private static func pkeKeygen(_ d: [UInt8], _ params: Params) -> (publicKey: [UInt8], secretKey: [UInt8]) {
        let g = Keccak.sha3_512(d + [UInt8(params.k)])
        let rho = Array(g.prefix(32))
        let sigma = Array(g.suffix(32))
        var nonce: UInt8 = 0
        var s = [[Int]]()
        var e = [[Int]]()
        for _ in 0..<params.k {
            s.append(samplePolyCBD(prf(sigma, nonce, params.eta1), params.eta1))
            nonce += 1
        }
        for _ in 0..<params.k {
            e.append(samplePolyCBD(prf(sigma, nonce, params.eta1), params.eta1))
            nonce += 1
        }
        let a = matrix(rho, params.k, transpose: false)
        var t = [[Int]]()
        for i in 0..<params.k {
            var acc = [Int](repeating: 0, count: 256)
            for j in 0..<params.k {
                acc = add(acc, multiplyNTTs(a[i][j], ntt(s[j])))
            }
            t.append(add(acc, ntt(e[i])))
        }
        var publicKey = [UInt8]()
        var secretKey = [UInt8]()
        for poly in t { publicKey += byteEncode(poly, 12) }
        publicKey += rho
        for poly in s { secretKey += byteEncode(ntt(poly), 12) }
        return (publicKey, secretKey)
    }

    private static func pkeEncrypt(_ publicKey: [UInt8], _ message: [UInt8], _ coins: [UInt8], _ params: Params) -> [UInt8] {
        var t = [[Int]]()
        for i in 0..<params.k {
            t.append(byteDecode(Array(publicKey[(i * 384)..<((i + 1) * 384)]), 12))
        }
        let rho = Array(publicKey.suffix(32))
        var nonce: UInt8 = 0
        var y = [[Int]]()
        var e1 = [[Int]]()
        for _ in 0..<params.k {
            y.append(samplePolyCBD(prf(coins, nonce, params.eta1), params.eta1))
            nonce += 1
        }
        for _ in 0..<params.k {
            e1.append(samplePolyCBD(prf(coins, nonce, 2), 2))
            nonce += 1
        }
        let e2 = samplePolyCBD(prf(coins, nonce, 2), 2)
        let a = matrix(rho, params.k, transpose: true)
        var u = [[Int]]()
        for i in 0..<params.k {
            var acc = [Int](repeating: 0, count: 256)
            for j in 0..<params.k {
                acc = add(acc, multiplyNTTs(a[i][j], ntt(y[j])))
            }
            u.append(add(invNTT(acc), e1[i]))
        }
        var v = [Int](repeating: 0, count: 256)
        for i in 0..<params.k {
            v = add(v, multiplyNTTs(t[i], ntt(y[i])))
        }
        v = add(add(invNTT(v), e2), byteDecode(message, 1).map { decompress($0, 1) })
        var cipher = [UInt8]()
        for poly in u { cipher += byteEncode(poly.map { compress($0, params.du) }, params.du) }
        cipher += byteEncode(v.map { compress($0, params.dv) }, params.dv)
        return cipher
    }

    private static func pkeDecrypt(_ secretKey: [UInt8], _ cipher: [UInt8], _ params: Params) -> [UInt8] {
        var u = [[Int]]()
        var offset = 0
        let uBytes = 32 * params.du
        for _ in 0..<params.k {
            let encoded = byteDecode(Array(cipher[offset..<(offset + uBytes)]), params.du)
            u.append(encoded.map { decompress($0, params.du) })
            offset += uBytes
        }
        let vBytes = 32 * params.dv
        let v = byteDecode(Array(cipher[offset..<(offset + vBytes)]), params.dv).map { decompress($0, params.dv) }
        var s = [[Int]]()
        for i in 0..<params.k {
            s.append(byteDecode(Array(secretKey[(i * 384)..<((i + 1) * 384)]), 12))
        }
        var acc = [Int](repeating: 0, count: 256)
        for i in 0..<params.k {
            acc = add(acc, multiplyNTTs(s[i], ntt(u[i])))
        }
        let w = sub(v, invNTT(acc))
        return byteEncode(w.map { compress($0, 1) }, 1)
    }

    private static func matrix(_ rho: [UInt8], _ k: Int, transpose: Bool) -> [[[Int]]] {
        var a = Array(repeating: Array(repeating: [Int](), count: k), count: k)
        for i in 0..<k {
            for j in 0..<k {
                let x = transpose ? i : j
                let y = transpose ? j : i
                a[i][j] = sampleNTT(rho + [UInt8(x), UInt8(y)])
            }
        }
        return a
    }

    private static func sampleNTT(_ seed: [UInt8]) -> [Int] {
        var poly = [Int](repeating: 0, count: 256)
        var count = 0
        var counter = 0
        while count < 256 {
            let block = Keccak.shake128(seed, outLen: counter + 168)
            // squeeze incrementally by requesting a growing prefix; fine for vault use
            let bytes = Array(block[counter..<(counter + 168)])
            counter += 168
            var i = 0
            while i + 3 <= bytes.count && count < 256 {
                let d1 = Int(bytes[i]) | ((Int(bytes[i + 1]) & 0x0f) << 8)
                let d2 = (Int(bytes[i + 1]) >> 4) | (Int(bytes[i + 2]) << 4)
                if d1 < 3329 { poly[count] = d1; count += 1 }
                if d2 < 3329 && count < 256 { poly[count] = d2; count += 1 }
                i += 3
            }
        }
        return poly
    }

    private static func prf(_ seed: [UInt8], _ nonce: UInt8, _ eta: Int) -> [UInt8] {
        Keccak.shake256(seed + [nonce], outLen: 64 * eta)
    }

    private static func samplePolyCBD(_ bytes: [UInt8], _ eta: Int) -> [Int] {
        var bits = [Int]()
        bits.reserveCapacity(bytes.count * 8)
        for byte in bytes {
            for b in 0..<8 { bits.append(Int((byte >> b) & 1)) }
        }
        var poly = [Int](repeating: 0, count: 256)
        for i in 0..<256 {
            var x = 0
            var y = 0
            for j in 0..<eta {
                x += bits[2 * i * eta + j]
                y += bits[2 * i * eta + eta + j]
            }
            poly[i] = modq(x - y)
        }
        return poly
    }

    private static func byteEncode(_ poly: [Int], _ bits: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32 * bits)
        var index = 0
        var buffer = 0
        var filled = 0
        for coeff in poly {
            buffer |= (coeff & ((1 << bits) - 1)) << filled
            filled += bits
            while filled >= 8 {
                out[index] = UInt8(buffer & 0xff)
                index += 1
                buffer >>= 8
                filled -= 8
            }
        }
        return out
    }

    private static func byteDecode(_ bytes: [UInt8], _ bits: Int) -> [Int] {
        var poly = [Int](repeating: 0, count: 256)
        var index = 0
        var buffer = 0
        var filled = 0
        for i in 0..<256 {
            while filled < bits {
                buffer |= Int(bytes[index]) << filled
                index += 1
                filled += 8
            }
            var value = buffer & ((1 << bits) - 1)
            if bits == 12 { value %= 3329 }
            poly[i] = value
            buffer >>= bits
            filled -= bits
        }
        return poly
    }

    private static func compress(_ x: Int, _ d: Int) -> Int {
        let t = modq(x)
        return Int((UInt64(t) * UInt64(1 << d) + 1664) / 3329) & ((1 << d) - 1)
    }

    private static func decompress(_ y: Int, _ d: Int) -> Int {
        Int((UInt64(y) * 3329 + UInt64(1 << (d - 1))) >> d)
    }

    private static func ntt(_ poly: [Int]) -> [Int] {
        var f = poly.map(modq)
        var i = 1
        var len = 128
        while len >= 2 {
            var start = 0
            while start < 256 {
                let zeta = pow17(bitRev7(i))
                i += 1
                for j in start..<(start + len) {
                    let t = modq(zeta * f[j + len])
                    f[j + len] = modq(f[j] - t)
                    f[j] = modq(f[j] + t)
                }
                start += 2 * len
            }
            len >>= 1
        }
        return f
    }

    private static func invNTT(_ poly: [Int]) -> [Int] {
        var f = poly
        var i = 127
        var len = 2
        while len <= 128 {
            var start = 0
            while start < 256 {
                let zeta = pow17(bitRev7(i))
                i -= 1
                for j in start..<(start + len) {
                    let t = f[j]
                    f[j] = modq(t + f[j + len])
                    f[j + len] = modq(zeta * (f[j + len] - t))
                }
                start += 2 * len
            }
            len <<= 1
        }
        return f.map { modq($0 * 3303) }
    }

    private static func multiplyNTTs(_ a: [Int], _ b: [Int]) -> [Int] {
        var out = [Int](repeating: 0, count: 256)
        for i in 0..<128 {
            let gamma = pow17(2 * bitRev7(i) + 1)
            let product = baseMul(a[2 * i], a[2 * i + 1], b[2 * i], b[2 * i + 1], gamma)
            out[2 * i] = product.0
            out[2 * i + 1] = product.1
        }
        return out
    }

    private static func baseMul(_ a0: Int, _ a1: Int, _ b0: Int, _ b1: Int, _ gamma: Int) -> (Int, Int) {
        (modq(a0 * b0 + a1 * b1 * gamma), modq(a0 * b1 + a1 * b0))
    }

    private static func add(_ a: [Int], _ b: [Int]) -> [Int] {
        (0..<256).map { modq(a[$0] + b[$0]) }
    }

    private static func sub(_ a: [Int], _ b: [Int]) -> [Int] {
        (0..<256).map { modq(a[$0] - b[$0]) }
    }

    private static func modq(_ x: Int) -> Int {
        var r = x % 3329
        if r < 0 { r += 3329 }
        return r
    }

    private static func bitRev7(_ value: Int) -> Int {
        var x = value
        var out = 0
        for _ in 0..<7 {
            out = (out << 1) | (x & 1)
            x >>= 1
        }
        return out
    }

    private static func pow17(_ exp: Int) -> Int {
        var result = 1
        var base = 17
        var e = exp
        while e > 0 {
            if e & 1 == 1 { result = modq(result * base) }
            base = modq(base * base)
            e >>= 1
        }
        return result
    }

    private static func equal(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }
}
