import Foundation

enum Schnorr {
    private static let p = BigUInt(hex: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
    private static let a = p - BigUInt(3)
    private static let n = BigUInt(hex: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
    private static let gx = BigUInt(hex: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
    private static let gy = BigUInt(hex: "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")

    static func verify(childPk: Data, nonce: Data, r: Data, sBytes: Data) -> Bool {
        guard let point = decode(childPk), let commitment = decode(r) else { return false }
        let s = BigUInt(bytes: [UInt8](sBytes))
        if s.isZero || s >= n { return false }
        var material = [UInt8](r)
        material.append(contentsOf: childPk)
        material.append(contentsOf: nonce)
        let c = BigUInt(bytes: Keccak.sha3_256(material)).mod(n)
        let left = mul(s, Point(x: gx, y: gy))
        let right = add(commitment, mul(c, point))
        return !left.inf && !right.inf && left.x == right.x && left.y == right.y
    }

    static func verifyCertbot(rBytes: Data, yBytes: Data, sBytes: Data, pkTls: Data, challenge: Data, sid: Data) -> Bool {
        guard rBytes.count == 33, yBytes.count == 33, sBytes.count == 32,
              let commitment = decode(rBytes), let point = decode(yBytes) else { return false }
        let s = BigUInt(bytes: [UInt8](sBytes))
        if s.isZero || s >= n { return false }
        var material = [UInt8](rBytes)
        material.append(contentsOf: yBytes)
        material.append(contentsOf: pkTls)
        material.append(contentsOf: challenge)
        material.append(contentsOf: sid)
        material.append(contentsOf: "ELYSIUMX2-ZK-POK-V2".utf8)
        let e = BigUInt(bytes: Keccak.sha3_256(material)).mod(n)
        if e.isZero { return false }
        let left = mul(s, Point(x: gx, y: gy))
        let right = add(commitment, mul(e, point))
        return !left.inf && !right.inf && left.x == right.x && left.y == right.y
    }

    private struct Point {
        var x: BigUInt
        var y: BigUInt
        var inf = false
    }

    private static func decode(_ bytes: Data) -> Point? {
        let raw = [UInt8](bytes)
        if raw.count == 65, raw[0] == 4 {
            return Point(x: BigUInt(bytes: Array(raw[1..<33])), y: BigUInt(bytes: Array(raw[33..<65])))
        }
        guard raw.count == 33, raw[0] == 2 || raw[0] == 3 else { return nil }
        let x = BigUInt(bytes: Array(raw[1..<33]))
        let y2 = (x * x * x + a * x + BigUInt(hex: "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b")).mod(p)
        var y = powMod(y2, (p + BigUInt(1)).shr1().shr1(), p)
        if (y * y).mod(p) != y2 { return nil }
        let wantOdd = raw[0] == 3
        if y.isOdd != wantOdd { y = (p - y).mod(p) }
        return Point(x: x, y: y)
    }

    static func compressed(_ publicKey: Data) -> Data? {
        guard let point = decode(publicKey) else { return nil }
        var x = point.x
        var bytes = [UInt8](repeating: 0, count: 32)
        for i in (0..<32).reversed() {
            bytes[i] = UInt8(truncatingIfNeeded: x.limbs.first ?? 0)
            x = x.shr1().shr1().shr1().shr1().shr1().shr1().shr1().shr1()
        }
        return Data([point.y.isOdd ? 0x03 : 0x02] + bytes)
    }

    static func isLowS(_ signature: Data) -> Bool {
        let bytes = [UInt8](signature)
        guard bytes.count == 64 else { return false }
        let r = BigUInt(bytes: Array(bytes[0..<32]))
        let s = BigUInt(bytes: Array(bytes[32..<64]))
        let half = n.shr1()
        return !r.isZero && r < n && !s.isZero && !(half < s)
    }

    private static func add(_ p1: Point, _ p2: Point) -> Point {
        if p1.inf { return p2 }
        if p2.inf { return p1 }
        if p1.x == p2.x && (p1.y + p2.y).mod(p).isZero { return Point(x: .zero, y: .zero, inf: true) }
        let lambda: BigUInt
        if p1.x == p2.x && p1.y == p2.y {
            let num = (BigUInt(3) * p1.x * p1.x + a).mod(p)
            lambda = (num * inv((BigUInt(2) * p1.y).mod(p))).mod(p)
        } else {
            lambda = ((p2.y + p - p1.y).mod(p) * inv((p2.x + p - p1.x).mod(p))).mod(p)
        }
        let x = (lambda * lambda + p + p - p1.x - p2.x).mod(p)
        let y = (lambda * (p1.x + p - x).mod(p) + p - p1.y).mod(p)
        return Point(x: x, y: y)
    }

    private static func mul(_ k: BigUInt, _ point: Point) -> Point {
        var n = k.mod(Self.n)
        var acc = Point(x: .zero, y: .zero, inf: true)
        var cur = point
        while !n.isZero {
            if n.isOdd { acc = add(acc, cur) }
            cur = add(cur, cur)
            n = n.shr1()
        }
        return acc
    }

    static func verifyEcdsa(publicKey: Data, message: Data, signature: Data) -> Bool {
        guard let point = decode(publicKey), let parsed = parseSignature(signature) else { return false }
        let r = parsed.0
        let s = parsed.1
        if r.isZero || s.isZero || r >= n || s >= n { return false }
        let z = BigUInt(bytes: [UInt8](Sha256.hash(message))).mod(n)
        let w = invN(s)
        let u1 = (z * w).mod(n)
        let u2 = (r * w).mod(n)
        let sum = add(mul(u1, Point(x: gx, y: gy)), mul(u2, point))
        if sum.inf { return false }
        return sum.x.mod(n) == r
    }

    private static func parseSignature(_ signature: Data) -> (BigUInt, BigUInt)? {
        let bytes = [UInt8](signature)
        if bytes.count == 64 {
            return (BigUInt(bytes: Array(bytes[0..<32])), BigUInt(bytes: Array(bytes[32..<64])))
        }
        guard bytes.count > 8, bytes[0] == 0x30 else { return nil }
        var offset = 2
        if bytes[1] & 0x80 != 0 { offset = 2 + Int(bytes[1] & 0x7f) }
        guard offset < bytes.count, bytes[offset] == 0x02 else { return nil }
        let rLen = Int(bytes[offset + 1])
        let rStart = offset + 2
        guard rStart + rLen + 2 <= bytes.count else { return nil }
        let r = BigUInt(bytes: Array(bytes[rStart..<(rStart + rLen)]))
        let sTag = rStart + rLen
        guard bytes[sTag] == 0x02 else { return nil }
        let sLen = Int(bytes[sTag + 1])
        let sStart = sTag + 2
        guard sStart + sLen <= bytes.count else { return nil }
        return (r, BigUInt(bytes: Array(bytes[sStart..<(sStart + sLen)])))
    }

    private static func invN(_ value: BigUInt) -> BigUInt {
        powMod(value.mod(n), n - BigUInt(2), n)
    }

    private static func inv(_ value: BigUInt) -> BigUInt {
        powMod(value.mod(p), p - BigUInt(2), p)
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

struct BigUInt: Comparable {
    var limbs: [UInt32]

    static let zero = BigUInt(limbs: [0])

    init(_ value: UInt32) { limbs = [value] }
    init(limbs: [UInt32]) {
        self.limbs = limbs
        trim()
    }
    init(hex: String) {
        var bytes: [UInt8] = []
        var text = hex
        if text.count % 2 == 1 { text = "0" + text }
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            bytes.append(UInt8(text[index..<next], radix: 16) ?? 0)
            index = next
        }
        self.init(bytes: bytes)
    }
    init(bytes: [UInt8]) {
        var limbs: [UInt32] = []
        var i = bytes.count
        while i > 0 {
            let start = max(0, i - 4)
            var value: UInt32 = 0
            for b in bytes[start..<i] { value = (value << 8) | UInt32(b) }
            limbs.append(value)
            i = start
        }
        self.init(limbs: limbs.isEmpty ? [0] : limbs)
    }

    var isZero: Bool { limbs.allSatisfy { $0 == 0 } }
    var isOdd: Bool { (limbs.first ?? 0) & 1 == 1 }

    mutating func trim() {
        while limbs.count > 1 && limbs.last == 0 { limbs.removeLast() }
    }

    func shr1() -> BigUInt {
        var out = limbs
        var carry: UInt32 = 0
        for i in stride(from: out.count - 1, through: 0, by: -1) {
            let next = out[i] & 1
            out[i] = (out[i] >> 1) | (carry << 31)
            carry = next
        }
        return BigUInt(limbs: out)
    }

    func mod(_ m: BigUInt) -> BigUInt {
        if self < m { return self }
        return self - (self / m) * m
    }

    static func == (lhs: BigUInt, rhs: BigUInt) -> Bool { lhs.limbs == rhs.limbs }
    static func < (lhs: BigUInt, rhs: BigUInt) -> Bool {
        if lhs.limbs.count != rhs.limbs.count { return lhs.limbs.count < rhs.limbs.count }
        for i in stride(from: lhs.limbs.count - 1, through: 0, by: -1) {
            if lhs.limbs[i] != rhs.limbs[i] { return lhs.limbs[i] < rhs.limbs[i] }
        }
        return false
    }

    static func + (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        let count = max(lhs.limbs.count, rhs.limbs.count)
        var out = [UInt32](repeating: 0, count: count + 1)
        var carry: UInt64 = 0
        for i in 0..<count {
            let sum = UInt64(i < lhs.limbs.count ? lhs.limbs[i] : 0) + UInt64(i < rhs.limbs.count ? rhs.limbs[i] : 0) + carry
            out[i] = UInt32(sum & 0xffffffff)
            carry = sum >> 32
        }
        out[count] = UInt32(carry)
        return BigUInt(limbs: out)
    }

    static func - (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        var out = lhs.limbs
        var borrow: Int64 = 0
        for i in 0..<out.count {
            let sub = Int64(out[i]) - Int64(i < rhs.limbs.count ? rhs.limbs[i] : 0) - borrow
            if sub < 0 {
                out[i] = UInt32(sub + 0x1_0000_0000)
                borrow = 1
            } else {
                out[i] = UInt32(sub)
                borrow = 0
            }
        }
        return BigUInt(limbs: out)
    }

    static func * (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        var out = [UInt32](repeating: 0, count: lhs.limbs.count + rhs.limbs.count)
        for i in 0..<lhs.limbs.count {
            var carry: UInt64 = 0
            for j in 0..<rhs.limbs.count {
                let idx = i + j
                let prod = UInt64(lhs.limbs[i]) * UInt64(rhs.limbs[j]) + UInt64(out[idx]) + carry
                out[idx] = UInt32(prod & 0xffffffff)
                carry = prod >> 32
            }
            var k = i + rhs.limbs.count
            while carry > 0 {
                let sum = UInt64(out[k]) + carry
                out[k] = UInt32(sum & 0xffffffff)
                carry = sum >> 32
                k += 1
                if k == out.count && carry > 0 { out.append(0) }
            }
        }
        return BigUInt(limbs: out)
    }

    static func / (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        precondition(!rhs.isZero)
        if lhs < rhs { return .zero }
        var quotient = BigUInt.zero
        var remainder = BigUInt.zero
        let bits = lhs.limbs.count * 32
        for bit in stride(from: bits - 1, through: 0, by: -1) {
            remainder = remainder.shl1()
            if lhs.bit(bit) { remainder.limbs[0] |= 1 }
            if remainder >= rhs {
                remainder = remainder - rhs
                quotient = quotient.setBit(bit)
            }
        }
        return quotient
    }

    private func bit(_ index: Int) -> Bool {
        let limb = index / 32
        let offset = index % 32
        guard limb < limbs.count else { return false }
        return (limbs[limb] >> offset) & 1 == 1
    }

    private func shl1() -> BigUInt {
        var out = limbs
        var carry: UInt32 = 0
        for i in 0..<out.count {
            let next = out[i] >> 31
            out[i] = (out[i] << 1) | carry
            carry = next
        }
        if carry != 0 { out.append(carry) }
        return BigUInt(limbs: out)
    }

    private func setBit(_ index: Int) -> BigUInt {
        var out = limbs
        let limb = index / 32
        while out.count <= limb { out.append(0) }
        out[limb] |= 1 << (index % 32)
        return BigUInt(limbs: out)
    }
}
