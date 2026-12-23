import Foundation

/// AES-256-GCM and ChaCha20-Poly1305. Ciphertext is followed by the 16-byte tag.
enum Aead {
    static func aesSeal(key: [UInt8], nonce: [UInt8], plain: [UInt8], aad: [UInt8]) -> [UInt8] {
        precondition(key.count == 32 && nonce.count == 12)
        let roundKeys = aesExpand(key)
        let h = aesEncrypt(roundKeys, [UInt8](repeating: 0, count: 16))
        var counter = nonce + [0, 0, 0, 1]
        let cipher = ctr(roundKeys, &counter, plain)
        let tag = gcmTag(h, roundKeys, nonce, aad, cipher)
        return cipher + tag
    }

    static func aesOpen(key: [UInt8], nonce: [UInt8], sealed: [UInt8], aad: [UInt8]) -> [UInt8]? {
        guard key.count == 32, nonce.count == 12, sealed.count >= 16 else { return nil }
        let cipher = Array(sealed.dropLast(16))
        let tag = Array(sealed.suffix(16))
        let roundKeys = aesExpand(key)
        let h = aesEncrypt(roundKeys, [UInt8](repeating: 0, count: 16))
        let expect = gcmTag(h, roundKeys, nonce, aad, cipher)
        guard equal(tag, expect) else { return nil }
        var counter = nonce + [0, 0, 0, 1]
        return ctr(roundKeys, &counter, cipher)
    }

    static func chaSeal(key: [UInt8], nonce: [UInt8], plain: [UInt8], aad: [UInt8]) -> [UInt8] {
        precondition(key.count == 32 && nonce.count == 12)
        let cipher = chachaXor(key, nonce, 1, plain)
        let tag = poly1305(polyKey(key, nonce), pad16(aad) + pad16(cipher) + lengths(aad.count, cipher.count))
        return cipher + tag
    }

    static func chaOpen(key: [UInt8], nonce: [UInt8], sealed: [UInt8], aad: [UInt8]) -> [UInt8]? {
        guard key.count == 32, nonce.count == 12, sealed.count >= 16 else { return nil }
        let cipher = Array(sealed.dropLast(16))
        let tag = Array(sealed.suffix(16))
        let expect = poly1305(polyKey(key, nonce), pad16(aad) + pad16(cipher) + lengths(aad.count, cipher.count))
        guard equal(tag, expect) else { return nil }
        return chachaXor(key, nonce, 1, cipher)
    }

    private static func equal(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }

    private static func gcmTag(_ h: [UInt8], _ roundKeys: [UInt8], _ nonce: [UInt8], _ aad: [UInt8], _ cipher: [UInt8]) -> [UInt8] {
        var y = [UInt8](repeating: 0, count: 16)
        ghash(&y, h, aad)
        ghash(&y, h, cipher)
        var lens = [UInt8](repeating: 0, count: 16)
        write64(&lens, 0, UInt64(aad.count) * 8)
        write64(&lens, 8, UInt64(cipher.count) * 8)
        xorBlock(&y, lens)
        y = gfMul(y, h)
        let j0 = nonce + [0, 0, 0, 1]
        let s = aesEncrypt(roundKeys, j0)
        xorBlock(&y, s)
        return y
    }

    private static func ghash(_ y: inout [UInt8], _ h: [UInt8], _ data: [UInt8]) {
        var offset = 0
        while offset < data.count {
            var block = [UInt8](repeating: 0, count: 16)
            let take = min(16, data.count - offset)
            for i in 0..<take { block[i] = data[offset + i] }
            xorBlock(&y, block)
            y = gfMul(y, h)
            offset += take
        }
    }

    private static func gfMul(_ x: [UInt8], _ y: [UInt8]) -> [UInt8] {
        var z = [UInt8](repeating: 0, count: 16)
        var v = y
        for i in 0..<128 {
            if (x[i / 8] >> (7 - (i % 8))) & 1 == 1 { xorBlock(&z, v) }
            let lsb = v[15] & 1
            var carry: UInt8 = 0
            for b in 0..<16 {
                let next = v[b] & 1
                v[b] = (v[b] >> 1) | (carry << 7)
                carry = next
            }
            if lsb == 1 { v[0] ^= 0xe1 }
        }
        return z
    }

    private static func xorBlock(_ dst: inout [UInt8], _ src: [UInt8]) {
        for i in 0..<16 { dst[i] ^= src[i] }
    }

    private static func write64(_ dst: inout [UInt8], _ offset: Int, _ value: UInt64) {
        var v = value
        for i in 0..<8 {
            dst[offset + 7 - i] = UInt8(v & 0xff)
            v >>= 8
        }
    }

    private static func ctr(_ roundKeys: [UInt8], _ counter: inout [UInt8], _ input: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: input.count)
        var offset = 0
        while offset < input.count {
            inc32(&counter)
            let stream = aesEncrypt(roundKeys, counter)
            let take = min(16, input.count - offset)
            for i in 0..<take { out[offset + i] = input[offset + i] ^ stream[i] }
            offset += take
        }
        return out
    }

    private static func inc32(_ counter: inout [UInt8]) {
        for i in stride(from: 15, through: 12, by: -1) {
            counter[i] &+= 1
            if counter[i] != 0 { break }
        }
    }

    private static let sbox: [UInt8] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
    ]

    private static func aesExpand(_ key: [UInt8]) -> [UInt8] {
        var w = key
        var rcon: UInt8 = 1
        while w.count < 240 {
            var temp = Array(w.suffix(4))
            if w.count % 32 == 0 {
                temp = [sbox[Int(temp[1])], sbox[Int(temp[2])], sbox[Int(temp[3])], sbox[Int(temp[0])]]
                temp[0] ^= rcon
                rcon = xtime(rcon)
            } else if w.count % 32 == 16 {
                temp = temp.map { sbox[Int($0)] }
            }
            let start = w.count - 32
            for i in 0..<4 { w.append(w[start + i] ^ temp[i]) }
        }
        return w
    }

    private static func aesEncrypt(_ roundKeys: [UInt8], _ block: [UInt8]) -> [UInt8] {
        var state = block
        addRound(&state, roundKeys, 0)
        for round in 1..<14 {
            subBytes(&state)
            shiftRows(&state)
            mixColumns(&state)
            addRound(&state, roundKeys, round)
        }
        subBytes(&state)
        shiftRows(&state)
        addRound(&state, roundKeys, 14)
        return state
    }

    private static func addRound(_ state: inout [UInt8], _ keys: [UInt8], _ round: Int) {
        for i in 0..<16 { state[i] ^= keys[round * 16 + i] }
    }

    private static func subBytes(_ state: inout [UInt8]) {
        for i in 0..<16 { state[i] = sbox[Int(state[i])] }
    }

    private static func shiftRows(_ state: inout [UInt8]) {
        let s = state
        state[1] = s[5]; state[5] = s[9]; state[9] = s[13]; state[13] = s[1]
        state[2] = s[10]; state[6] = s[14]; state[10] = s[2]; state[14] = s[6]
        state[3] = s[15]; state[7] = s[3]; state[11] = s[7]; state[15] = s[11]
    }

    private static func mixColumns(_ state: inout [UInt8]) {
        for c in 0..<4 {
            let i = c * 4
            let a = state[i], b = state[i + 1], d = state[i + 2], e = state[i + 3]
            state[i] = xtime(a) ^ xtime(b) ^ b ^ d ^ e
            state[i + 1] = a ^ xtime(b) ^ xtime(d) ^ d ^ e
            state[i + 2] = a ^ b ^ xtime(d) ^ xtime(e) ^ e
            state[i + 3] = xtime(a) ^ a ^ b ^ d ^ xtime(e)
        }
    }

    private static func xtime(_ value: UInt8) -> UInt8 {
        let shifted = value << 1
        return (value & 0x80) == 0 ? shifted : shifted ^ 0x1b
    }

    private static func polyKey(_ key: [UInt8], _ nonce: [UInt8]) -> [UInt8] {
        Array(chachaBlock(key, nonce, 0).prefix(32))
    }

    private static func chachaXor(_ key: [UInt8], _ nonce: [UInt8], _ counter: UInt32, _ input: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: input.count)
        var offset = 0
        var blockCounter = counter
        while offset < input.count {
            let stream = chachaBlock(key, nonce, blockCounter)
            let take = min(64, input.count - offset)
            for i in 0..<take { out[offset + i] = input[offset + i] ^ stream[i] }
            offset += take
            blockCounter += 1
        }
        return out
    }

    private static func chachaBlock(_ key: [UInt8], _ nonce: [UInt8], _ counter: UInt32) -> [UInt8] {
        let state: [UInt32] = [
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
            le32(key, 0), le32(key, 4), le32(key, 8), le32(key, 12),
            le32(key, 16), le32(key, 20), le32(key, 24), le32(key, 28),
            counter, le32(nonce, 0), le32(nonce, 4), le32(nonce, 8),
        ]
        var working = state
        for _ in 0..<10 {
            quarter(&working, 0, 4, 8, 12)
            quarter(&working, 1, 5, 9, 13)
            quarter(&working, 2, 6, 10, 14)
            quarter(&working, 3, 7, 11, 15)
            quarter(&working, 0, 5, 10, 15)
            quarter(&working, 1, 6, 11, 12)
            quarter(&working, 2, 7, 8, 13)
            quarter(&working, 3, 4, 9, 14)
        }
        var out = [UInt8](repeating: 0, count: 64)
        for i in 0..<16 {
            let word = working[i] &+ state[i]
            out[i * 4] = UInt8(word & 0xff)
            out[i * 4 + 1] = UInt8((word >> 8) & 0xff)
            out[i * 4 + 2] = UInt8((word >> 16) & 0xff)
            out[i * 4 + 3] = UInt8((word >> 24) & 0xff)
        }
        return out
    }

    private static func quarter(_ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        s[a] = s[a] &+ s[b]; s[d] = rotl32(s[d] ^ s[a], 16)
        s[c] = s[c] &+ s[d]; s[b] = rotl32(s[b] ^ s[c], 12)
        s[a] = s[a] &+ s[b]; s[d] = rotl32(s[d] ^ s[a], 8)
        s[c] = s[c] &+ s[d]; s[b] = rotl32(s[b] ^ s[c], 7)
    }

    private static func rotl32(_ value: UInt32, _ shift: UInt32) -> UInt32 {
        (value << shift) | (value >> (32 - shift))
    }

    private static func le32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset]) | (UInt32(bytes[offset + 1]) << 8) | (UInt32(bytes[offset + 2]) << 16) | (UInt32(bytes[offset + 3]) << 24)
    }

    private static func pad16(_ data: [UInt8]) -> [UInt8] {
        let rem = data.count % 16
        return rem == 0 ? data : data + [UInt8](repeating: 0, count: 16 - rem)
    }

    private static func lengths(_ aad: Int, _ cipher: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 16)
        var a = UInt64(aad)
        var c = UInt64(cipher)
        for i in 0..<8 {
            out[i] = UInt8(a & 0xff); a >>= 8
            out[8 + i] = UInt8(c & 0xff); c >>= 8
        }
        return out
    }

    private static func poly1305(_ key: [UInt8], _ message: [UInt8]) -> [UInt8] {
        var r = [UInt8](key.prefix(16))
        r[3] &= 15; r[7] &= 15; r[11] &= 15; r[15] &= 15
        r[4] &= 252; r[8] &= 252; r[12] &= 252
        let s = Array(key.suffix(16))
        var acc = [UInt64](repeating: 0, count: 5)
        let rr = limbs(r)
        var offset = 0
        while offset < message.count {
            let take = min(16, message.count - offset)
            var block = [UInt8](repeating: 0, count: 17)
            for i in 0..<take { block[i] = message[offset + i] }
            block[take] = 1
            let n = limbs(block)
            for i in 0..<5 { acc[i] += n[i] }
            acc = mulmod(acc, rr)
            offset += take
        }
        let h = reduce(acc)
        // add s
        var carry: UInt64 = 0
        var out = [UInt8](repeating: 0, count: 16)
        let hb = unlimbs(h)
        for i in 0..<16 {
            let sum = UInt64(hb[i]) + UInt64(s[i]) + carry
            out[i] = UInt8(sum & 0xff)
            carry = sum >> 8
        }
        _ = h
        return out
    }

    private static func limbs(_ bytes: [UInt8]) -> [UInt64] {
        var n = [UInt64](repeating: 0, count: 5)
        var value: UInt64 = 0
        var bits = 0
        var index = 0
        for byte in bytes {
            value |= UInt64(byte) << bits
            bits += 8
            while bits >= 26 && index < 5 {
                n[index] = value & 0x3ffffff
                value >>= 26
                bits -= 26
                index += 1
            }
        }
        if index < 5 { n[index] = value }
        return n
    }

    private static func unlimbs(_ n: [UInt64]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 16)
        var value: UInt64 = 0
        var bits = 0
        var index = 0
        for i in 0..<16 {
            while bits < 8 {
                if index < 5 { value |= n[index] << bits; index += 1 }
                bits += 26
            }
            out[i] = UInt8(value & 0xff)
            value >>= 8
            bits -= 8
        }
        return out
    }

    private static func mulmod(_ a: [UInt64], _ r: [UInt64]) -> [UInt64] {
        var t = [UInt64](repeating: 0, count: 5)
        for i in 0..<5 {
            for j in 0..<5 {
                let product = a[j] * r[i]
                let dest = i + j
                if dest < 5 { t[dest] += product }
                else { t[dest - 5] += product * 5 }
            }
        }
        return reduce(t)
    }

    private static func reduce(_ input: [UInt64]) -> [UInt64] {
        var h = input
        for _ in 0..<2 {
            var carry: UInt64 = 0
            for i in 0..<5 {
                h[i] += carry
                carry = h[i] >> 26
                h[i] &= 0x3ffffff
            }
            h[0] += carry * 5
        }
        // final conditional subtraction of 2^130-5
        var g = h
        var borrow: Int64 = 0
        let p: [UInt64] = [0x3fffffb, 0x3ffffff, 0x3ffffff, 0x3ffffff, 0x3ffffff]
        for i in 0..<5 {
            let diff = Int64(g[i]) - Int64(p[i]) - borrow
            if diff < 0 {
                g[i] = UInt64(diff + (1 << 26))
                borrow = 1
            } else {
                g[i] = UInt64(diff)
                borrow = 0
            }
        }
        return borrow == 0 ? g : h
    }
}
