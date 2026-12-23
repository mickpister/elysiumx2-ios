import Foundation

/// NIST MD6-128: d = 128, r = 72, L = 64.
enum Md6 {
    private static let q: [UInt64] = [
        0x7311c2812425cfa0, 0x6432286434aac8e7, 0xb60450e9ef68b7c1, 0xe8fb23908d9f06f1,
        0xdd2e76cba691e5bf, 0x0cd0d63b2c30bc41, 0x1f8ccf6823058f8a, 0x54e5ed5b88e3775d,
        0x4ad12aae0a6d6031, 0x3e7f16bb88222e0d, 0x8af8671d3fb50c2c, 0x995ad1178bd25c31,
        0xc878c1dd04c4b633, 0x3b72066c7a1552ac, 0x0d6f3522631effcb,
    ]
    private static let rs = [10, 5, 13, 10, 11, 12, 2, 7, 14, 15, 7, 13, 11, 7, 6, 12]
    private static let ls = [11, 24, 9, 16, 15, 9, 27, 15, 6, 2, 29, 8, 15, 5, 31, 9]

    static func hash128(_ data: Data) -> Data {
        var state = State()
        state.append(data)
        return state.finish()
    }

    static func hash128Hex(_ data: Data) -> String {
        hash128(data).map { String(format: "%02x", $0) }.joined()
    }

    private static func compress(_ block: [UInt64], ell: Int, index: Int, z: Int, pad: Int) -> [UInt64] {
        var a = [UInt64](repeating: 0, count: 72 * 16 + 89)
        for j in 0..<15 { a[j] = q[j] }
        a[23] = (UInt64(ell) << 56) | UInt64(index)
        a[24] = (UInt64(72) << 48) | (UInt64(64) << 40) | (UInt64(z) << 36) | (UInt64(pad) << 20) | 128
        for j in 0..<64 { a[25 + j] = block[j] }
        var s: UInt64 = 0x0123456789abcdef
        var i = 89
        var j = 0
        while j < 72 * 16 {
            for step in 0..<16 {
                var x = s
                x ^= a[i + step - 89]
                x ^= a[i + step - 17]
                x ^= a[i + step - 18] & a[i + step - 21]
                x ^= a[i + step - 31] & a[i + step - 67]
                x ^= x >> rs[step]
                a[i + step] = x ^ (x << ls[step])
            }
            s = (s << 1) ^ (s >> 63) ^ (s & 0x7311c2812425cfa0)
            i += 16
            j += 16
        }
        let base = (72 - 1) * 16 + 89
        return Array(a[base..<(base + 16)])
    }

    private struct State {
        var bits = [Int](repeating: 0, count: 29)
        var index = [Int](repeating: 0, count: 29)
        var blocks = Array(repeating: [UInt64](repeating: 0, count: 64), count: 29)
        var top = 1
        var hash = [UInt64](repeating: 0, count: 16)

        mutating func append(_ data: Data) {
            let bytes = [UInt8](data)
            var offset = 0
            while offset < bytes.count {
                let room = 4096 - bits[1]
                let take = min(bytes.count - offset, room / 8)
                let start = bits[1] / 8
                for i in 0..<take {
                    let pos = start + i
                    let shift = 56 - (pos & 7) * 8
                    blocks[1][pos >> 3] |= UInt64(bytes[offset + i]) << shift
                }
                offset += take
                bits[1] += take * 8
                if bits[1] == 4096 && offset < bytes.count { process(1, final: false) }
            }
        }

        mutating func process(_ ell: Int, final: Bool) {
            if !final {
                if bits[ell] < 4096 { return }
            } else if ell == top {
                if ell == 65 {
                    if bits[ell] == 1024 && index[ell] > 0 { return }
                } else if ell > 1 && bits[ell] == 1024 {
                    return
                }
            }
            let z = final && ell == top ? 1 : 0
            let pad = 4096 - bits[ell]
            let compressed = compress(blocks[ell], ell: ell, index: index[ell], z: z, pad: pad)
            bits[ell] = 0
            index[ell] += 1
            blocks[ell] = [UInt64](repeating: 0, count: 64)
            if z == 1 {
                hash = compressed
                return
            }
            let next = min(ell + 1, 65)
            if next == 65 && index[next] == 0 && bits[next] == 0 { bits[next] = 1024 }
            let dest = bits[next] / 64
            for k in 0..<16 { blocks[next][dest + k] = compressed[k] }
            bits[next] += 1024
            if next > top { top = next }
            process(next, final: final)
        }

        mutating func finish() -> Data {
            var ell = 1
            if top != 1 {
                while ell <= top && bits[ell] == 0 { ell += 1 }
            }
            process(ell, final: true)
            var raw = [UInt8](repeating: 0, count: 128)
            for w in 0..<16 {
                var word = hash[w]
                for b in stride(from: 7, through: 0, by: -1) {
                    raw[w * 8 + b] = UInt8(word & 0xff)
                    word >>= 8
                }
            }
            return Data(raw[112..<128])
        }
    }
}
