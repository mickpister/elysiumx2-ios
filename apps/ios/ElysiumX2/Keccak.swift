import Foundation

/// SHA-3 and SHAKE, FIPS 202.
enum Keccak {
    static func sha3_256(_ message: [UInt8]) -> [UInt8] {
        sponge(message, rate: 136, suffix: 0x06, outLen: 32)
    }

    static func sha3_512(_ message: [UInt8]) -> [UInt8] {
        sponge(message, rate: 72, suffix: 0x06, outLen: 64)
    }

    static func shake128(_ message: [UInt8], outLen: Int) -> [UInt8] {
        sponge(message, rate: 168, suffix: 0x1f, outLen: outLen)
    }

    static func shake256(_ message: [UInt8], outLen: Int) -> [UInt8] {
        sponge(message, rate: 136, suffix: 0x1f, outLen: outLen)
    }

    static func sponge(_ message: [UInt8], rate: Int, suffix: UInt8, outLen: Int) -> [UInt8] {
        var state = [UInt64](repeating: 0, count: 25)
        var offset = 0
        while offset + rate <= message.count {
            absorb(&state, Array(message[offset..<(offset + rate)]), rate)
            offset += rate
        }
        var block = [UInt8](repeating: 0, count: rate)
        let rest = message.count - offset
        for i in 0..<rest { block[i] = message[offset + i] }
        block[rest] ^= suffix
        block[rate - 1] ^= 0x80
        absorb(&state, block, rate)
        var out = [UInt8]()
        out.reserveCapacity(outLen)
        while out.count < outLen {
            for lane in 0..<(rate / 8) {
                var word = state[lane]
                for _ in 0..<8 {
                    if out.count < outLen { out.append(UInt8(word & 0xff)) }
                    word >>= 8
                }
            }
            if out.count < outLen { permute(&state) }
        }
        return out
    }

    private static func absorb(_ state: inout [UInt64], _ block: [UInt8], _ rate: Int) {
        for i in 0..<(rate / 8) {
            var word: UInt64 = 0
            for b in 0..<8 { word |= UInt64(block[i * 8 + b]) << (8 * b) }
            state[i] ^= word
        }
        permute(&state)
    }

    private static let rc: [UInt64] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]
    private static let rot = [
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14,
    ]

    private static func permute(_ state: inout [UInt64]) {
        for round in 0..<24 {
            var c = [UInt64](repeating: 0, count: 5)
            for x in 0..<5 { c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] }
            for x in 0..<5 {
                let d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1)
                for y in 0..<5 { state[x + 5 * y] ^= d }
            }
            var b = [UInt64](repeating: 0, count: 25)
            for x in 0..<5 {
                for y in 0..<5 {
                    let index = x + 5 * y
                    let dest = y + 5 * ((2 * x + 3 * y) % 5)
                    b[dest] = rotl(state[index], rot[index])
                }
            }
            for x in 0..<5 {
                for y in 0..<5 {
                    state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
                }
            }
            state[0] ^= rc[round]
        }
    }

    private static func rotl(_ value: UInt64, _ shift: Int) -> UInt64 {
        shift == 0 ? value : (value << shift) | (value >> (64 - shift))
    }
}
