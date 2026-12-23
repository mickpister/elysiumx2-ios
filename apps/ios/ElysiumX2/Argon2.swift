import Foundation

/// Argon2id, version 0x13, matching RFC 9106.
enum Argon2 {
    static func id(password: Data, salt: Data, iterations: Int, memoryKB: Int, parallelism: Int, length: Int) -> Data {
        let p = max(parallelism, 1)
        var m = max(memoryKB, 8 * p)
        m = (m / (4 * p)) * (4 * p)
        let laneLength = m / p
        let segmentLength = laneLength / 4

        var h0in = Data()
        func le32(_ value: Int) {
            var v = UInt32(value).littleEndian
            withUnsafeBytes(of: &v) { h0in.append(contentsOf: $0) }
        }
        le32(p)
        le32(length)
        le32(m)
        le32(iterations)
        le32(0x13)
        le32(2)
        le32(password.count)
        h0in.append(password)
        le32(salt.count)
        h0in.append(salt)
        le32(0)
        le32(0)
        let h0 = Blake2b.hash(h0in, outLen: 64)

        var memory = [Block](repeating: Block(), count: m)
        for lane in 0..<p {
            memory[lane * laneLength] = initialBlock(h0, index: 0, lane: lane)
            memory[lane * laneLength + 1] = initialBlock(h0, index: 1, lane: lane)
        }

        for pass in 0..<iterations {
            for slice in 0..<4 {
                for lane in 0..<p {
                    fillSegment(
                        memory: &memory,
                        pass: pass,
                        lane: lane,
                        slice: slice,
                        lanes: p,
                        laneLength: laneLength,
                        segmentLength: segmentLength,
                        iterations: iterations
                    )
                }
            }
        }

        var final = memory[(p - 1) * laneLength + laneLength - 1]
        if p > 1 {
            for lane in 0..<(p - 1) {
                final.xor(memory[lane * laneLength + laneLength - 1])
            }
        }
        return Blake2b.longHash(final.bytes(), outLen: length)
    }

    private static func initialBlock(_ h0: Data, index: Int, lane: Int) -> Block {
        var input = h0
        var a = UInt32(index).littleEndian
        var b = UInt32(lane).littleEndian
        withUnsafeBytes(of: &a) { input.append(contentsOf: $0) }
        withUnsafeBytes(of: &b) { input.append(contentsOf: $0) }
        return Block(Blake2b.longHash(input, outLen: 1024))
    }

    private static func fillSegment(
        memory: inout [Block],
        pass: Int,
        lane: Int,
        slice: Int,
        lanes: Int,
        laneLength: Int,
        segmentLength: Int,
        iterations: Int
    ) {
        let dataIndependent = pass == 0 && slice < 2
        var address = Block()
        var input = Block()
        if dataIndependent {
            input.words[0] = UInt64(pass)
            input.words[1] = UInt64(lane)
            input.words[2] = UInt64(slice)
            input.words[3] = UInt64(memory.count)
            input.words[4] = UInt64(iterations)
            input.words[5] = 2
        }
        var startingIndex = 0
        if pass == 0 && slice == 0 {
            startingIndex = 2
            if dataIndependent {
                nextAddresses(&address, &input)
            }
        }
        var current = lane * laneLength + slice * segmentLength + startingIndex
        for index in startingIndex..<segmentLength {
            let previous = current % laneLength == 0 ? current + laneLength - 1 : current - 1
            let pseudo: UInt64
            if dataIndependent {
                if index % 128 == 0 { nextAddresses(&address, &input) }
                pseudo = address.words[index % 128]
            } else {
                pseudo = memory[previous].words[0]
            }
            let refLane: Int
            if pass == 0 && slice == 0 {
                refLane = lane
            } else {
                refLane = Int((pseudo >> 32) % UInt64(lanes))
            }
            let reference = indexReference(
                pass: pass,
                slice: slice,
                index: index,
                lane: lane,
                refLane: refLane,
                laneLength: laneLength,
                segmentLength: segmentLength,
                pseudo: UInt32(truncatingIfNeeded: pseudo)
            )
            let refIndex = refLane * laneLength + reference
            var next = compress(memory[previous], memory[refIndex])
            if pass != 0 { next.xor(memory[current]) }
            memory[current] = next
            current += 1
        }
    }

    private static func nextAddresses(_ address: inout Block, _ input: inout Block) {
        input.words[6] += 1
        address = compress(Block(), input)
        address = compress(Block(), address)
    }

    private static func indexReference(
        pass: Int,
        slice: Int,
        index: Int,
        lane: Int,
        refLane: Int,
        laneLength: Int,
        segmentLength: Int,
        pseudo: UInt32
    ) -> Int {
        var referenceArea: Int
        if pass == 0 {
            if slice == 0 {
                referenceArea = index - 1
            } else if refLane == lane {
                referenceArea = slice * segmentLength + index - 1
            } else {
                referenceArea = slice * segmentLength + (index == 0 ? -1 : 0)
            }
        } else if refLane == lane {
            referenceArea = laneLength - segmentLength + index - 1
        } else {
            referenceArea = laneLength - segmentLength + (index == 0 ? -1 : 0)
        }
        let relative = referenceArea - 1 - Int((UInt64(referenceArea) * UInt64((UInt64(pseudo) * UInt64(pseudo)) >> 32)) >> 32)
        let start = (pass == 0 || slice == 3) ? 0 : (slice + 1) * segmentLength
        return (start + relative) % laneLength
    }

    private static func compress(_ x: Block, _ y: Block) -> Block {
        var r = x
        r.xor(y)
        var q = r
        for i in 0..<8 {
            blakeRound(&q.words, offset: i * 16)
        }
        for i in 0..<8 {
            var column = [UInt64](repeating: 0, count: 16)
            for j in 0..<8 {
                column[2 * j] = q.words[16 * j + 2 * i]
                column[2 * j + 1] = q.words[16 * j + 2 * i + 1]
            }
            blakeRound(&column, offset: 0)
            for j in 0..<8 {
                q.words[16 * j + 2 * i] = column[2 * j]
                q.words[16 * j + 2 * i + 1] = column[2 * j + 1]
            }
        }
        q.xor(r)
        return q
    }

    private static func blakeRound(_ v: inout [UInt64], offset: Int) {
        func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            v[offset + a] = v[offset + a] &+ v[offset + b] &+ (2 &* (v[offset + a] & 0xffffffff) &* (v[offset + b] & 0xffffffff))
            v[offset + d] = rotr(v[offset + d] ^ v[offset + a], 32)
            v[offset + c] = v[offset + c] &+ v[offset + d] &+ (2 &* (v[offset + c] & 0xffffffff) &* (v[offset + d] & 0xffffffff))
            v[offset + b] = rotr(v[offset + b] ^ v[offset + c], 24)
            v[offset + a] = v[offset + a] &+ v[offset + b] &+ (2 &* (v[offset + a] & 0xffffffff) &* (v[offset + b] & 0xffffffff))
            v[offset + d] = rotr(v[offset + d] ^ v[offset + a], 16)
            v[offset + c] = v[offset + c] &+ v[offset + d] &+ (2 &* (v[offset + c] & 0xffffffff) &* (v[offset + d] & 0xffffffff))
            v[offset + b] = rotr(v[offset + b] ^ v[offset + c], 63)
        }
        g(0, 4, 8, 12); g(1, 5, 9, 13); g(2, 6, 10, 14); g(3, 7, 11, 15)
        g(0, 5, 10, 15); g(1, 6, 11, 12); g(2, 7, 8, 13); g(3, 4, 9, 14)
    }

    private static func rotr(_ value: UInt64, _ shift: Int) -> UInt64 {
        (value >> shift) | (value << (64 - shift))
    }

    struct Block {
        var words = [UInt64](repeating: 0, count: 128)
        init() {}
        init(_ data: Data) {
            let bytes = [UInt8](data)
            for i in 0..<128 {
                var word: UInt64 = 0
                for b in 0..<8 { word |= UInt64(bytes[i * 8 + b]) << (8 * b) }
                words[i] = word
            }
        }
        mutating func xor(_ other: Block) {
            for i in 0..<128 { words[i] ^= other.words[i] }
        }
        func bytes() -> Data {
            var out = Data(count: 1024)
            for i in 0..<128 {
                var word = words[i]
                for b in 0..<8 {
                    out[i * 8 + b] = UInt8(word & 0xff)
                    word >>= 8
                }
            }
            return out
        }
    }
}

enum Blake2b {
    static func longHash(_ message: Data, outLen: Int) -> Data {
        if outLen <= 64 { return hash(prefixed(outLen, message), outLen: outLen) }
        var out = Data()
        var previous = hash(prefixed(outLen, message), outLen: 64)
        out.append(previous.prefix(32))
        var remaining = outLen - 32
        while remaining > 64 {
            previous = hash(previous, outLen: 64)
            out.append(previous.prefix(32))
            remaining -= 32
        }
        out.append(hash(previous, outLen: remaining))
        return out
    }

    private static func prefixed(_ outLen: Int, _ message: Data) -> Data {
        var data = Data()
        var v = UInt32(outLen).littleEndian
        withUnsafeBytes(of: &v) { data.append(contentsOf: $0) }
        data.append(message)
        return data
    }

    static func hash(_ message: Data, outLen: Int) -> Data {
        var h: [UInt64] = [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ]
        h[0] ^= 0x01010000 ^ UInt64(outLen)
        let bytes = [UInt8](message)
        var offset = 0
        var counter: UInt64 = 0
        while bytes.count - offset > 128 {
            counter += 128
            compress(&h, Array(bytes[offset..<(offset + 128)]), counter, last: false)
            offset += 128
        }
        let rest = Array(bytes[offset...])
        counter += UInt64(rest.count)
        let block = rest + [UInt8](repeating: 0, count: 128 - rest.count)
        compress(&h, block, counter, last: true)
        var out = Data()
        for word in h {
            var w = word
            for _ in 0..<8 {
                out.append(UInt8(w & 0xff))
                w >>= 8
            }
        }
        return out.prefix(outLen)
    }

    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ]

    private static func compress(_ h: inout [UInt64], _ block: [UInt8], _ counter: UInt64, last: Bool) {
        var m = [UInt64](repeating: 0, count: 16)
        for i in 0..<16 {
            var word: UInt64 = 0
            for b in 0..<8 { word |= UInt64(block[i * 8 + b]) << (8 * b) }
            m[i] = word
        }
        var v = h + [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ]
        v[12] ^= counter
        if last { v[14] ^= ~0 }
        func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
            v[a] = v[a] &+ v[b] &+ x
            v[d] = rotr(v[d] ^ v[a], 32)
            v[c] = v[c] &+ v[d]
            v[b] = rotr(v[b] ^ v[c], 24)
            v[a] = v[a] &+ v[b] &+ y
            v[d] = rotr(v[d] ^ v[a], 16)
            v[c] = v[c] &+ v[d]
            v[b] = rotr(v[b] ^ v[c], 63)
        }
        for round in 0..<12 {
            let s = sigma[round]
            g(0, 4, 8, 12, m[s[0]], m[s[1]])
            g(1, 5, 9, 13, m[s[2]], m[s[3]])
            g(2, 6, 10, 14, m[s[4]], m[s[5]])
            g(3, 7, 11, 15, m[s[6]], m[s[7]])
            g(0, 5, 10, 15, m[s[8]], m[s[9]])
            g(1, 6, 11, 12, m[s[10]], m[s[11]])
            g(2, 7, 8, 13, m[s[12]], m[s[13]])
            g(3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for i in 0..<8 { h[i] ^= v[i] ^ v[i + 8] }
    }

    private static func rotr(_ value: UInt64, _ shift: Int) -> UInt64 {
        (value >> shift) | (value << (64 - shift))
    }
}
