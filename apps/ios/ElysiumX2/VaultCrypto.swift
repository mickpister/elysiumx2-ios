import Foundation
#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

enum VaultCrypto {
    static func random(_ count: Int) -> Data {
        var data = Data(count: count)
        let fd = open("/dev/urandom", O_RDONLY)
        precondition(fd >= 0)
        data.withUnsafeMutableBytes { buffer in
            var filled = 0
            while filled < count {
                let n = read(fd, buffer.baseAddress!.advanced(by: filled), count - filled)
                precondition(n > 0)
                filled += n
            }
        }
        close(fd)
        return data
    }

    static func sha3_256(_ data: Data) -> Data {
        Data(Keccak.sha3_256([UInt8](data)))
    }

    static func hkdfExtract(salt: Data, ikm: Data) -> Data {
        hmacSHA3(key: salt, data: ikm)
    }

    static func hkdfExpand(prk: Data, info: Data, length: Int) -> Data {
        var out = Data()
        var previous = Data()
        var counter: UInt8 = 1
        while out.count < length {
            var block = previous
            block.append(info)
            block.append(counter)
            previous = hmacSHA3(key: prk, data: block)
            out.append(previous)
            counter += 1
        }
        return out.prefix(length)
    }

    static func hmacSHA3(key: Data, data: Data) -> Data {
        var keyBytes = [UInt8](key)
        if keyBytes.count > 136 { keyBytes = Keccak.sha3_256(keyBytes) }
        if keyBytes.count < 136 { keyBytes += [UInt8](repeating: 0, count: 136 - keyBytes.count) }
        let ipad = keyBytes.map { $0 ^ 0x36 }
        let opad = keyBytes.map { $0 ^ 0x5c }
        let inner = Keccak.sha3_256(ipad + [UInt8](data))
        return Data(Keccak.sha3_256(opad + inner))
    }

    static func argon2id(password: Data, salt: Data, iterations: Int, memoryKB: Int, parallelism: Int, length: Int) -> Data {
        Argon2.id(password: password, salt: salt, iterations: iterations, memoryKB: memoryKB, parallelism: parallelism, length: length)
    }

    static func aesSeal(key: Data, nonce: Data, plain: Data, aad: Data) -> Data {
        Data(Aead.aesSeal(key: [UInt8](key), nonce: [UInt8](nonce), plain: [UInt8](plain), aad: [UInt8](aad)))
    }

    static func aesOpen(key: Data, nonce: Data, sealed: Data, aad: Data) -> Data? {
        Aead.aesOpen(key: [UInt8](key), nonce: [UInt8](nonce), sealed: [UInt8](sealed), aad: [UInt8](aad)).map { Data($0) }
    }

    static func chaSeal(key: Data, nonce: Data, plain: Data, aad: Data) -> Data {
        Data(Aead.chaSeal(key: [UInt8](key), nonce: [UInt8](nonce), plain: [UInt8](plain), aad: [UInt8](aad)))
    }

    static func chaOpen(key: Data, nonce: Data, sealed: Data, aad: Data) -> Data? {
        Aead.chaOpen(key: [UInt8](key), nonce: [UInt8](nonce), sealed: [UInt8](sealed), aad: [UInt8](aad)).map { Data($0) }
    }
}
