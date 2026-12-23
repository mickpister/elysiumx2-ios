import Foundation

struct VaultEntry: Equatable {
    var origin: String
    var password: String
    var updatedAt: String
}

/// Master-password vault. Independent of TLS session keys, cookie keys, and sync keys.
final class PasswordVault {
    private let file: URL
    private var raw: Data?
    private var master: String?
    private var entries: [VaultEntry] = []

    var locked: Bool { master == nil }
    var exists: Bool { raw != nil }

    init(file: URL) {
        self.file = file
        if let data = try? Data(contentsOf: file) { raw = data }
    }

    static func defaultFile() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        return base.appendingPathComponent("password-vault.bin")
    }

    func create(masterPassword: String) throws {
        guard !masterPassword.isEmpty else { throw VaultError.rejected }
        entries = []
        let sealed = Self.seal(masterPassword: masterPassword, entries: entries)
        raw = sealed
        try sealed.write(to: file, options: .atomic)
        master = masterPassword
    }

    func unlock(masterPassword: String) -> Bool {
        guard let raw, let opened = Self.open(masterPassword: masterPassword, raw: raw) else {
            lock()
            return false
        }
        master = masterPassword
        entries = opened
        return true
    }

    func lock() {
        master = nil
        for index in entries.indices { entries[index].password = "" }
        entries = []
    }

    func listOrigins() -> [String] {
        locked ? [] : entries.map(\.origin)
    }

    func lookup(_ siteUrl: String) -> VaultEntry? {
        guard !locked, let origin = try? VaultDerive.normalizeOrigin(siteUrl) else { return nil }
        return entries.first { $0.origin == origin }
    }

    func saveDerived(siteURL: String, password: String) throws -> VaultEntry {
        guard let master else { throw VaultError.locked }
        let origin = try VaultDerive.normalizeOrigin(siteURL)
        let derived = try VaultDerive.deriveSitePassword(password: password, siteUrl: origin)
        let entry = VaultEntry(origin: origin, password: derived, updatedAt: ISO8601DateFormatter().string(from: Date()))
        entries.removeAll { $0.origin == origin }
        entries.append(entry)
        let sealed = Self.seal(masterPassword: master, entries: entries)
        raw = sealed
        try sealed.write(to: file, options: .atomic)
        return entry
    }

    func remove(siteURL: String) throws {
        guard let master else { throw VaultError.locked }
        let origin = try VaultDerive.normalizeOrigin(siteURL)
        entries.removeAll { $0.origin == origin }
        let sealed = Self.seal(masterPassword: master, entries: entries)
        raw = sealed
        try sealed.write(to: file, options: .atomic)
    }

    func rawBytes() -> Data? { raw }

    static func argonBoundsOk(t: Int, m: Int, p: Int) -> Bool {
        t >= 1 && t <= 16 && m >= 1024 && m <= 262144 && p >= 1 && p <= 16
    }

    static func seal(masterPassword: String, entries: [VaultEntry]) -> Data {
        let salt = VaultCrypto.random(16)
        var material = VaultCrypto.argon2id(password: Data(masterPassword.utf8), salt: salt, iterations: 2, memoryKB: 19456, parallelism: 1, length: 64)
        let wrap = VaultCrypto.hkdfExpand(prk: VaultCrypto.hkdfExtract(salt: salt, ikm: material), info: Data("ELYSIUMX2-VAULT-WRAP-V1".utf8), length: 32)
        var dsaSeed = VaultCrypto.hkdfExpand(prk: VaultCrypto.hkdfExtract(salt: salt, ikm: material), info: Data("ELYSIUMX2-VAULT-MLDSA-V1".utf8), length: 32)
        let dsa = MlDsa.keygen(seed: [UInt8](dsaSeed))

        let kem768 = MlKem.keygen(seed: [UInt8](VaultCrypto.random(64)), params: MlKem.kem768)
        let kem1024 = MlKem.keygen(seed: [UInt8](VaultCrypto.random(64)), params: MlKem.kem1024)
        let enc768 = MlKem.encapsulate(publicKey: kem768.publicKey, message: [UInt8](VaultCrypto.random(32)), params: MlKem.kem768)
        let enc1024 = MlKem.encapsulate(publicKey: kem1024.publicKey, message: [UInt8](VaultCrypto.random(32)), params: MlKem.kem1024)

        let wrapNonce768 = VaultCrypto.random(12)
        let wrapNonce1024 = VaultCrypto.random(12)
        let aadWrap = Data([0x45, 0x58, 0x32, 0x56, 1]) + salt
        let wrapped768 = VaultCrypto.aesSeal(key: wrap, nonce: wrapNonce768, plain: Data(kem768.secretKey), aad: aadWrap)
        let wrapped1024 = VaultCrypto.aesSeal(key: wrap, nonce: wrapNonce1024, plain: Data(kem1024.secretKey), aad: aadWrap)
        let keys = contentKeys(ss768: Data(enc768.sharedSecret), ss1024: Data(enc1024.sharedSecret), salt: salt)
        let aesNonce = VaultCrypto.random(12)
        let chaNonce = VaultCrypto.random(12)

        var header = Data([0x45, 0x58, 0x32, 0x56, 1, 2])
        header.append(u32(19456))
        header.append(1)
        header.append(salt)
        header.append(chunk(Data(enc768.cipherText)))
        header.append(chunk(Data(enc1024.cipherText)))
        header.append(wrapNonce768)
        header.append(chunk(wrapped768))
        header.append(wrapNonce1024)
        header.append(chunk(wrapped1024))
        header.append(aesNonce)
        header.append(chaNonce)

        let payload = encode(entries)
        let inner = VaultCrypto.aesSeal(key: keys.aes, nonce: aesNonce, plain: payload, aad: header)
        let outer = VaultCrypto.chaSeal(key: keys.cha, nonce: chaNonce, plain: inner, aad: header)
        var body = header
        body.append(chunk(outer))
        let signature = MlDsa.sign(message: [UInt8](body), secretKey: dsa.secretKey, entropy: [UInt8](VaultCrypto.random(32)))
        material.resetBytes(in: 0..<material.count)
        dsaSeed.resetBytes(in: 0..<dsaSeed.count)
        var sealed = body
        sealed.append(chunk(Data(signature)))
        return sealed
    }

    static func open(masterPassword: String, raw: Data) -> [VaultEntry]? {
        do {
            let bytes = [UInt8](raw)
            guard bytes.count >= 64, Array(bytes.prefix(4)) == [0x45, 0x58, 0x32, 0x56], bytes[4] == 1 else { return nil }
            var offset = 5
            let t = Int(bytes[offset]); offset += 1
            let m = readU32(bytes, offset); offset += 4
            let p = Int(bytes[offset]); offset += 1
            guard Self.argonBoundsOk(t: t, m: m, p: p) else { return nil }
            let salt = Data(bytes[offset..<(offset + 16)]); offset += 16
            let ct768 = try readChunk(bytes, &offset)
            let ct1024 = try readChunk(bytes, &offset)
            let wrapNonce768 = Data(bytes[offset..<(offset + 12)]); offset += 12
            let wrapped768 = try readChunk(bytes, &offset)
            let wrapNonce1024 = Data(bytes[offset..<(offset + 12)]); offset += 12
            let wrapped1024 = try readChunk(bytes, &offset)
            let aesNonce = Data(bytes[offset..<(offset + 12)]); offset += 12
            let chaNonce = Data(bytes[offset..<(offset + 12)]); offset += 12
            let outer = try readChunk(bytes, &offset)
            let signature = try readChunk(bytes, &offset)
            guard offset == bytes.count else { return nil }

            var material = VaultCrypto.argon2id(password: Data(masterPassword.utf8), salt: salt, iterations: t, memoryKB: m, parallelism: p, length: 64)
            let dsaSeed = VaultCrypto.hkdfExpand(prk: VaultCrypto.hkdfExtract(salt: salt, ikm: material), info: Data("ELYSIUMX2-VAULT-MLDSA-V1".utf8), length: 32)
            let dsa = MlDsa.keygen(seed: [UInt8](dsaSeed))
            let body = Array(bytes.prefix(bytes.count - 4 - signature.count))
            guard MlDsa.verify(signature: [UInt8](signature), message: body, publicKey: dsa.publicKey) else {
                material.resetBytes(in: 0..<material.count)
                return nil
            }
            let wrap = VaultCrypto.hkdfExpand(prk: VaultCrypto.hkdfExtract(salt: salt, ikm: material), info: Data("ELYSIUMX2-VAULT-WRAP-V1".utf8), length: 32)
            material.resetBytes(in: 0..<material.count)
            let aadWrap = Data([0x45, 0x58, 0x32, 0x56, 1]) + salt
            guard let sk768 = VaultCrypto.aesOpen(key: wrap, nonce: wrapNonce768, sealed: wrapped768, aad: aadWrap),
                  let sk1024 = VaultCrypto.aesOpen(key: wrap, nonce: wrapNonce1024, sealed: wrapped1024, aad: aadWrap) else { return nil }
            let ss768 = MlKem.decapsulate(cipherText: [UInt8](ct768), secretKey: [UInt8](sk768), params: MlKem.kem768)
            let ss1024 = MlKem.decapsulate(cipherText: [UInt8](ct1024), secretKey: [UInt8](sk1024), params: MlKem.kem1024)
            let keys = contentKeys(ss768: Data(ss768), ss1024: Data(ss1024), salt: salt)
            let header = Data(bytes.prefix(bytes.count - 4 - outer.count - 4 - signature.count))
            guard let inner = VaultCrypto.chaOpen(key: keys.cha, nonce: chaNonce, sealed: outer, aad: header),
                  let plain = VaultCrypto.aesOpen(key: keys.aes, nonce: aesNonce, sealed: inner, aad: header) else { return nil }
            return decode(plain)
        } catch {
            return nil
        }
    }

    private static func contentKeys(ss768: Data, ss1024: Data, salt: Data) -> (aes: Data, cha: Data) {
        let prk = VaultCrypto.hkdfExtract(salt: salt, ikm: ss768 + ss1024)
        return (
            VaultCrypto.hkdfExpand(prk: prk, info: Data("ELYSIUMX2-VAULT-AES-V1".utf8), length: 32),
            VaultCrypto.hkdfExpand(prk: prk, info: Data("ELYSIUMX2-VAULT-CHA-V1".utf8), length: 32)
        )
    }

    private static func encode(_ entries: [VaultEntry]) -> Data {
        let payload = entries.map { ["origin": $0.origin, "password": $0.password, "updatedAt": $0.updatedAt] }
        return (try? JSONSerialization.data(withJSONObject: ["entries": payload])) ?? Data("{\"entries\":[]}".utf8)
    }

    private static func decode(_ data: Data) -> [VaultEntry]? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let rows = object["entries"] as? [[String: Any]] else { return nil }
        return rows.compactMap { row in
            guard let origin = row["origin"] as? String, let password = row["password"] as? String, let updatedAt = row["updatedAt"] as? String else { return nil }
            return VaultEntry(origin: origin, password: password, updatedAt: updatedAt)
        }
    }

    private static func u32(_ value: Int) -> Data {
        Data([UInt8((value >> 24) & 0xff), UInt8((value >> 16) & 0xff), UInt8((value >> 8) & 0xff), UInt8(value & 0xff)])
    }

    private static func readU32(_ bytes: [UInt8], _ offset: Int) -> Int {
        (Int(bytes[offset]) << 24) | (Int(bytes[offset + 1]) << 16) | (Int(bytes[offset + 2]) << 8) | Int(bytes[offset + 3])
    }

    private static func chunk(_ data: Data) -> Data { u32(data.count) + data }

    private static func readChunk(_ bytes: [UInt8], _ offset: inout Int) throws -> Data {
        guard offset + 4 <= bytes.count else { throw VaultError.rejected }
        let size = readU32(bytes, offset)
        offset += 4
        guard size >= 0, offset + size <= bytes.count else { throw VaultError.rejected }
        let chunk = Data(bytes[offset..<(offset + size)])
        offset += size
        return chunk
    }
}
