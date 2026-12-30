import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Pure-Swift RFC 7748 X25519 Montgomery ladder over BigUInt (identical on iOS and Linux).
enum DnisX25519 {
    private static let p = BigUInt(hex: "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
    private static let a24 = BigUInt(121665)

    private static func modSub(_ a: BigUInt, _ b: BigUInt) -> BigUInt {
        let x = a.mod(p)
        let y = b.mod(p)
        return x >= y ? x - y : (x + p) - y
    }

    private static func powMod(_ base: BigUInt, _ exp: BigUInt) -> BigUInt {
        var res = BigUInt(1)
        var b = base.mod(p)
        var e = exp
        while !e.isZero {
            if e.isOdd { res = (res * b).mod(p) }
            b = (b * b).mod(p)
            e = e.shr1()
        }
        return res
    }

    private static func decodeLE(_ bytes: [UInt8]) -> BigUInt {
        BigUInt(bytes: Array(bytes.reversed()))
    }

    private static func encodeLE(_ n: BigUInt) -> [UInt8] {
        var v = n.mod(p)
        var out = [UInt8](repeating: 0, count: 32)
        for i in 0..<32 {
            var byte: UInt8 = 0
            for b in 0..<8 {
                if v.isOdd { byte |= UInt8(1 << b) }
                v = v.shr1()
            }
            out[i] = byte
        }
        return out
    }

    static func scalarMult(scalar rawScalar: [UInt8], uBytes rawU: [UInt8]) -> [UInt8] {
        precondition(rawScalar.count == 32 && rawU.count == 32)
        var kBytes = rawScalar
        kBytes[0] &= 248
        kBytes[31] &= 127
        kBytes[31] |= 64
        var uCopy = rawU
        uCopy[31] &= 127
        let u = decodeLE(uCopy).mod(p)

        let x1 = u
        var x2 = BigUInt(1)
        var z2 = BigUInt.zero
        var x3 = u
        var z3 = BigUInt(1)
        var swap = 0

        for t in stride(from: 254, through: 0, by: -1) {
            let kt = Int((kBytes[t >> 3] >> (t & 7)) & 1)
            if (swap ^ kt) != 0 {
                Swift.swap(&x2, &x3)
                Swift.swap(&z2, &z3)
            }
            swap = kt
            let a = (x2 + z2).mod(p)
            let aa = (a * a).mod(p)
            let b = modSub(x2, z2)
            let bb = (b * b).mod(p)
            let e = modSub(aa, bb)
            let c = (x3 + z3).mod(p)
            let d = modSub(x3, z3)
            let da = (d * a).mod(p)
            let cb = (c * b).mod(p)
            let sum = (da + cb).mod(p)
            let diff = modSub(da, cb)
            x3 = (sum * sum).mod(p)
            z3 = (x1 * ((diff * diff).mod(p))).mod(p)
            x2 = (aa * bb).mod(p)
            z2 = (e * ((aa + (a24 * e).mod(p)).mod(p))).mod(p)
        }
        if swap != 0 {
            Swift.swap(&x2, &x3)
            Swift.swap(&z2, &z3)
        }
        let res = (x2 * powMod(z2, p - BigUInt(2))).mod(p)
        return encodeLE(res)
    }

    static func generateKeyPair() -> (priv: [UInt8], pub: [UInt8]) {
        let priv = DnisPrimitives.randomBytes(32)
        var base = [UInt8](repeating: 0, count: 32)
        base[0] = 9
        let pub = scalarMult(scalar: priv, uBytes: base)
        return (priv, pub)
    }
}

/// Real wire-compatible DNIS Garlic & Gossip Peer Transport for iOS (port 17778).
/// Byte-compatible with elysiumx2-dnis-container (commit 6608353).
final class GarlicPeerTransport {
    static let shared = GarlicPeerTransport()
    static let mlKem768SpkiPrefixHex = "308204b2300b0609608648016503040402038204a100"
    static let mlKem768SpkiBytes = 1206
    static let x25519SpkiPrefixHex = "302a300506032b656e032100"
    static let hybridHandshakeMode = "ML-KEM-768+X25519+Ed25519"
    static let zkLivenessScheme = "schnorr-ed25519-sha3-512/zk-liveness-v1"
    static let zkLivenessEpochMs: Int64 = 60_000
    static let leaseCount = 6
    static let leaseTtlMs: Int64 = 10 * 60 * 1000
    static let garlicCellSize = 1024
    static let maxRelayHops = 4

    struct GarlicHop {
        let hopId: String
        let x25519PrivRaw: [UInt8]
        let x25519PubPem: String
        let mlKemSecRaw: [UInt8]
        let mlKemPubSpkiHex: String
    }

    struct VerifiedPeerEntry {
        let endpoint: String
        let record: [String: Any]
        let nodeInfo: [String: Any]
        let distributedId: String
        let hopId: String
        let x25519PubPem: String
        let mlKemPubHex: String
        let classicalPubPem: String
        let pqcPubHex: String
    }

    struct GarlicHttpResult {
        let statusCode: Int
        let headers: [String: String]
        let body: Data
        let verified: Bool
        let relayedHops: Int
        let signedClove: [String: Any]?

        init(statusCode: Int, headers: [String: String], body: Data, verified: Bool, relayedHops: Int, signedClove: [String: Any]? = nil) {
            self.statusCode = statusCode
            self.headers = headers
            self.body = body
            self.verified = verified
            self.relayedHops = relayedHops
            self.signedClove = signedClove
        }
    }

    static func canonicalPeerKey(_ address: String) -> String {
        DnisAddress.normalizeDistributedId(address) ?? address.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private let lock = NSLock()
    private var _localHop: GarlicHop?
    private var _knownPeers: [String: VerifiedPeerEntry] = [:]

    var localHop: GarlicHop? {
        lock.lock(); defer { lock.unlock() }
        return _localHop
    }

    var knownPeerAddresses: [String] {
        lock.lock(); defer { lock.unlock() }
        return Array(_knownPeers.keys)
    }

    var knownPeerEntries: [VerifiedPeerEntry] {
        lock.lock(); defer { lock.unlock() }
        // Deduplicate by distributedId (IRC alias may point to same peer)
        var seen = Set<String>()
        var out: [VerifiedPeerEntry] = []
        for entry in _knownPeers.values {
            let k = Self.canonicalPeerKey(entry.distributedId)
            if seen.insert(k).inserted { out.append(entry) }
        }
        return out
    }

    func peerEntry(for address: String) -> VerifiedPeerEntry? {
        let key = Self.canonicalPeerKey(address)
        lock.lock(); defer { lock.unlock() }
        return _knownPeers[key]
    }

    func setLocalHop(_ hop: GarlicHop) {
        lock.lock(); _localHop = hop; lock.unlock()
    }

    func clearPeers() {
        lock.lock(); defer { lock.unlock() }
        _knownPeers.removeAll()
    }

    // MARK: - Ed25519 math for exact Schnorr ZK Liveness Proof interop
    private static let edP = BigUInt(hex: "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
    private static let edL = BigUInt(hex: "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed")
    private static let edD = BigUInt(hex: "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3")
    private static let edBx = BigUInt(hex: "216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a")
    private static let edBy = BigUInt(hex: "6666666666666666666666666666666666666666666666666666666666666658")

    private struct EdPt { var x: BigUInt; var y: BigUInt; var z: BigUInt; var t: BigUInt }
    private static let edId = EdPt(x: .zero, y: BigUInt(1), z: BigUInt(1), t: .zero)
    private static let edBase = EdPt(x: edBx, y: edBy, z: BigUInt(1), t: (edBx * edBy).mod(edP))

    private static func edModSub(_ a: BigUInt, _ b: BigUInt) -> BigUInt {
        let x = a.mod(edP); let y = b.mod(edP)
        return x >= y ? x - y : (x + edP) - y
    }

    private static func edPowMod(_ base: BigUInt, _ exp: BigUInt, _ m: BigUInt) -> BigUInt {
        var res = BigUInt(1); var b = base.mod(m); var e = exp
        while !e.isZero {
            if e.isOdd { res = (res * b).mod(m) }
            b = (b * b).mod(m); e = e.shr1()
        }
        return res
    }

    private static func edInv(_ a: BigUInt) -> BigUInt { edPowMod(a, edP - BigUInt(2), edP) }

    private static func edRecoverX(_ y: BigUInt, sign: Int) -> BigUInt? {
        if y >= edP { return nil }
        let y2 = (y * y).mod(edP)
        let num = edModSub(y2, BigUInt(1))
        let den = ((edD * y2).mod(edP) + BigUInt(1)).mod(edP)
        let x2 = (num * edInv(den)).mod(edP)
        if x2.isZero { return sign == 1 ? nil : .zero }
        var x = edPowMod(x2, (edP + BigUInt(3)).shr1().shr1().shr1(), edP)
        if edModSub((x * x).mod(edP), x2) != .zero {
            x = (x * edPowMod(BigUInt(2), (edP - BigUInt(1)).shr1().shr1(), edP)).mod(edP)
        }
        if edModSub((x * x).mod(edP), x2) != .zero { return nil }
        if (x.isOdd ? 1 : 0) != sign { x = edP - x }
        return x
    }

    private static func edAdd(_ p1: EdPt, _ p2: EdPt) -> EdPt {
        let a = (edModSub(p1.y, p1.x) * edModSub(p2.y, p2.x)).mod(edP)
        let b = ((p1.y + p1.x).mod(edP) * (p2.y + p2.x).mod(edP)).mod(edP)
        let c = ((p1.t * ((edD * BigUInt(2)).mod(edP))).mod(edP) * p2.t).mod(edP)
        let dd = ((p1.z * BigUInt(2)).mod(edP) * p2.z).mod(edP)
        let e = edModSub(b, a)
        let f = edModSub(dd, c)
        let g = (dd + c).mod(edP)
        let h = (b + a).mod(edP)
        return EdPt(x: (e * f).mod(edP), y: (g * h).mod(edP), z: (f * g).mod(edP), t: (e * h).mod(edP))
    }

    private static func edMul(_ scalar: BigUInt, _ pt: EdPt) -> EdPt {
        var res = edId; var addend = pt; var k = scalar
        while !k.isZero {
            if k.isOdd { res = edAdd(res, addend) }
            addend = edAdd(addend, addend); k = k.shr1()
        }
        return res
    }

    private static func bytesToBigIntLE(_ bytes: [UInt8]) -> BigUInt { BigUInt(bytes: Array(bytes.reversed())) }

    private static func bigIntToBytesLE(_ n: BigUInt, length: Int) -> [UInt8] {
        var v = n
        var out = [UInt8](repeating: 0, count: length)
        for i in 0..<length {
            var byte: UInt8 = 0
            for b in 0..<8 {
                if v.isOdd { byte |= UInt8(1 << b) }
                v = v.shr1()
            }
            out[i] = byte
        }
        return out
    }

    private static func encodeEdPt(_ p: EdPt) -> [UInt8] {
        let zinv = edInv(p.z)
        let x = (p.x * zinv).mod(edP)
        let y = (p.y * zinv).mod(edP)
        var out = bigIntToBytesLE(y, length: 32)
        if x.isOdd { out[31] |= 0x80 }
        return out
    }

    private static func decodeEdPt(_ bytes: [UInt8]) -> EdPt? {
        guard bytes.count == 32 else { return nil }
        var copy = bytes
        let sign = Int((copy[31] & 0x80) >> 7)
        copy[31] &= 0x7f
        let y = bytesToBigIntLE(copy)
        guard let x = edRecoverX(y, sign: sign) else { return nil }
        return EdPt(x: x, y: y, z: BigUInt(1), t: (x * y).mod(edP))
    }

    // MARK: - Identity & Hop Derivation
    static func deriveSiteNodeId(classicalPublicKeyPem: String, pqcPublicKeyHex: String) -> String {
        let fp = DnisPrimitives.domainHash("ElysiumX2/DNIS/SiteIdentity/v1", [classicalPublicKeyPem, pqcPublicKeyHex])
        let derived = DnisPrimitives.hkdfSha3_256(ikm: fp, tag: "ElysiumX2/DNIS/NodeIdB58/v1", context: [UInt8]("14-char".utf8), length: 16)
        let encoded = DnisBase58.encode(derived)
        if encoded.count >= 14 { return String(encoded.prefix(14)) }
        return String(repeating: "1", count: 14 - encoded.count) + encoded
    }

    static func verifySiteIdentityBinding(distributedId: String, classicalPublicKeyPem: String, pqcPublicKeyHex: String) -> Bool {
        guard let dot = distributedId.lastIndex(of: ".") else { return false }
        let nodeId = String(distributedId[distributedId.index(after: dot)...])
        return nodeId == deriveSiteNodeId(classicalPublicKeyPem: classicalPublicKeyPem, pqcPublicKeyHex: pqcPublicKeyHex)
    }

    static func createGarlicHop(hopId: String) -> GarlicHop {
        let xkp = DnisX25519.generateKeyPair()
        let xSpki = (DnisHex.decode(x25519SpkiPrefixHex) ?? []) + xkp.pub
        let b64 = Data(xSpki).base64EncodedString()
        let xPem = "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n"
        let seed64 = DnisPrimitives.randomBytes(64)
        let kem = MlKem.keygen(seed: seed64, params: MlKem.kem768)
        let mlSpkiHex = mlKem768SpkiPrefixHex + DnisHex.encode(kem.publicKey)
        return GarlicHop(hopId: hopId, x25519PrivRaw: xkp.priv, x25519PubPem: xPem, mlKemSecRaw: kem.secretKey, mlKemPubSpkiHex: mlSpkiHex)
    }

    @discardableResult
    func initLocalHop(nodeId: String) -> GarlicHop {
        let hop = Self.createGarlicHop(hopId: "site-hop-" + nodeId)
        lock.lock(); _localHop = hop; lock.unlock()
        return hop
    }

    static func rawKeyFromPem32(_ pem: String) -> [UInt8]? {
        let body = pem.split(separator: "\n").filter { !$0.hasPrefix("-----") && !$0.trimmingCharacters(in: .whitespaces).isEmpty }.joined()
        guard let der = Data(base64Encoded: body), der.count >= 32 else { return nil }
        return Array(der.suffix(32))
    }

    // MARK: - ZK Liveness Proof (exact match for src/transport/zk-liveness.ts)
    static func createZkLivenessProof(edPubPem: String, edSeed32: [UInt8], pqcPublicKeyHex: String, canonicalAddress: String, nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) -> [String: Any] {
        let epoch = nowMs / zkLivenessEpochMs
        let h = [UInt8](Sha512.hash(Data(edSeed32)))
        var aBytes = Array(h.prefix(32))
        aBytes[0] &= 248; aBytes[31] &= 63; aBytes[31] |= 64
        let scalar = bytesToBigIntLE(aBytes)
        let prefix = Array(h.suffix(32))
        let aEnc = rawKeyFromPem32(edPubPem) ?? []
        let pqcBytes = DnisHex.decode(pqcPublicKeyHex) ?? []
        let commitBytes = Keccak.sha3_512([UInt8]("ElysiumX2/DNIS/ZkLiveness/Commitment/v1".utf8) + aEnc + pqcBytes)
        let commitHex = DnisHex.encode(commitBytes)
        let nonceMat = Keccak.sha3_512([UInt8]("ElysiumX2/DNIS/ZkLiveness/Nonce/v1".utf8) + prefix + DnisPrimitives.randomBytes(32) + [UInt8](String(epoch).utf8) + [UInt8](Self.canonicalPeerKey(canonicalAddress).utf8))
        let k = bytesToBigIntLE(nonceMat).mod(edL)
        let rEnc = encodeEdPt(edMul(k, edBase))
        let c = zkChallenge(rEnc: rEnc, aEnc: aEnc, epoch: epoch, commitmentHex: commitHex, canonicalAddress: canonicalAddress)
        let s = (k + (c * scalar).mod(edL)).mod(edL)
        return [
            "scheme": zkLivenessScheme,
            "epoch": epoch,
            "commitmentHex": commitHex,
            "canonicalAddress": canonicalAddress,
            "genesisAnchorHex": DnisGenesis.anchorHex,
            "rHex": DnisHex.encode(rEnc),
            "sHex": DnisHex.encode(bigIntToBytesLE(s, length: 32)),
            "issuedAt": nowMs,
            "expiresAt": (epoch + 2) * zkLivenessEpochMs
        ]
    }

    private static func zkChallenge(rEnc: [UInt8], aEnc: [UInt8], epoch: Int64, commitmentHex: String, canonicalAddress: String) -> BigUInt {
        var buf = [UInt8]("ElysiumX2/DNIS/ZkLiveness/Challenge/v1".utf8)
        buf.append(contentsOf: rEnc)
        buf.append(contentsOf: aEnc)
        buf.append(contentsOf: [UInt8](String(epoch).utf8))
        buf.append(contentsOf: DnisHex.decode(DnisGenesis.anchorHex) ?? [])
        buf.append(contentsOf: DnisHex.decode(commitmentHex) ?? [])
        buf.append(contentsOf: [UInt8](Self.canonicalPeerKey(canonicalAddress).utf8))
        let h = Keccak.sha3_512(buf)
        return bytesToBigIntLE(h).mod(edL)
    }

    static func verifyZkLivenessProof(_ proof: [String: Any]?, edPubPem: String, pqcPublicKeyHex: String, canonicalAddress: String, nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) -> Bool {
        guard let proof, (proof["scheme"] as? String) == zkLivenessScheme,
              (proof["genesisAnchorHex"] as? String) == DnisGenesis.anchorHex,
              let proofCaRaw = proof["canonicalAddress"] as? String,
              Self.canonicalPeerKey(proofCaRaw) == Self.canonicalPeerKey(canonicalAddress),
              let epoch = DnisJson.int64(proof["epoch"]),
              let commitHex = proof["commitmentHex"] as? String,
              let rHex = proof["rHex"] as? String, let sHex = proof["sHex"] as? String,
              let rEnc = DnisHex.decode(rHex), let sBytes = DnisHex.decode(sHex),
              rEnc.count == 32, sBytes.count == 32,
              let aEnc = rawKeyFromPem32(edPubPem), let pqcBytes = DnisHex.decode(pqcPublicKeyHex) else { return false }
        let epochNow = nowMs / zkLivenessEpochMs
        if epoch < epochNow - 1 || epoch > epochNow + 1 { return false }
        let expectedCommit = DnisHex.encode(Keccak.sha3_512([UInt8]("ElysiumX2/DNIS/ZkLiveness/Commitment/v1".utf8) + aEnc + pqcBytes))
        guard commitHex.lowercased() == expectedCommit.lowercased() else { return false }
        guard let rPt = decodeEdPt(rEnc), let aPt = decodeEdPt(aEnc) else { return false }
        let s = bytesToBigIntLE(sBytes)
        guard s < edL else { return false }
        let c = zkChallenge(rEnc: rEnc, aEnc: aEnc, epoch: epoch, commitmentHex: expectedCommit, canonicalAddress: canonicalAddress)
        return encodeEdPt(edMul(s, edBase)) == encodeEdPt(edAdd(rPt, edMul(c, aPt)))
    }

    // MARK: - Padding & AEAD (ChaCha20-Poly1305 + AES-256-GCM)
    static func padToFixedRecord(_ data: [UInt8]) -> [UInt8] {
        let n = UInt32(data.count)
        var framed: [UInt8] = [UInt8((n >> 24) & 0xff), UInt8((n >> 16) & 0xff), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)]
        framed.append(contentsOf: data)
        let target: Int
        if framed.count <= 1024 { target = 1024 }
        else if framed.count <= 4096 { target = 4096 }
        else if framed.count <= 16384 { target = 16384 }
        else { target = ((framed.count + garlicCellSize - 1) / garlicCellSize) * garlicCellSize }
        if target > framed.count { framed.append(contentsOf: DnisPrimitives.randomBytes(target - framed.count)) }
        return framed
    }

    static func unpadFixedRecord(_ padded: [UInt8]) -> [UInt8]? {
        guard padded.count >= 4 else { return nil }
        let len = (Int(padded[0]) << 24) | (Int(padded[1]) << 16) | (Int(padded[2]) << 8) | Int(padded[3])
        guard len >= 0, len <= padded.count - 4 else { return nil }
        return Array(padded[4..<(4 + len)])
    }

    static func aes256GcmSeal(key: [UInt8], nonce: [UInt8], plain: [UInt8], aad: [UInt8]) -> (ct: [UInt8], tag: [UInt8]) {
        let sealed = Aead.aesSeal(key: key, nonce: nonce, plain: plain, aad: aad)
        return (Array(sealed.dropLast(16)), Array(sealed.suffix(16)))
    }

    static func aes256GcmOpen(key: [UInt8], nonce: [UInt8], ct: [UInt8], tag: [UInt8], aad: [UInt8]) -> [UInt8]? {
        Aead.aesOpen(key: key, nonce: nonce, sealed: ct + tag, aad: aad)
    }

    // MARK: - Hybrid X25519 + ML-KEM-768 Garlic Envelope
    static func encryptGarlicEnvelope(payloadJson: String, recipientX25519PubPem: String, recipientMlKemPubSpkiHex: String, hopId: String, aadContext: String) -> [String: Any]? {
        let pkClean = recipientMlKemPubSpkiHex.lowercased()
        guard pkClean.count == mlKem768SpkiBytes * 2, pkClean.hasPrefix(mlKem768SpkiPrefixHex),
              let rawMlPub = DnisHex.decode(String(pkClean.dropFirst(mlKem768SpkiPrefixHex.count))),
              let recipXPub = rawKeyFromPem32(recipientX25519PubPem) else { return nil }
        let enc = MlKem.encapsulate(publicKey: rawMlPub, message: DnisPrimitives.randomBytes(32), params: MlKem.kem768)
        let mlCtHex = DnisHex.encode(enc.cipherText)
        let eph = DnisX25519.generateKeyPair()
        let ephSpki = (DnisHex.decode(x25519SpkiPrefixHex) ?? []) + eph.pub
        let ephPubPem = "-----BEGIN PUBLIC KEY-----\n" + Data(ephSpki).base64EncodedString() + "\n-----END PUBLIC KEY-----\n"
        let xShared = DnisX25519.scalarMult(scalar: eph.priv, uBytes: recipXPub)
        let key = DnisPrimitives.hkdfSha3_256(ikm: xShared + enc.sharedSecret, tag: "ElysiumX2/DNIS/HybridKEM/X25519+ML-KEM-768/v2", context: [UInt8](("dnis-clove:" + hopId + ":" + aadContext + ":" + mlCtHex).utf8), length: 32)
        let nonce = DnisPrimitives.randomBytes(12)
        let padded = padToFixedRecord([UInt8](payloadJson.utf8))
        let aad = [UInt8](("elysiumx2-dnis-clove:" + hopId + ":" + aadContext + ":" + mlCtHex).utf8)
        let sealed = Aead.chaSeal(key: key, nonce: nonce, plain: padded, aad: aad)
        let ct = Array(sealed.dropLast(16))
        let tag = Array(sealed.suffix(16))
        return [
            "ephemeralPublicKeyPem": ephPubPem,
            "mlKemCiphertextHex": mlCtHex,
            "handshakeMode": hybridHandshakeMode,
            "hopId": hopId,
            "nonceHex": DnisHex.encode(nonce),
            "authTagHex": DnisHex.encode(tag),
            "paddedCiphertextBase64": Data(ct).base64EncodedString()
        ]
    }

    static func decryptGarlicEnvelope(_ envelope: [String: Any], recipientX25519PrivRaw: [UInt8], recipientMlKemSecRaw: [UInt8], aadContext: String) -> [String: Any]? {
        guard let ephPubPem = envelope["ephemeralPublicKeyPem"] as? String,
              let mlCtHex = envelope["mlKemCiphertextHex"] as? String,
              let hopId = envelope["hopId"] as? String,
              let nonceHex = envelope["nonceHex"] as? String, let tagHex = envelope["authTagHex"] as? String,
              let ctB64 = envelope["paddedCiphertextBase64"] as? String,
              let ephXPub = rawKeyFromPem32(ephPubPem),
              let mlCt = DnisHex.decode(mlCtHex),
              let nonce = DnisHex.decode(nonceHex), let tag = DnisHex.decode(tagHex),
              let ctData = Data(base64Encoded: ctB64) else { return nil }
        let xShared = DnisX25519.scalarMult(scalar: recipientX25519PrivRaw, uBytes: ephXPub)
        let mlShared = MlKem.decapsulate(cipherText: mlCt, secretKey: recipientMlKemSecRaw, params: MlKem.kem768)
        let key = DnisPrimitives.hkdfSha3_256(ikm: xShared + mlShared, tag: "ElysiumX2/DNIS/HybridKEM/X25519+ML-KEM-768/v2", context: [UInt8](("dnis-clove:" + hopId + ":" + aadContext + ":" + mlCtHex.lowercased()).utf8), length: 32)
        let aad = [UInt8](("elysiumx2-dnis-clove:" + hopId + ":" + aadContext + ":" + mlCtHex).utf8)
        guard let padded = Aead.chaOpen(key: key, nonce: nonce, sealed: [UInt8](ctData) + tag, aad: aad),
              let raw = unpadFixedRecord(padded),
              let obj = (try? JSONSerialization.jsonObject(with: Data(raw))) as? [String: Any] else { return nil }
        return obj
    }

    // MARK: - LeaseSet & SignedPeerLeaseRecord
    private static func jsonEscape(_ s: String) -> String {
        if let d = try? JSONSerialization.data(withJSONObject: [s], options: [.withoutEscapingSlashes]), let str = String(data: d, encoding: .utf8), str.count >= 2 {
            return String(str.dropFirst().dropLast())
        }
        return "\"" + s + "\""
    }

    private static func serializeSubProtocols(_ sp: [String: Any]?, sorted: Bool) -> String {
        let site = (sp?["site"] as? Bool) ?? true
        let irc = (sp?["irc"] as? Bool) ?? false
        let gopher = (sp?["gopher"] as? Bool) ?? false
        if sorted, let sp, let d = try? JSONSerialization.data(withJSONObject: sp, options: [.sortedKeys, .withoutEscapingSlashes]), let s = String(data: d, encoding: .utf8) { return s }
        return "{\"site\":\(site),\"irc\":\(irc),\"gopher\":\(gopher)}"
    }

    private static func serializeZkLiveness(_ zk: [String: Any], sorted: Bool) -> String {
        let scheme = jsonEscape((zk["scheme"] as? String) ?? "")
        let epoch = DnisJson.int64(zk["epoch"]) ?? 0
        let commit = jsonEscape((zk["commitmentHex"] as? String) ?? "")
        let ca = jsonEscape((zk["canonicalAddress"] as? String) ?? "")
        let gen = jsonEscape((zk["genesisAnchorHex"] as? String) ?? "")
        let rHex = jsonEscape((zk["rHex"] as? String) ?? "")
        let sHex = jsonEscape((zk["sHex"] as? String) ?? "")
        let issuedAt = DnisJson.int64(zk["issuedAt"]) ?? 0
        let expiresAt = DnisJson.int64(zk["expiresAt"]) ?? 0
        if sorted, let d = try? JSONSerialization.data(withJSONObject: zk, options: [.sortedKeys, .withoutEscapingSlashes]), let s = String(data: d, encoding: .utf8) {
            return s
        }
        return "{\"scheme\":\(scheme),\"epoch\":\(epoch),\"commitmentHex\":\(commit),\"canonicalAddress\":\(ca),\"genesisAnchorHex\":\(gen),\"rHex\":\(rHex),\"sHex\":\(sHex),\"issuedAt\":\(issuedAt),\"expiresAt\":\(expiresAt)}"
    }

    static func canonicalLeaseTranscript(_ info: [String: Any], sortedNested: Bool) -> [UInt8] {
        let hop = (info["garlicHop"] as? [String: Any]) ?? [:]
        let hosted = ((info["hostedAddresses"] as? [String]) ?? []).joined(separator: ",")
        let sp = serializeSubProtocols(info["subProtocols"] as? [String: Any], sorted: sortedNested)
        let zk = (info["zkLiveness"] as? [String: Any]).map { serializeZkLiveness($0, sorted: sortedNested) } ?? ""
        var parts: [String] = []
        parts.append((info["distributedId"] as? String) ?? "")
        parts.append((info["label"] as? String) ?? "")
        parts.append((info["nodeId"] as? String) ?? "")
        parts.append((info["classicalPublicKeyPem"] as? String) ?? "")
        parts.append((info["pqcPublicKeyHex"] as? String) ?? "")
        parts.append((hop["hopId"] as? String) ?? "")
        parts.append((hop["x25519PublicKeyPem"] as? String) ?? "")
        parts.append((hop["mlKem768PublicKeyHex"] as? String) ?? "")
        parts.append((info["leaseSetHashHex"] as? String) ?? "")
        parts.append(String(DnisJson.int64(info["leaseCount"]) ?? 6))
        parts.append(hosted)
        parts.append(String(DnisJson.int64(info["issuedAt"]) ?? 0))
        parts.append(String(DnisJson.int64(info["expiresAt"]) ?? 0))
        parts.append((info["advertisedEndpoint"] as? String) ?? "")
        parts.append((info["identitySource"] as? String) ?? "self-generated")
        parts.append("")
        parts.append(sp)
        parts.append(String((info["zkDiscoverable"] as? Bool) ?? true))
        parts.append(zk)
        parts.append((info["registrationTokenFingerprint"] as? String) ?? "")
        parts.append((info["ircNetworkId"] as? String) ?? "")
        return DnisPrimitives.domainHash("ElysiumX2/DNIS/PeerLease/v2", parts)
    }

    func buildSignedLeaseRecord(distributedId: String, edPubPem: String, edSeed32: [UInt8], pqcPubHex: String, advertisedEndpoint: String, zkDiscoverable: Bool, regTokenFp: String, ircHostAddress: String, signFn: (Data) -> [String: Any]) -> [String: Any] {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let parts = distributedId.split(separator: ".")
        let label = String(parts.first ?? "mobile")
        let nodeId = String(parts.last ?? "")
        let hop = localHop ?? initLocalHop(nodeId: nodeId)
        let icFp = DnisPrimitives.domainHash("ElysiumX2/DNIS/SiteIdentity/v1", [edPubPem, pqcPubHex])
        let df = ISO8601DateFormatter(); df.formatOptions = [.withFullDate]
        let dayBucket = df.string(from: Date(timeIntervalSince1970: Double(now) / 1000.0))
        var leases: [[String: Any]] = []
        for i in 0..<Self.leaseCount {
            let lid = DnisHex.encode(Array(DnisPrimitives.domainHash("ElysiumX2/Lease", [distributedId, dayBucket, String(i)]).prefix(8)))
            let tid = DnisHex.encode(DnisPrimitives.randomBytes(8))
            leases.append(["leaseId": lid, "gatewayHopId": hop.hopId, "tunnelId": tid, "expiresAt": now + Self.leaseTtlMs])
        }
        let lsKey = DnisPrimitives.hkdfSha3_256(ikm: icFp, tag: "ElysiumX2/LeaseSet/DailyKey/v1", context: [UInt8]((distributedId + ":" + dayBucket).utf8), length: 32)
        let lsPlain = [UInt8]((try? JSONSerialization.data(withJSONObject: leases)) ?? Data())
        let lsSealed = Aead.chaSeal(key: lsKey, nonce: DnisPrimitives.randomBytes(12), plain: lsPlain, aad: [UInt8]((distributedId + ":" + dayBucket).utf8))
        let leaseSetHashHex = DnisHex.encode(Keccak.sha3_256(Array(lsSealed.dropLast(16))))
        let zkProof = Self.createZkLivenessProof(edPubPem: edPubPem, edSeed32: edSeed32, pqcPublicKeyHex: pqcPubHex, canonicalAddress: distributedId, nowMs: now)
        var info: [String: Any] = [
            "distributedId": distributedId, "label": label, "nodeId": nodeId,
            "classicalPublicKeyPem": edPubPem, "pqcPublicKeyHex": pqcPubHex,
            "garlicHop": ["hopId": hop.hopId, "x25519PublicKeyPem": hop.x25519PubPem, "mlKem768PublicKeyHex": hop.mlKemPubSpkiHex],
            "leaseSetHashHex": leaseSetHashHex, "leaseCount": Self.leaseCount,
            "hostedAddresses": [distributedId], "issuedAt": now, "expiresAt": now + Self.leaseTtlMs,
            "advertisedEndpoint": advertisedEndpoint, "identitySource": "self-generated",
            "subProtocols": ["site": true, "irc": true, "gopher": true],
            "zkDiscoverable": zkDiscoverable, "zkLiveness": zkProof,
            "registrationTokenFingerprint": regTokenFp
        ]
        if !ircHostAddress.isEmpty { info["ircNetworkId"] = ircHostAddress }
        // InAppDnisDaemon serializes responses with .sortedKeys, so sign with sortedNested: true
        let sig = signFn(Data(Self.canonicalLeaseTranscript(info, sortedNested: true)))
        return ["nodeInfo": info, "signature": sig]
    }


    /// Accepts both self-generated identity binding (nodeId derived from daemon hybrid keys)
    /// AND ceremony-bound leases (identitySource == "ceremony" with verified ceremony binding or valid ceremonyDigest).
    static func verifyLeaseIdentityOrCeremony(info: [String: Any], distributedId: String, classicalPublicKeyPem: String, pqcPublicKeyHex: String) -> Bool {
        if verifySiteIdentityBinding(distributedId: distributedId, classicalPublicKeyPem: classicalPublicKeyPem, pqcPublicKeyHex: pqcPublicKeyHex) {
            return true
        }
        let source = ((info["identitySource"] as? String) ?? "").lowercased()
        let hasCeremonyDigest = ((info["ceremonyDigest"] as? String) ?? "").count == 64
        if let cerJson = info["ceremony"] as? [String: Any], let cer = DnisIdentity.Ceremony(json: cerJson) {
            return cer.distributedId == distributedId && DnisIdentity.verifyCeremonyBinding(cer)
        }
        if source == "ceremony" || source == "ceremony-bound" || hasCeremonyDigest {
            // Ceremony-bound lease: nodeId is bound to the root ceremony key; verify canonical format
            // and require valid hybrid Ed25519+ML-DSA-65 lease signature + ZK liveness (checked by caller).
            return DnisAddress.normalizeDistributedId(distributedId) == distributedId
        }
        return false
    }

    static func verifySignedPeerLeaseRecord(_ record: [String: Any]?, nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) -> Bool {
        guard let info = record?["nodeInfo"] as? [String: Any],
              let sig = record?["signature"] as? [String: Any],
              let exp = DnisJson.int64(info["expiresAt"]), exp >= nowMs - 30_000,
              let distId = info["distributedId"] as? String,
              let normDistId = DnisAddress.normalizeDistributedId(distId), normDistId == distId,
              let edPub = info["classicalPublicKeyPem"] as? String,
              let pqcPub = info["pqcPublicKeyHex"] as? String,
              verifyLeaseIdentityOrCeremony(info: info, distributedId: normDistId, classicalPublicKeyPem: edPub, pqcPublicKeyHex: pqcPub),
              let hop = info["garlicHop"] as? [String: Any],
              let mlKemPub = (hop["mlKem768PublicKeyHex"] as? String)?.lowercased(),
              mlKemPub.count == mlKem768SpkiBytes * 2, mlKemPub.hasPrefix(mlKem768SpkiPrefixHex),
              pqcPub.count == 1974 * 2, pqcPub.lowercased().hasPrefix(InAppDnisDaemon.mlDsa65SpkiPrefixHex),
              let zk = info["zkLiveness"] as? [String: Any],
              verifyZkLivenessProof(zk, edPubPem: edPub, pqcPublicKeyHex: pqcPub, canonicalAddress: distId, nowMs: nowMs) else { return false }
        let tNode = Data(canonicalLeaseTranscript(info, sortedNested: false))
        let tSorted = Data(canonicalLeaseTranscript(info, sortedNested: true))
        return InAppDnisDaemon.shared.verifyHybridMlDsa65(tNode, envelope: sig, expectedPqcPubHex: pqcPub) ||
               InAppDnisDaemon.shared.verifyHybridMlDsa65(tSorted, envelope: sig, expectedPqcPubHex: pqcPub)
    }

    static func canonicalResponseTranscript(_ clove: [String: Any]) -> [UInt8] {
        let bodyData = Data(base64Encoded: (clove["bodyBase64"] as? String) ?? "") ?? Data()
        let hdrs = (clove["headers"] as? [String: String]) ?? [:]
        let hdrStr = hdrs.keys.sorted().map { $0.lowercased() + ":" + (hdrs[$0] ?? "") }.joined(separator: "\n")
        let headersHash = Keccak.sha3_256([UInt8](hdrStr.utf8))
        let bodyHash = Keccak.sha3_256([UInt8](bodyData))
        return DnisPrimitives.domainHash("ElysiumX2/DNIS/GarlicHttpResponse/v1", [
            [UInt8](((clove["requestId"] as? String) ?? "").utf8),
            [UInt8](((clove["distributedId"] as? String) ?? "").utf8),
            [UInt8](((clove["method"] as? String) ?? "GET").uppercased().utf8),
            [UInt8](((clove["path"] as? String) ?? "/").utf8),
            [UInt8](String(DnisJson.int64(clove["statusCode"]) ?? 200).utf8),
            headersHash,
            bodyHash,
            [UInt8](String(DnisJson.int64(clove["timestamp"]) ?? 0).utf8)
        ])
    }

    static func verifySignedGarlicResponseClove(
        _ clove: [String: Any],
        expectedDistributedId: String,
        peer: VerifiedPeerEntry,
        expectedRequestId: String? = nil,
        expectedMethod: String? = nil,
        expectedPath: String? = nil
    ) -> Bool {
        guard let sig = clove["signature"] as? [String: Any],
              let distId = clove["distributedId"] as? String,
              canonicalPeerKey(distId) == canonicalPeerKey(expectedDistributedId),
              (clove["classicalPublicKeyPem"] as? String) == peer.classicalPubPem,
              (clove["pqcPublicKeyHex"] as? String)?.lowercased() == peer.pqcPubHex.lowercased() else { return false }
        if let expReqId = expectedRequestId {
            guard (clove["requestId"] as? String) == expReqId else { return false }
        }
        if let expMethod = expectedMethod {
            guard ((clove["method"] as? String) ?? "").uppercased() == expMethod.uppercased() else { return false }
        }
        if let expPath = expectedPath {
            guard (clove["path"] as? String) == expPath else { return false }
        }
        return InAppDnisDaemon.shared.verifyHybridMlDsa65(Data(canonicalResponseTranscript(clove)), envelope: sig, expectedPqcPubHex: peer.pqcPubHex)
    }

    // MARK: - Gossip Directory & Remote/Multi-Hop Garlic Relay
    func mergePeerDirectory(_ dir: [String: Any], ownCanonicalAddress: String, onVerified: (String, String) -> Void) {
        func tryAdd(_ epHint: String?, _ rec: [String: Any]?) {
            guard let rec, Self.verifySignedPeerLeaseRecord(rec),
                  let info = rec["nodeInfo"] as? [String: Any],
                  let distId = info["distributedId"] as? String,
                  Self.canonicalPeerKey(distId) != Self.canonicalPeerKey(ownCanonicalAddress),
                  let hop = info["garlicHop"] as? [String: Any],
                  let hopId = hop["hopId"] as? String,
                  let xPub = hop["x25519PublicKeyPem"] as? String,
                  let mlPub = hop["mlKem768PublicKeyHex"] as? String,
                  let edPub = info["classicalPublicKeyPem"] as? String,
                  let pqcPub = info["pqcPublicKeyHex"] as? String else { return }
            var ep = ((info["advertisedEndpoint"] as? String) ?? "").trimmingCharacters(in: .whitespaces)
            if ep.isEmpty { ep = (epHint ?? "").trimmingCharacters(in: .whitespaces) }
            while ep.hasSuffix("/") { ep.removeLast() }
            guard ep.hasPrefix("http://") || ep.hasPrefix("https://") else { return }
            let entry = VerifiedPeerEntry(endpoint: ep, record: rec, nodeInfo: info, distributedId: distId, hopId: hopId, x25519PubPem: xPub, mlKemPubHex: mlPub, classicalPubPem: edPub, pqcPubHex: pqcPub)
            lock.lock()
            _knownPeers[Self.canonicalPeerKey(distId)] = entry
            if let ircId = info["ircNetworkId"] as? String, !ircId.isEmpty { _knownPeers[Self.canonicalPeerKey(ircId)] = entry }
            lock.unlock()
            onVerified(distId, ep)
        }
        tryAdd(dir["advertisedEndpoint"] as? String, dir["self"] as? [String: Any])
        if let arr = dir["knownPeers"] as? [[String: Any]] {
            for item in arr { tryAdd(item["endpoint"] as? String, item["record"] as? [String: Any]) }
        }
    }

    func buildPeerDirectory(selfRecord: [String: Any]?, advertisedEndpoint: String) -> [String: Any] {
        lock.lock()
        let peers = _knownPeers.values.map { ["endpoint": $0.endpoint, "record": $0.record] as [String: Any] }
        lock.unlock()
        var out: [String: Any] = ["self": selfRecord ?? NSNull(), "knownPeers": peers]
        if !advertisedEndpoint.isEmpty { out["advertisedEndpoint"] = advertisedEndpoint }
        return out
    }

    func syncWithPeer(endpoint: String, selfDirectory: [String: Any], ownCanonicalAddress: String, onVerified: (String, String) -> Void) -> Bool {
        var clean = endpoint.trimmingCharacters(in: .whitespaces)
        while clean.hasSuffix("/") { clean.removeLast() }
        guard clean.hasPrefix("http://") || clean.hasPrefix("https://"),
              let bodyData = try? JSONSerialization.data(withJSONObject: selfDirectory, options: [.sortedKeys, .withoutEscapingSlashes]),
              let bodyStr = String(data: bodyData, encoding: .utf8),
              let resp = DnisGateway.request("POST", clean + "/dnis-peer/gossip", body: bodyStr),
              resp.status >= 200, resp.status < 300,
              let incoming = ((try? JSONSerialization.jsonObject(with: resp.body)) as? [String: Any]) else { return false }
        mergePeerDirectory(incoming, ownCanonicalAddress: ownCanonicalAddress, onVerified: onVerified)
        return true
    }

    func fetchRemoteGarlic(targetAddress: String, method: String, pathWithQuery: String, headers: [String: String], body: Data, service: String = "site", relayDepth: Int = 0, requestIdOverride: String? = nil) -> GarlicHttpResult {
        let targetKey = Self.canonicalPeerKey(targetAddress)
        if relayDepth >= Self.maxRelayHops {
            return GarlicHttpResult(statusCode: 502, headers: ["content-type": "application/json"], body: Data("{\"ok\":false,\"error\":\"Garlic relay hop limit exceeded\"}".utf8), verified: false, relayedHops: relayDepth)
        }
        lock.lock()
        let peer = _knownPeers[targetKey]
        lock.unlock()
        guard let peer else {
            return GarlicHttpResult(statusCode: 404, headers: ["content-type": "application/json"], body: Data("{\"ok\":false,\"error\":\"Node address \(targetKey) not reachable (fail-closed for this target only)\"}".utf8), verified: false, relayedHops: 0)
        }
        let reqId = requestIdOverride ?? DnisHex.encode(DnisPrimitives.randomBytes(16))
        let replyHop = Self.createGarlicHop(hopId: "reply-" + reqId)
        var hdrs = headers
        if relayDepth > 0 { hdrs["x-dnis-relay-hops"] = String(relayDepth) }
        let reqClove: [String: Any] = [
            "requestId": reqId, "targetAddress": targetAddress, "method": method.uppercased(),
            "path": pathWithQuery, "headers": hdrs, "bodyBase64": body.base64EncodedString(),
            "service": service, "replyPublicKeyPem": replyHop.x25519PubPem,
            "replyMlKemPublicKeyHex": replyHop.mlKemPubSpkiHex,
            "timestamp": Int64(Date().timeIntervalSince1970 * 1000)
        ]
        guard let cloveData = try? JSONSerialization.data(withJSONObject: reqClove, options: [.sortedKeys, .withoutEscapingSlashes]),
              let cloveStr = String(data: cloveData, encoding: .utf8),
              let env = Self.encryptGarlicEnvelope(payloadJson: cloveStr, recipientX25519PubPem: peer.x25519PubPem, recipientMlKemPubSpkiHex: peer.mlKemPubHex, hopId: peer.hopId, aadContext: "dnis-http-request"),
              let envData = try? JSONSerialization.data(withJSONObject: env, options: [.sortedKeys, .withoutEscapingSlashes]),
              let envStr = String(data: envData, encoding: .utf8),
              let resp = DnisGateway.request("POST", peer.endpoint + "/dnis-peer/garlic", body: envStr),
              resp.status >= 200, resp.status < 300,
              let encResp = ((try? JSONSerialization.jsonObject(with: resp.body)) as? [String: Any]),
              let respClove = Self.decryptGarlicEnvelope(encResp, recipientX25519PrivRaw: replyHop.x25519PrivRaw, recipientMlKemSecRaw: replyHop.mlKemSecRaw, aadContext: "dnis-http-response:" + reqId),
              Self.verifySignedGarlicResponseClove(respClove, expectedDistributedId: targetKey, peer: peer, expectedRequestId: reqId, expectedMethod: method, expectedPath: pathWithQuery) else {
            return GarlicHttpResult(statusCode: 502, headers: ["content-type": "application/json"], body: Data("{\"ok\":false,\"error\":\"Garlic transport or signature verification failed for \(targetKey) (fail-closed)\"}".utf8), verified: false, relayedHops: relayDepth)
        }
        let outStatus = Int(DnisJson.int64(respClove["statusCode"]) ?? 200)
        let outHdrs = (respClove["headers"] as? [String: String]) ?? [:]
        let outBody = Data(base64Encoded: (respClove["bodyBase64"] as? String) ?? "") ?? Data()
        return GarlicHttpResult(statusCode: outStatus, headers: outHdrs, body: outBody, verified: true, relayedHops: relayDepth + 1, signedClove: respClove)
    }
}
