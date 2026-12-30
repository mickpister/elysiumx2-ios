import Foundation

// MARK: - CONTRACT-v2 Amendment 3: Signed Epoch-Header Gossip Sync
// Byte-for-byte portable with elysiumx2-dnis-container src/crypto/epoch-headers.ts.

struct DnisSignedEpochHeader {
    static let schemaVersion = "elysiumx2-dnis-epoch-header/1"
    static let maxAgeMs: Int64 = 30 * 24 * 60 * 60 * 1000
    static let maxFutureSkewMs: Int64 = 5 * 60 * 1000

    var schema: String
    var issuerDistributedId: String
    var epochNumber: Int
    var genesisLeaf0Hex: String
    var prevEpochRootHex: String
    var stateRootHex: String
    var recursiveAccumulatorHex: String
    var operationCount: Int
    var settledAt: Int64
    var issuerClassicalPublicKeyPem: String
    var issuerPqcPublicKeyHex: String
    var signature: [String: Any]
    var headerDigestHex: String

    init?(json: [String: Any]) {
        guard let schema = json["schema"] as? String,
              let issuer = json["issuerDistributedId"] as? String,
              let epoch = DnisJson.int64(json["epochNumber"]),
              let g = json["genesisLeaf0Hex"] as? String,
              let prev = json["prevEpochRootHex"] as? String,
              let state = json["stateRootHex"] as? String,
              let acc = json["recursiveAccumulatorHex"] as? String,
              let ops = DnisJson.int64(json["operationCount"]),
              let settled = DnisJson.int64(json["settledAt"]),
              let pem = json["issuerClassicalPublicKeyPem"] as? String,
              let pqc = json["issuerPqcPublicKeyHex"] as? String,
              let sig = json["signature"] as? [String: Any],
              let digest = json["headerDigestHex"] as? String else { return nil }
        self.schema = schema
        self.issuerDistributedId = issuer
        self.epochNumber = Int(epoch)
        self.genesisLeaf0Hex = g
        self.prevEpochRootHex = prev
        self.stateRootHex = state
        self.recursiveAccumulatorHex = acc
        self.operationCount = Int(ops)
        self.settledAt = settled
        self.issuerClassicalPublicKeyPem = pem
        self.issuerPqcPublicKeyHex = pqc
        self.signature = sig
        self.headerDigestHex = digest
    }

    init(schema: String = DnisSignedEpochHeader.schemaVersion, issuerDistributedId: String, epochNumber: Int, genesisLeaf0Hex: String, prevEpochRootHex: String, stateRootHex: String, recursiveAccumulatorHex: String, operationCount: Int, settledAt: Int64, issuerClassicalPublicKeyPem: String, issuerPqcPublicKeyHex: String, signature: [String: Any], headerDigestHex: String) {
        self.schema = schema
        self.issuerDistributedId = issuerDistributedId
        self.epochNumber = epochNumber
        self.genesisLeaf0Hex = genesisLeaf0Hex
        self.prevEpochRootHex = prevEpochRootHex
        self.stateRootHex = stateRootHex
        self.recursiveAccumulatorHex = recursiveAccumulatorHex
        self.operationCount = operationCount
        self.settledAt = settledAt
        self.issuerClassicalPublicKeyPem = issuerClassicalPublicKeyPem
        self.issuerPqcPublicKeyHex = issuerPqcPublicKeyHex
        self.signature = signature
        self.headerDigestHex = headerDigestHex
    }

    func toJson() -> [String: Any] {
        [
            "schema": schema,
            "issuerDistributedId": issuerDistributedId,
            "epochNumber": epochNumber,
            "genesisLeaf0Hex": genesisLeaf0Hex,
            "prevEpochRootHex": prevEpochRootHex,
            "stateRootHex": stateRootHex,
            "recursiveAccumulatorHex": recursiveAccumulatorHex,
            "operationCount": operationCount,
            "settledAt": settledAt,
            "issuerClassicalPublicKeyPem": issuerClassicalPublicKeyPem,
            "issuerPqcPublicKeyHex": issuerPqcPublicKeyHex,
            "signature": signature,
            "headerDigestHex": headerDigestHex
        ]
    }

    static func normalizePemLf(_ pem: String) -> String {
        pem.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
    }

    static func isHex64(_ s: String) -> Bool {
        s.count == 64 && s.allSatisfy { $0.isHexDigit && $0.isASCII }
    }

    static func signingTranscript(
        schema: String,
        issuerDistributedId: String,
        epochNumber: Int,
        genesisLeaf0Hex: String,
        prevEpochRootHex: String,
        stateRootHex: String,
        recursiveAccumulatorHex: String,
        operationCount: Int,
        settledAt: Int64,
        issuerClassicalPublicKeyPem: String,
        issuerPqcPublicKeyHex: String
    ) -> [UInt8] {
        DnisPrimitives.domainHash("ElysiumX2/DNIS/SignedEpochHeader/v1", [
            schema,
            issuerDistributedId,
            String(epochNumber),
            genesisLeaf0Hex.lowercased(),
            prevEpochRootHex.lowercased(),
            stateRootHex.lowercased(),
            recursiveAccumulatorHex.lowercased(),
            String(operationCount),
            String(settledAt),
            normalizePemLf(issuerClassicalPublicKeyPem),
            issuerPqcPublicKeyHex.lowercased()
        ])
    }

    func signingTranscriptBytes() -> [UInt8] {
        Self.signingTranscript(
            schema: schema,
            issuerDistributedId: issuerDistributedId,
            epochNumber: epochNumber,
            genesisLeaf0Hex: genesisLeaf0Hex,
            prevEpochRootHex: prevEpochRootHex,
            stateRootHex: stateRootHex,
            recursiveAccumulatorHex: recursiveAccumulatorHex,
            operationCount: operationCount,
            settledAt: settledAt,
            issuerClassicalPublicKeyPem: issuerClassicalPublicKeyPem,
            issuerPqcPublicKeyHex: issuerPqcPublicKeyHex
        )
    }

    static func digestHex(transcriptHex: String, classicalSigBase64: String, pqcSignatureHex: String) -> String {
        DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/DNIS/EpochHeaderDigest/v1", [
            transcriptHex, classicalSigBase64, pqcSignatureHex
        ]))
    }

    /// Contract hybrid verification: Ed25519 over HybridSig/v1 transcript, ML-DSA-65 over HybridSig/ML-DSA-65/v2.
    static func verifyHybrid(_ msg: [UInt8], envelope: [String: Any], edPem: String, pqcHex: String) -> Bool {
        guard let suiteId = envelope["suiteId"] as? String,
              let edSig = envelope["classicalSigBase64"] as? String,
              let pkHex = (envelope["pqcPublicKeyHex"] as? String)?.lowercased(),
              pkHex == pqcHex.lowercased(),
              let sigHex = envelope["pqcSignatureHex"] as? String,
              let classicalSig = Data(base64Encoded: edSig),
              let sigBytes = DnisHex.decode(sigHex) else { return false }
        let transcript = DnisPrimitives.domainHash("ElysiumX2/HybridSig/v1", [
            [UInt8](suiteId.utf8), [UInt8](pkHex.utf8), msg
        ])
        guard DnisEd25519.verify(publicKeyPem: edPem, message: transcript, signatureBase64: edSig) else { return false }
        let prefix = InAppDnisDaemon.mlDsa65SpkiPrefixHex
        let rawPkHex = pkHex.hasPrefix(prefix) ? String(pkHex.dropFirst(prefix.count)) : pkHex
        guard let rawPk = DnisHex.decode(rawPkHex), rawPk.count == MlDsa.publicKeyLength else { return false }
        let pqcMsg = DnisPrimitives.domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", [transcript, [UInt8](classicalSig)])
        return MlDsa.verify(signature: sigBytes, message: pqcMsg, publicKey: rawPk)
    }

    struct VerifyResult {
        let valid: Bool
        let code: String
        let reason: String
    }

    static func verify(
        _ header: DnisSignedEpochHeader,
        issuerDistributedId expectedIssuer: String? = nil,
        genesisLeaf0Hex expectedGenesis: String,
        genesisAnchorHex: String = DnisGenesis.anchorHex,
        issuerClassicalPublicKeyPem pinnedPem: String? = nil,
        issuerPqcPublicKeyHex pinnedPqc: String? = nil,
        prevHeader: DnisSignedEpochHeader? = nil,
        nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
        maxAgeMs: Int64 = DnisSignedEpochHeader.maxAgeMs,
        maxFutureSkewMs: Int64 = DnisSignedEpochHeader.maxFutureSkewMs
    ) -> VerifyResult {
        if header.schema != schemaVersion {
            return VerifyResult(valid: false, code: "invalid-schema", reason: "Invalid SignedEpochHeader schema")
        }
        if header.epochNumber < 1 {
            return VerifyResult(valid: false, code: "invalid-schema", reason: "epochNumber must be a positive integer")
        }
        if header.operationCount < 0 {
            return VerifyResult(valid: false, code: "invalid-schema", reason: "operationCount must be a non-negative integer")
        }
        if !isHex64(header.genesisLeaf0Hex) || !isHex64(header.prevEpochRootHex) || !isHex64(header.stateRootHex)
            || !isHex64(header.recursiveAccumulatorHex) || !isHex64(header.headerDigestHex) {
            return VerifyResult(valid: false, code: "invalid-schema", reason: "SignedEpochHeader contains malformed 64-hex hash field")
        }
        let expGenesis = expectedGenesis.lowercased()
        if !DnisPrimitives.constantTimeEqualHex(header.genesisLeaf0Hex.lowercased(), expGenesis) {
            return VerifyResult(valid: false, code: "invalid-genesis", reason: "SignedEpochHeader genesisLeaf0Hex mismatch")
        }
        if let expectedIssuer {
            let exp = DnisAddress.normalizeDistributedId(expectedIssuer) ?? expectedIssuer
            let got = DnisAddress.normalizeDistributedId(header.issuerDistributedId) ?? header.issuerDistributedId
            if got != exp {
                return VerifyResult(valid: false, code: "invalid-issuer", reason: "SignedEpochHeader issuerDistributedId mismatch")
            }
        }
        if header.settledAt <= 0 {
            return VerifyResult(valid: false, code: "invalid-timestamp", reason: "SignedEpochHeader settledAt must be positive")
        }
        if header.settledAt > nowMs + maxFutureSkewMs {
            return VerifyResult(valid: false, code: "invalid-timestamp", reason: "SignedEpochHeader settledAt is too far in the future")
        }
        if nowMs - header.settledAt > maxAgeMs {
            return VerifyResult(valid: false, code: "invalid-timestamp", reason: "SignedEpochHeader is stale (exceeds maxAgeMs)")
        }
        let hdrPem = normalizePemLf(header.issuerClassicalPublicKeyPem)
        let hdrPqc = header.issuerPqcPublicKeyHex.lowercased()
        if let pinnedPem, hdrPem != normalizePemLf(pinnedPem) {
            return VerifyResult(valid: false, code: "invalid-issuer", reason: "SignedEpochHeader classical issuer key does not match pinned peer lease")
        }
        if let pinnedPqc, hdrPqc != pinnedPqc.lowercased() {
            return VerifyResult(valid: false, code: "invalid-issuer", reason: "SignedEpochHeader ML-DSA-65 issuer key does not match pinned peer lease")
        }
        if header.epochNumber == 1 {
            if !DnisPrimitives.constantTimeEqualHex(header.prevEpochRootHex.lowercased(), expGenesis) {
                return VerifyResult(valid: false, code: "invalid-chain", reason: "Epoch 1 prevEpochRootHex must equal genesisLeaf0Hex")
            }
            let expectedAcc1 = DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/Rollup/RecursiveEpoch/v1", [
                genesisAnchorHex.lowercased(), expGenesis, header.stateRootHex.lowercased(), "1"
            ]))
            if !DnisPrimitives.constantTimeEqualHex(header.recursiveAccumulatorHex.lowercased(), expectedAcc1) {
                return VerifyResult(valid: false, code: "invalid-chain", reason: "Epoch 1 recursiveAccumulatorHex does not chain from genesisLeaf0Hex")
            }
        } else if let prev = prevHeader {
            if prev.epochNumber != header.epochNumber - 1 {
                return VerifyResult(valid: false, code: "invalid-chain", reason: "Predecessor epochNumber mismatch")
            }
            if !DnisPrimitives.constantTimeEqualHex(header.prevEpochRootHex.lowercased(), prev.stateRootHex.lowercased()) {
                return VerifyResult(valid: false, code: "invalid-chain", reason: "prevEpochRootHex does not match predecessor stateRootHex")
            }
            if header.settledAt < prev.settledAt {
                return VerifyResult(valid: false, code: "invalid-chain", reason: "settledAt regressed before predecessor epoch")
            }
            let expectedAccN = DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/Rollup/RecursiveEpoch/v1", [
                prev.recursiveAccumulatorHex.lowercased(), prev.stateRootHex.lowercased(), header.stateRootHex.lowercased(), String(header.epochNumber)
            ]))
            if !DnisPrimitives.constantTimeEqualHex(header.recursiveAccumulatorHex.lowercased(), expectedAccN) {
                return VerifyResult(valid: false, code: "invalid-chain", reason: "recursiveAccumulatorHex does not match predecessor chain")
            }
        }
        let transcript = header.signingTranscriptBytes()
        let usePem = pinnedPem.map { normalizePemLf($0) } ?? hdrPem
        let usePqc = pinnedPqc?.lowercased() ?? hdrPqc
        if !verifyHybrid(transcript, envelope: header.signature, edPem: usePem, pqcHex: usePqc) {
            return VerifyResult(valid: false, code: "invalid-signature", reason: "SignedEpochHeader hybrid signature (Ed25519 + ML-DSA-65) invalid")
        }
        let cSig = (header.signature["classicalSigBase64"] as? String) ?? ""
        let pSig = (header.signature["pqcSignatureHex"] as? String) ?? ""
        let expectedDigest = digestHex(transcriptHex: DnisHex.encode(transcript), classicalSigBase64: cSig, pqcSignatureHex: pSig)
        if !DnisPrimitives.constantTimeEqualHex(header.headerDigestHex.lowercased(), expectedDigest) {
            return VerifyResult(valid: false, code: "invalid-digest", reason: "SignedEpochHeader headerDigestHex mismatch")
        }
        return VerifyResult(valid: true, code: "accepted", reason: "SignedEpochHeader verified against genesis and pinned hybrid issuer")
    }

    static func verifyZkAcceptanceProofAgainstSignedHeader(_ proof: DnisZkAcceptanceProof, header: DnisSignedEpochHeader) -> (valid: Bool, reason: String) {
        if proof.version != 1 { return (false, "Unsupported ZkAcceptanceProof version") }
        if proof.epochNumber != header.epochNumber {
            return (false, "Proof epochNumber (\(proof.epochNumber)) does not match header (\(header.epochNumber))")
        }
        if !isHex64(proof.epochRootHex) || !DnisPrimitives.constantTimeEqualHex(header.stateRootHex.lowercased(), proof.epochRootHex.lowercased()) {
            return (false, "Proof epochRootHex does not match settled header stateRootHex")
        }
        if !DnisRollup.verifyMerklePath(leafHashHex: proof.leafHashHex, path: proof.merklePath, expectedRootHex: header.stateRootHex.lowercased()) {
            return (false, "Merkle inclusion path invalid against settled epoch stateRootHex")
        }
        let expectedChallenge = DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/ZKAccept/Challenge/v1", [
            String(proof.epochNumber), header.stateRootHex.lowercased(), proof.distributedId, proof.icFingerprintHex,
            proof.blindedOwnerHandleHex, proof.leafHashHex
        ]))
        if !isHex64(proof.fiatShamirChallengeHex) || !DnisPrimitives.constantTimeEqualHex(expectedChallenge, proof.fiatShamirChallengeHex.lowercased()) {
            return (false, "Fiat-Shamir challenge mismatch")
        }
        let expectedResponse = DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/ZKAccept/Response/v1", [
            proof.fiatShamirChallengeHex.lowercased(), header.recursiveAccumulatorHex.lowercased(), proof.icFingerprintHex, proof.blindedOwnerHandleHex
        ]))
        if !isHex64(proof.zkWitnessResponseHex) || !DnisPrimitives.constantTimeEqualHex(expectedResponse, proof.zkWitnessResponseHex.lowercased()) {
            return (false, "ZK witness response does not match settled recursiveAccumulatorHex")
        }
        return (true, "ZK acceptance proof verified against settled signed epoch header")
    }
}

/// Per-peer fail-closed store. A fork freezes ONLY that issuer.
final class DnisPeerEpochHeaderStore {
    private let lock = NSLock()
    private let genesisLeaf0Hex: String
    private let persistURL: URL?
    private struct PeerState {
        var frozen = false
        var freezeReason: String?
        var byEpoch: [Int: DnisSignedEpochHeader] = [:]
        var highestEpoch = 0
    }
    private var peers: [String: PeerState] = [:]

    init(genesisLeaf0Hex: String = DnisGenesis.merkleRootHex, stateDir: URL?) {
        self.genesisLeaf0Hex = genesisLeaf0Hex.lowercased()
        self.persistURL = stateDir?.appendingPathComponent("epoch-headers.json")
        loadFromDisk()
    }

    private func peerKey(_ address: String) -> String {
        DnisAddress.normalizeDistributedId(address) ?? address
    }

    func isPeerFrozen(_ address: String) -> (frozen: Bool, reason: String?) {
        lock.lock(); defer { lock.unlock() }
        guard let e = peers[peerKey(address)], e.frozen else { return (false, nil) }
        return (true, e.freezeReason)
    }

    func getHeader(_ address: String, epochNumber: Int) -> DnisSignedEpochHeader? {
        lock.lock(); defer { lock.unlock() }
        guard let e = peers[peerKey(address)], !e.frozen else { return nil }
        return e.byEpoch[epochNumber]
    }

    func getHeadersForPeer(_ address: String) -> [DnisSignedEpochHeader] {
        lock.lock(); defer { lock.unlock() }
        guard let e = peers[peerKey(address)], !e.frozen else { return [] }
        return e.byEpoch.values.sorted { $0.epochNumber < $1.epochNumber }
    }

    func getAllVerifiedHeaders() -> [DnisSignedEpochHeader] {
        lock.lock(); defer { lock.unlock() }
        var all: [DnisSignedEpochHeader] = []
        for e in peers.values where !e.frozen {
            all.append(contentsOf: e.byEpoch.values)
        }
        return all.sorted { $0.epochNumber < $1.epochNumber }
    }

    @discardableResult
    func ingest(
        _ header: DnisSignedEpochHeader,
        issuerDistributedId: String? = nil,
        issuerClassicalPublicKeyPem: String? = nil,
        issuerPqcPublicKeyHex: String? = nil,
        nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) -> DnisSignedEpochHeader.VerifyResult {
        lock.lock(); defer { lock.unlock() }
        let key = peerKey(issuerDistributedId ?? header.issuerDistributedId)
        if key.isEmpty {
            return .init(valid: false, code: "invalid-issuer", reason: "Missing issuerDistributedId")
        }
        if let entry = peers[key], entry.frozen {
            return .init(valid: false, code: "fork-frozen", reason: "Peer \(key) is frozen due to epoch-header equivocation (\(entry.freezeReason ?? "fork detected"))")
        }
        if let existing = peers[key]?.byEpoch[header.epochNumber] {
            if existing.headerDigestHex.lowercased() == header.headerDigestHex.lowercased()
                && existing.stateRootHex.lowercased() == header.stateRootHex.lowercased() {
                return .init(valid: false, code: "replay", reason: "Duplicate/replayed epoch \(header.epochNumber) header for \(key)")
            }
            let conflict = DnisSignedEpochHeader.verify(
                header,
                issuerDistributedId: key,
                genesisLeaf0Hex: genesisLeaf0Hex,
                issuerClassicalPublicKeyPem: issuerClassicalPublicKeyPem ?? existing.issuerClassicalPublicKeyPem,
                issuerPqcPublicKeyHex: issuerPqcPublicKeyHex ?? existing.issuerPqcPublicKeyHex,
                prevHeader: peers[key]?.byEpoch[header.epochNumber - 1],
                nowMs: nowMs
            )
            if conflict.valid {
                peers[key]?.frozen = true
                let reason = "Conflicting signed headers for epoch \(header.epochNumber): \(existing.stateRootHex.prefix(16)) vs \(header.stateRootHex.prefix(16))"
                peers[key]?.freezeReason = reason
                saveToDiskLocked()
                return .init(valid: false, code: "fork-frozen", reason: reason)
            }
            return conflict
        }
        if let entry = peers[key], header.epochNumber < entry.highestEpoch {
            return .init(valid: false, code: "stale-rollback", reason: "Epoch \(header.epochNumber) is older than highest settled epoch \(entry.highestEpoch) for \(key)")
        }
        let verified = DnisSignedEpochHeader.verify(
            header,
            issuerDistributedId: key,
            genesisLeaf0Hex: genesisLeaf0Hex,
            issuerClassicalPublicKeyPem: issuerClassicalPublicKeyPem,
            issuerPqcPublicKeyHex: issuerPqcPublicKeyHex,
            prevHeader: peers[key]?.byEpoch[header.epochNumber - 1],
            nowMs: nowMs
        )
        if !verified.valid { return verified }
        var entry = peers[key] ?? PeerState()
        entry.byEpoch[header.epochNumber] = header
        if header.epochNumber > entry.highestEpoch { entry.highestEpoch = header.epochNumber }
        peers[key] = entry
        saveToDiskLocked()
        return verified
    }

    private func saveToDiskLocked() {
        guard let persistURL else { return }
        var peerObj: [String: Any] = [:]
        for (k, v) in peers {
            var item: [String: Any] = [
                "frozen": v.frozen,
                "headers": v.byEpoch.values.sorted { $0.epochNumber < $1.epochNumber }.map { $0.toJson() }
            ]
            if let r = v.freezeReason { item["freezeReason"] = r }
            peerObj[k] = item
        }
        let payload: [String: Any] = [
            "schema": "elysiumx2-dnis-epoch-store/1",
            "genesisLeaf0Hex": genesisLeaf0Hex,
            "peers": peerObj
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]) else { return }
        let tmp = persistURL.appendingPathExtension("tmp")
        do {
            try data.write(to: tmp, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tmp.path)
            if FileManager.default.fileExists(atPath: persistURL.path) {
                _ = try FileManager.default.replaceItemAt(persistURL, withItemAt: tmp)
            } else {
                try FileManager.default.moveItem(at: tmp, to: persistURL)
            }
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: persistURL.path)
        } catch {
            try? FileManager.default.removeItem(at: tmp)
        }
    }

    private func loadFromDisk() {
        guard let persistURL, let data = try? Data(contentsOf: persistURL),
              let raw = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              (raw["schema"] as? String) == "elysiumx2-dnis-epoch-store/1",
              ((raw["genesisLeaf0Hex"] as? String) ?? "").lowercased() == genesisLeaf0Hex,
              let peerMap = raw["peers"] as? [String: Any] else { return }
        for (peerId, value) in peerMap {
            guard let state = value as? [String: Any] else { continue }
            let headers = (state["headers"] as? [[String: Any]] ?? []).compactMap { DnisSignedEpochHeader(json: $0) }
                .sorted { $0.epochNumber < $1.epochNumber }
            for h in headers {
                _ = ingest(h, issuerDistributedId: peerId)
            }
            if (state["frozen"] as? Bool) == true {
                let key = peerKey(peerId)
                var cur = peers[key] ?? PeerState()
                cur.frozen = true
                cur.freezeReason = (state["freezeReason"] as? String) ?? "Previously frozen for equivocation"
                peers[key] = cur
            }
        }
    }
}
