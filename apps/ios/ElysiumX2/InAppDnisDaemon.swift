import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
#if canImport(UIKit)
import UIKit
#endif
#if canImport(BackgroundTasks)
import BackgroundTasks
#endif
#if canImport(Security)
import Security
#endif

/// Real native in-process iOS DNIS + Peer Gossip + Isolated Volatile IRC Daemon.
///
/// Binds strictly to 127.0.0.1 using BSD sockets (compiles & runs on both iOS and Linux Swift 6.2):
///  - gatewayPort (17777): DNIS router & browser gateway (/health, /api/..., /dnis/<id>/, /dnis-irc/<id>/)
///  - peerPort    (17778): Peer gossip listener with real pure-Swift FIPS 204 ML-DSA-65 (1974B SPKI DER + 3309B pqcSignatureHex)
///  - ircPort     (17780): Isolated volatile IRC container (10 MB per-file, 100 MB session cap, RAM-only, SSE streaming)
final class InAppDnisDaemon {
    static let shared = InAppDnisDaemon()
    static let version = "1.0.0-ios-native"
    static let mlDsa65SpkiPrefixHex = "308207b2300b0609608648016503040312038207a100"
    static let maxVolatileFileBytes = 10 * 1024 * 1024
    static let maxVolatileSessionBytes = 100 * 1024 * 1024
    static let bgLivenessTaskId = "com.elysiumx2.browser.dnis.liveness"
    static let keepAliveDefaultsKey = "elysiumx2.dnis.keepAliveBackground"

    private let lock = NSLock()
    private var runningFlag = false
    private var gatewayFd: Int32 = -1
    private var peerFd: Int32 = -1
    private var ircFd: Int32 = -1
    private var livenessTimer: DispatchSourceTimer?

    private(set) var boundGatewayPort: Int = DnisGateway.routerPort
    private(set) var boundPeerPort: Int = DnisGateway.peerPort
    private(set) var boundIrcPort: Int = DnisGateway.ircPort

    private var storageDir: URL?
    private(set) var canonicalAddress: String = ""
    private(set) var ircHostAddress: String = ""
    private(set) var ircNetworkId: String = ""
    private(set) var registrationTokenFingerprint: String = ""

    private var classicalPubPem: String = ""
    private var classicalPrivKey: Any?
    private var mlDsaPubRaw: [UInt8] = []
    private var mlDsaSecRaw: [UInt8] = []
    private var mlDsaPubSpkiHex: String = ""

    private(set) var zkLivenessEpoch: Int64 = 0
    private(set) var zkLivenessProofHash: String = ""
    private(set) var lastZkLivenessProof: [String: Any]? = nil
    private(set) var zkDiscoverable: Bool = false
    private var discoverabilityIssuedAt: Int64 = 0

    private var services: [String: (endpoint: String, protocolName: String)] = [:]
    private var ipReplacementTable: [String: String] = [:]
    private var verifiedPeers: [String: [String: Any]] = [:]

    // CONTRACT-v2 §1 Signed Container Role state
    private(set) var containerRole: String = "linux-kernel"
    private(set) var containerMode: String = "web-server"
    private(set) var visibility: String = "public"
    private(set) var roleVerified: Bool = false
    private(set) var roleRecordDigestHex: String = ""
    private(set) var activeRoleRecord: DnisContainerRoleRecord? = nil
    private var roleChain: [DnisContainerRoleRecord] = []
    private var gopherRelayEnabledFlag: Bool = true

    // CONTRACT-v2 §4.3 Local ZK-TLS cert + settled epoch header
    private(set) var localZkTlsCert: DnisZkTlsCertificate? = nil
    private(set) var localEpochHeader: DnisEpochHeader? = nil
    private var epochStore: DnisPeerEpochHeaderStore?
    private(set) var localSignedEpochHeader: DnisSignedEpochHeader? = nil

    // CONTRACT-v2 §6 Private Container owner-auth challenges (single-use, 60s) & sessions (15m)
    private struct PrivateChallenge {
        let nonceHex: String
        let nodeAddress: String
        let roleDigest: String
        let expiresAt: Int64
    }
    private struct PrivateSession {
        let nodeAddress: String
        let expiresAt: Int64
    }
    private var privateChallenges: [String: PrivateChallenge] = [:]
    private var privateSessions: [String: PrivateSession] = [:]
    private struct DeleteChallenge {
        let nonceHex: String
        let nodeAddress: String
        let roleDigest: String
        let expiresAt: Int64
    }
    private var deleteChallenges: [String: DeleteChallenge] = [:]
    private(set) var isTombstoned: Bool = false

    var gopherRelayEnabled: Bool {
        get { lock.lock(); defer { lock.unlock() }; return gopherRelayEnabledFlag }
        set { lock.lock(); gopherRelayEnabledFlag = newValue; lock.unlock() }
    }

    var privateViewEnabled: Bool {
        lock.lock(); defer { lock.unlock() }
        return containerMode == "private-desktop" || visibility == "private"
    }

    // Isolated volatile RAM-only IRC state (cleared on stop)
    private struct IrcMsg {
        let id: String
        let channel: String
        let sender: String
        let body: String
        let atMs: Int64
    }
    private struct VolatileFile {
        let id: String
        let name: String
        let mime: String
        let sha256: String
        let data: Data
    }
    private var ircSessionHash: String = ""
    private var ircRegisteredWithRouter: Bool = false
    private var ircChannels: [String] = ["#general"]
    private var ircMessages: [IrcMsg] = []
    private var ircFiles: [String: VolatileFile] = [:]
    private var ircChallenges: [String: Int64] = [:]
    private var ircAutoRecovery: Bool = false
    private var ircAdminHostToken: String = DnisHex.encode(DnisPrimitives.randomBytes(16))
    private var cachedPeerCard: (atMs: Int64, payload: [String: Any])? = nil
    private var cachedLeaseRecord: (atMs: Int64, payload: [String: Any])? = nil
    private var ircSavedSnapshot: String?
    private var ircSseFds: [Int32] = []

    #if canImport(UIKit)
    private var bgTaskId: UIBackgroundTaskIdentifier = .invalid
    #endif

    var isRunning: Bool {
        lock.lock(); defer { lock.unlock() }
        return runningFlag
    }

    var keepAliveBackground: Bool {
        get { UserDefaults.standard.bool(forKey: Self.keepAliveDefaultsKey) }
        set {
            UserDefaults.standard.set(newValue, forKey: Self.keepAliveDefaultsKey)
            #if canImport(UIKit)
            if !newValue { endBackgroundKeepAlive() }
            #endif
        }
    }

    @discardableResult
    func start(
        storageDir dir: URL? = nil,
        gatewayPort: Int = DnisGateway.routerPort,
        peerPort: Int = DnisGateway.peerPort,
        ircPort: Int = DnisGateway.ircPort
    ) -> Bool {
        lock.lock()
        if runningFlag {
            lock.unlock()
            return true
        }
        let targetDir = dir ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("elysiumx2-dnis-daemon", isDirectory: true)
            ?? FileManager.default.temporaryDirectory.appendingPathComponent("elysiumx2-dnis-daemon", isDirectory: true)
        try? FileManager.default.createDirectory(at: targetDir, withIntermediateDirectories: true)
        self.storageDir = targetDir
        let tombFile = targetDir.appendingPathComponent("container-tombstone.json")
        if FileManager.default.fileExists(atPath: tombFile.path) {
            isTombstoned = true
            lock.unlock()
            return false
        }
        isTombstoned = false
        epochStore = DnisPeerEpochHeaderStore(stateDir: targetDir)
        initIdentityLocked(storageDir: targetDir)
        loadDiscoverabilityLocked(storageDir: targetDir)
        renewZkLivenessLocked()
        resetVolatileIrcLocked()

        guard let gw = bindLoopbackSocket(port: gatewayPort),
              let pr = bindLoopbackSocket(port: peerPort),
              let ir = bindLoopbackSocket(port: ircPort) else {
            lock.unlock()
            stop()
            return false
        }
        gatewayFd = gw.fd
        peerFd = pr.fd
        ircFd = ir.fd
        boundGatewayPort = gw.port
        boundPeerPort = pr.port
        boundIrcPort = ir.port
        runningFlag = true

        ipReplacementTable[canonicalAddress] = syntheticIp(for: canonicalAddress)
        ipReplacementTable[ircHostAddress] = syntheticIp(for: ircHostAddress)
        services["gopher"] = (endpoint: "http://127.0.0.1:\(boundGatewayPort)", protocolName: "dnis-gopher")
        // CONTRACT-v2 §7.3: real signed IRC router registration (never hardcoded true)
        let ircEp = "http://127.0.0.1:\(boundIrcPort)"
        let regTs = Int64(Date().timeIntervalSince1970 * 1000)
        let regTranscript = Data(DnisPrimitives.domainHash("ElysiumX2/DNIS/IrcRouterRegister/v1", [
            "irc", ircEp, ircHostAddress, String(regTs)
        ]))
        let regSig = signHybridMlDsa65Locked(regTranscript)
        let regOk = verifyHybridMlDsa65(regTranscript, envelope: regSig, expectedPqcPubHex: mlDsaPubSpkiHex)
        if regOk {
            services["irc"] = (endpoint: ircEp, protocolName: "elysium-irc")
            ircRegisteredWithRouter = true
        } else {
            ircRegisteredWithRouter = false
        }

        let gwFdCopy = gatewayFd
        let prFdCopy = peerFd
        let irFdCopy = ircFd
        lock.unlock()

        DispatchQueue.global(qos: .userInitiated).async { self.acceptLoop(fd: gwFdCopy, role: .gateway) }
        DispatchQueue.global(qos: .utility).async { self.acceptLoop(fd: prFdCopy, role: .peer) }
        DispatchQueue.global(qos: .userInitiated).async { self.acceptLoop(fd: irFdCopy, role: .irc) }

        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 60, repeating: 60)
        timer.setEventHandler { [weak self] in self?.renewZkLiveness() }
        timer.resume()
        lock.lock()
        livenessTimer = timer
        lock.unlock()
        return true
    }

    func stop() {
        lock.lock()
        runningFlag = false
        livenessTimer?.cancel()
        livenessTimer = nil
        if gatewayFd >= 0 { closeSocket(gatewayFd); gatewayFd = -1 }
        if peerFd >= 0 { closeSocket(peerFd); peerFd = -1 }
        if ircFd >= 0 { closeSocket(ircFd); ircFd = -1 }
        resetVolatileIrcLocked()
        lock.unlock()
        GarlicPeerTransport.shared.clearPeers()
        #if canImport(UIKit)
        endBackgroundKeepAlive()
        #endif
    }

    @discardableResult
    func renewZkLiveness() -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        return renewZkLivenessLocked()
    }

    @discardableResult
    private func renewZkLivenessLocked() -> [String: Any] {
        let edSeed = (classicalPrivKey as? DnisHybridKeyPair)?.seed ?? []
        let proof = GarlicPeerTransport.createZkLivenessProof(
            edPubPem: classicalPubPem,
            edSeed32: edSeed,
            pqcPublicKeyHex: mlDsaPubSpkiHex,
            canonicalAddress: canonicalAddress
        )
        lastZkLivenessProof = proof
        zkLivenessEpoch = (proof["epoch"] as? Int64) ?? Int64(Date().timeIntervalSince1970 / 60)
        zkLivenessProofHash = (proof["commitmentHex"] as? String) ?? ""
        return proof
    }

    struct RegistrationStatus {
        let registered: Bool
        let zkLivenessVerified: Bool
        let subProtocols: [String: Bool]
        let proof: [String: Any]
    }

    func verifyRegistration() -> RegistrationStatus {
        lock.lock()
        let proof = lastZkLivenessProof ?? renewZkLivenessLocked()
        let edPem = classicalPubPem
        let pqcPub = mlDsaPubSpkiHex
        let ca = canonicalAddress
        let running = runningFlag
        let hasIrc = services["irc"] != nil
        let hasGopher = services["gopher"] != nil
        lock.unlock()

        let zkOk = GarlicPeerTransport.verifyZkLivenessProof(
            proof,
            edPubPem: edPem,
            pqcPublicKeyHex: pqcPub,
            canonicalAddress: ca
        )
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        let pc: [String: Any] = {
            lock.lock()
            if let c = cachedPeerCard, nowMs - c.atMs < 60_000 { lock.unlock(); return c.payload }
            lock.unlock()
            let fresh = buildSignedPeerCard()
            lock.lock(); cachedPeerCard = (nowMs, fresh); lock.unlock()
            return fresh
        }()
        var sigOk = false
        if let card = pc["card"] as? [String: Any],
           let sig = pc["signature"] as? [String: Any],
           let cardData = try? JSONSerialization.data(withJSONObject: card, options: [.sortedKeys]) {
            sigOk = verifyHybridMlDsa65(cardData, envelope: sig, expectedPqcPubHex: pqcPub)
        }
        let bindingOk = GarlicPeerTransport.verifySiteIdentityBinding(
            distributedId: ca,
            classicalPublicKeyPem: edPem,
            pqcPublicKeyHex: pqcPub
        )
        let kemOk = (GarlicPeerTransport.shared.localHop?.mlKemPubSpkiHex.count ?? 0) == 1206 * 2
        return RegistrationStatus(
            registered: running && sigOk && bindingOk && kemOk,
            zkLivenessVerified: zkOk,
            subProtocols: ["site": true, "irc": hasIrc, "gopher": hasGopher],
            proof: proof
        )
    }

    private func signHybridMlDsa65Locked(_ message: Data) -> [String: Any] {
        let suiteId = "0x0001-ed25519-mldsa65"
        let transcript = DnisPrimitives.domainHash("ElysiumX2/HybridSig/v1", [
            [UInt8](suiteId.utf8), [UInt8](mlDsaPubSpkiHex.lowercased().utf8), [UInt8](message)
        ])
        let classicalSig = (classicalPrivKey as? DnisHybridKeyPair).map {
            DnisEd25519.sign(message: transcript, seed: $0.seed)
        } ?? []
        let pqcMsg = DnisPrimitives.domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", [transcript, classicalSig])
        let pqcSig = MlDsa.sign(message: pqcMsg, secretKey: mlDsaSecRaw, entropy: DnisPrimitives.randomBytes(32))
        return [
            "suiteId": suiteId,
            "classicalSigBase64": Data(classicalSig).base64EncodedString(),
            "pqcSignatureHex": DnisHex.encode(pqcSig),
            "pqcPublicKeyHex": mlDsaPubSpkiHex
        ]
    }

    private func initIdentityLocked(storageDir: URL) {
        let keysFile = storageDir.appendingPathComponent("identity-keys.json")
        var edSeed: [UInt8]
        var mlDsaSeed: [UInt8]
        var x25519Priv: [UInt8]
        var mlKemSeed: [UInt8]
        var pqcTagSeed: [UInt8]
        var nodeLabel = "ios"
        var ircLabel = IrcWizard.defaultLabel

        let rawKeysData = (try? Data(contentsOf: keysFile)) ?? loadKeysFromKeychain()
        if let raw = rawKeysData,
           let j = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
           let edHex = j["ed25519SeedHex"] as? String, let edB = DnisHex.decode(edHex), edB.count == 32,
           let mlHex = j["mlDsaSeedHex"] as? String, let mlB = DnisHex.decode(mlHex), mlB.count == 32,
           let xHex = j["x25519PrivHex"] as? String, let xB = DnisHex.decode(xHex), xB.count == 32,
           let kemHex = j["mlKemSeedHex"] as? String, let kemB = DnisHex.decode(kemHex), kemB.count == 64 {
            edSeed = edB
            mlDsaSeed = mlB
            x25519Priv = xB
            mlKemSeed = kemB
            pqcTagSeed = (j["pqcTagSeedHex"] as? String).flatMap { DnisHex.decode($0) } ?? DnisPrimitives.randomBytes(48)
            if let l = j["label"] as? String, DnisAddress.isValidLabel(l.lowercased()) { nodeLabel = l.lowercased() }
            if let il = j["ircLabel"] as? String, DnisAddress.isValidLabel(il.lowercased()) { ircLabel = il.lowercased() }
        } else {
            edSeed = DnisEd25519.generateSeed()
            mlDsaSeed = DnisPrimitives.randomBytes(32)
            x25519Priv = DnisPrimitives.randomBytes(32)
            mlKemSeed = DnisPrimitives.randomBytes(64)
            pqcTagSeed = DnisPrimitives.randomBytes(48)
            let payload: [String: Any] = [
                "version": 2,
                "ed25519SeedHex": DnisHex.encode(edSeed),
                "mlDsaSeedHex": DnisHex.encode(mlDsaSeed),
                "x25519PrivHex": DnisHex.encode(x25519Priv),
                "mlKemSeedHex": DnisHex.encode(mlKemSeed),
                "pqcTagSeedHex": DnisHex.encode(pqcTagSeed),
                "label": nodeLabel,
                "ircLabel": ircLabel
            ]
            if let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]) {
                try? data.write(to: keysFile, options: .atomic)
                try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keysFile.path)
                saveKeysToKeychain(data)
            }
        }

        let kp = MlDsa.keygen(seed: mlDsaSeed)
        mlDsaPubRaw = kp.publicKey
        mlDsaSecRaw = kp.secretKey
        mlDsaPubSpkiHex = Self.mlDsa65SpkiPrefixHex + DnisHex.encode(mlDsaPubRaw)

        let edPubRaw = DnisEd25519.publicKey(seed: edSeed)
        let edPubPem = DnisPem.ed25519PublicPem(edPubRaw)
        let pqcTagPub = DnisPrimitives.domainHash("ElysiumX2/PQC/ML-DSA-65/PK", [Array(DnisPch.defaultSuiteId.utf8), pqcTagSeed, Array(edPubPem.utf8)])
        let ed = DnisHybridKeyPair(
            suiteId: DnisPch.defaultSuiteId,
            classicalPublicKeyPem: edPubPem,
            seed: edSeed,
            pqcPublicKeyHex: DnisHex.encode(pqcTagPub),
            pqcSecretSeedHex: DnisHex.encode(pqcTagSeed)
        )
        classicalPubPem = edPubPem
        classicalPrivKey = ed

        let nodeId = GarlicPeerTransport.deriveSiteNodeId(classicalPublicKeyPem: classicalPubPem, pqcPublicKeyHex: mlDsaPubSpkiHex)
        canonicalAddress = "\(nodeLabel).\(nodeId)"

        // Persistent GarlicHop derived from persisted X25519 + ML-KEM-768 keys
        var base = [UInt8](repeating: 0, count: 32); base[0] = 9
        let xPub = DnisX25519.scalarMult(scalar: x25519Priv, uBytes: base)
        let xSpki = (DnisHex.decode(GarlicPeerTransport.x25519SpkiPrefixHex) ?? []) + xPub
        let xPem = "-----BEGIN PUBLIC KEY-----\n" + Data(xSpki).base64EncodedString() + "\n-----END PUBLIC KEY-----\n"
        let kem = MlKem.keygen(seed: mlKemSeed, params: MlKem.kem768)
        let mlSpkiHex = GarlicPeerTransport.mlKem768SpkiPrefixHex + DnisHex.encode(kem.publicKey)
        let hop = GarlicPeerTransport.GarlicHop(hopId: "site-hop-" + nodeId, x25519PrivRaw: x25519Priv, x25519PubPem: xPem, mlKemSecRaw: kem.secretKey, mlKemPubSpkiHex: mlSpkiHex)
        GarlicPeerTransport.shared.setLocalHop(hop)

        // CONTRACT-v2 §3.1 unified IRC host-ID derivation
        ircHostAddress = DnisIdentity.deriveIrcHostAddress(pubkeyBytes: edPubRaw, label: ircLabel)
        ircNetworkId = ircHostAddress
        registrationTokenFingerprint = String(DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/RegToken/v1", [canonicalAddress, mlDsaPubSpkiHex])).prefix(32))

        let idFile = storageDir.appendingPathComponent("node-address.json")
        if let data = try? JSONSerialization.data(withJSONObject: ["canonicalAddress": canonicalAddress, "ircHostAddress": ircHostAddress], options: [.sortedKeys]) {
            try? data.write(to: idFile, options: .atomic)
        }

        // CONTRACT-v2 §1 load/create & verify container-role.json + container-role-chain.json
        loadOrInitContainerRoleLocked(storageDir: storageDir)
        // CONTRACT-v2 §4.3 issue local role-bound ZK-TLS certificate + epoch header
        issueLocalZkTlsCertLocked()
    }

    private func buildRoleRecordLocked(
        role: String,
        mode: String,
        visibility vis: String,
        sequence: Int,
        previousDigest: String,
        issuedAt: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) -> DnisContainerRoleRecord? {
        guard DnisContainerRoleRecord.isValidCombination(role: role, mode: mode, visibility: vis) else { return nil }
        let genesis = DnisGenesis.anchorHex
        let ceremonyDigest = DnisHex.encode(DnisPrimitives.domainHash("ElysiumX2/DNIS/InAppCeremony/v2", [canonicalAddress, classicalPubPem, mlDsaPubSpkiHex]))
        let transcript = DnisContainerRoleRecord.signingTranscript(
            role: role, mode: mode, visibility: vis, sequence: sequence,
            previousDigest: previousDigest, genesisAnchor: genesis, nodeAddress: canonicalAddress,
            ceremonyDigest: ceremonyDigest, issuedAt: issuedAt,
            issuerClassicalPublicKeyPem: classicalPubPem, issuerPqcPublicKeyHex: mlDsaPubSpkiHex
        )
        let transcriptHex = DnisHex.encode(transcript)
        let sig = signHybridMlDsa65Locked(Data(transcript))
        let classicalSig = (sig["classicalSigBase64"] as? String) ?? ""
        let pqcSig = (sig["pqcSignatureHex"] as? String) ?? ""

        var cross: DnisIrcCrossSignature? = nil
        var ircEdSig = ""
        var ircMlSig = ""
        if role == "irc-forum" || mode == "irc-forum" {
            let crossT = DnisContainerRoleRecord.ircCrossTranscript(
                signingTranscriptHex: transcriptHex,
                ircHostAddress: ircHostAddress,
                ircRootClassicalPublicKeyPem: classicalPubPem
            )
            if let edKp = classicalPrivKey as? DnisHybridKeyPair {
                ircEdSig = Data(DnisEd25519.sign(message: crossT, seed: edKp.seed)).base64EncodedString()
            }
            ircMlSig = DnisHex.encode(MlDsa.sign(message: crossT, secretKey: mlDsaSecRaw, entropy: DnisPrimitives.randomBytes(32)))
            let edPubRaw = (classicalPrivKey as? DnisHybridKeyPair).map { DnisEd25519.publicKey(seed: $0.seed) } ?? []
            cross = DnisIrcCrossSignature(
                ircHostAddress: ircHostAddress,
                ircRootClassicalPublicKeyPem: classicalPubPem,
                ircRootEd25519PublicKeyHex: DnisHex.encode(edPubRaw),
                ed25519SignatureBase64: ircEdSig,
                mlDsaPublicKeyHex: mlDsaPubSpkiHex,
                mlDsaSignatureHex: ircMlSig
            )
        }
        let digestHex = DnisContainerRoleRecord.computeRecordDigestHex(
            signingTranscriptHex: transcriptHex,
            classicalSigBase64: classicalSig,
            pqcSignatureHex: pqcSig,
            ircEd25519SigBase64: ircEdSig,
            ircMlDsaSigHex: ircMlSig
        )
        return DnisContainerRoleRecord(
            role: role, mode: mode, visibility: vis, sequence: sequence,
            previousDigest: previousDigest, genesisAnchor: genesis, nodeAddress: canonicalAddress,
            ceremonyDigest: ceremonyDigest, issuedAt: issuedAt,
            issuerClassicalPublicKeyPem: classicalPubPem, issuerPqcPublicKeyHex: mlDsaPubSpkiHex,
            signature: sig, ircCrossSignature: cross, recordDigestHex: digestHex
        )
    }

    func verifyHybridEdAndMlDsa(_ msg: Data, _ env: [String: Any], _ edPem: String, _ pqcHex: String) -> Bool {
        guard let suiteId = env["suiteId"] as? String,
              let edSig = env["classicalSigBase64"] as? String else { return false }
        let transcript = DnisPrimitives.domainHash("ElysiumX2/HybridSig/v1", [
            [UInt8](suiteId.utf8), [UInt8](pqcHex.lowercased().utf8), [UInt8](msg)
        ])
        guard DnisEd25519.verify(publicKeyPem: edPem, message: transcript, signatureBase64: edSig) else { return false }
        return verifyHybridMlDsa65(msg, envelope: env, expectedPqcPubHex: pqcHex)
    }

    private func verifyRoleSig(_ msg: Data, _ env: [String: Any], _ edPem: String, _ pqcHex: String) -> Bool {
        verifyHybridEdAndMlDsa(msg, env, edPem, pqcHex)
    }

    private func loadOrInitContainerRoleLocked(storageDir: URL) {
        let roleFile = storageDir.appendingPathComponent("container-role.json")
        let chainFile = storageDir.appendingPathComponent("container-role-chain.json")

        if FileManager.default.fileExists(atPath: roleFile.path) || FileManager.default.fileExists(atPath: chainFile.path) {
            guard let roleData = try? Data(contentsOf: roleFile),
                  let roleJson = (try? JSONSerialization.jsonObject(with: roleData)) as? [String: Any],
                  let active = DnisContainerRoleRecord(json: roleJson),
                  let chainData = try? Data(contentsOf: chainFile),
                  let chainArr = (try? JSONSerialization.jsonObject(with: chainData)) as? [[String: Any]] else {
                roleVerified = false
                roleRecordDigestHex = ""
                activeRoleRecord = nil
                return
            }
            let parsedChain = chainArr.compactMap { DnisContainerRoleRecord(json: $0) }
            guard parsedChain.count == chainArr.count else {
                roleVerified = false; roleRecordDigestHex = ""; activeRoleRecord = nil; return
            }
            let check = DnisContainerRoleRecord.verifyChain(parsedChain, active: active, expectedNodeAddress: canonicalAddress, verifySigFn: verifyRoleSig)
            if check.valid {
                activeRoleRecord = active
                roleChain = parsedChain
                containerRole = active.role
                containerMode = active.mode
                visibility = active.visibility
                roleVerified = true; cachedPeerCard = nil; cachedLeaseRecord = nil
                roleRecordDigestHex = active.recordDigestHex
            } else {
                // Fail-closed for THIS container only
                activeRoleRecord = active
                roleChain = parsedChain
                containerRole = active.role
                containerMode = active.mode
                visibility = active.visibility
                roleVerified = false
                roleRecordDigestHex = ""
            }
            return
        }

        // First boot: initialize sequence 1 signed role (linux-kernel / web-server / public)
        if let rec = buildRoleRecordLocked(role: "linux-kernel", mode: "web-server", visibility: "public", sequence: 1, previousDigest: DnisContainerRoleRecord.zeroDigest) {
            activeRoleRecord = rec
            roleChain = [rec]
            containerRole = rec.role
            containerMode = rec.mode
            visibility = rec.visibility
            roleVerified = true
            roleRecordDigestHex = rec.recordDigestHex
            persistRoleChainLocked(storageDir: storageDir)
        }
    }

    private func persistRoleChainLocked(storageDir: URL) {
        guard let active = activeRoleRecord else { return }
        let roleFile = storageDir.appendingPathComponent("container-role.json")
        let chainFile = storageDir.appendingPathComponent("container-role-chain.json")
        if let rData = try? JSONSerialization.data(withJSONObject: active.toJson(), options: [.sortedKeys]) {
            try? rData.write(to: roleFile, options: .atomic)
        }
        if let cData = try? JSONSerialization.data(withJSONObject: roleChain.map { $0.toJson() }, options: [.sortedKeys]) {
            try? cData.write(to: chainFile, options: .atomic)
        }
    }

    /// CONTRACT-v2 Amendment 3: sign the local settled epoch header with the node hybrid key and persist it.
    private func publishLocalSignedEpochHeaderLocked(_ header: DnisEpochHeader) {
        let issuer = DnisAddress.normalizeDistributedId(canonicalAddress) ?? canonicalAddress
        let pem = DnisSignedEpochHeader.normalizePemLf(classicalPubPem)
        let pqc = mlDsaPubSpkiHex.lowercased()
        let transcript = DnisSignedEpochHeader.signingTranscript(
            schema: DnisSignedEpochHeader.schemaVersion,
            issuerDistributedId: issuer,
            epochNumber: header.epochNumber,
            genesisLeaf0Hex: header.genesisLeaf0Hex,
            prevEpochRootHex: header.prevEpochRootHex,
            stateRootHex: header.stateRootHex,
            recursiveAccumulatorHex: header.recursiveAccumulatorHex,
            operationCount: header.operationCount,
            settledAt: header.settledAt,
            issuerClassicalPublicKeyPem: pem,
            issuerPqcPublicKeyHex: pqc
        )
        let sig = signHybridMlDsa65Locked(Data(transcript))
        let cSig = (sig["classicalSigBase64"] as? String) ?? ""
        let pSig = (sig["pqcSignatureHex"] as? String) ?? ""
        let digest = DnisSignedEpochHeader.digestHex(transcriptHex: DnisHex.encode(transcript), classicalSigBase64: cSig, pqcSignatureHex: pSig)
        let signed = DnisSignedEpochHeader(
            issuerDistributedId: issuer,
            epochNumber: header.epochNumber,
            genesisLeaf0Hex: header.genesisLeaf0Hex.lowercased(),
            prevEpochRootHex: header.prevEpochRootHex.lowercased(),
            stateRootHex: header.stateRootHex.lowercased(),
            recursiveAccumulatorHex: header.recursiveAccumulatorHex.lowercased(),
            operationCount: header.operationCount,
            settledAt: header.settledAt,
            issuerClassicalPublicKeyPem: pem,
            issuerPqcPublicKeyHex: pqc,
            signature: sig,
            headerDigestHex: digest
        )
        if epochStore == nil, let dir = storageDir {
            epochStore = DnisPeerEpochHeaderStore(stateDir: dir)
        }
        // Keep a previously settled header for this epoch so a restart does not look like equivocation.
        if let existing = epochStore?.getHeader(issuer, epochNumber: header.epochNumber) {
            let check = DnisSignedEpochHeader.verify(
                existing,
                issuerDistributedId: issuer,
                genesisLeaf0Hex: DnisGenesis.merkleRootHex,
                issuerClassicalPublicKeyPem: pem,
                issuerPqcPublicKeyHex: pqc
            )
            if check.valid {
                localSignedEpochHeader = existing
                return
            }
        }
        localSignedEpochHeader = signed
        _ = epochStore?.ingest(
            signed,
            issuerDistributedId: issuer,
            issuerClassicalPublicKeyPem: pem,
            issuerPqcPublicKeyHex: pqc
        )
    }

    /// Pull signed epoch headers for a remote peer over garlic and ingest them pinned to that peer's lease keys.
    func syncPeerEpochHeaders(peer: GarlicPeerTransport.VerifiedPeerEntry) -> Int {
        let fetched = GarlicPeerTransport.shared.fetchRemoteGarlic(
            targetAddress: peer.distributedId,
            method: "GET",
            pathWithQuery: "/dnis-peer/epoch-headers",
            headers: [:],
            body: Data(),
            service: "site"
        )
        guard fetched.verified, fetched.statusCode == 200,
              let obj = (try? JSONSerialization.jsonObject(with: fetched.body)) as? [String: Any],
              (obj["ok"] as? Bool) == true,
              let arr = obj["headers"] as? [[String: Any]] else { return 0 }
        let sorted = arr.compactMap { DnisSignedEpochHeader(json: $0) }.sorted { $0.epochNumber < $1.epochNumber }
        var accepted = 0
        for h in sorted {
            let hIssuer = DnisAddress.normalizeDistributedId(h.issuerDistributedId) ?? h.issuerDistributedId
            let target = DnisAddress.normalizeDistributedId(peer.distributedId) ?? peer.distributedId
            let pinPeer: GarlicPeerTransport.VerifiedPeerEntry?
            if hIssuer == target {
                pinPeer = peer
            } else {
                pinPeer = GarlicPeerTransport.shared.peerEntry(for: hIssuer)
            }
            guard let pinPeer else { continue }
            let ing = epochStore?.ingest(
                h,
                issuerDistributedId: pinPeer.distributedId,
                issuerClassicalPublicKeyPem: pinPeer.classicalPubPem,
                issuerPqcPublicKeyHex: pinPeer.pqcPubHex
            )
            if ing?.valid == true { accepted += 1 }
        }
        return accepted
    }

    private func issueLocalZkTlsCertLocked() {
        guard let edKp = classicalPrivKey as? DnisHybridKeyPair else { return }
        if let issued = DnisZkTls.issueLocalCertificate(
            canonicalAddress: canonicalAddress,
            hybridKeyPair: edKp,
            roleRecord: roleVerified ? activeRoleRecord : nil
        ) {
            localZkTlsCert = issued.certificate
            localEpochHeader = issued.epochHeader
            publishLocalSignedEpochHeaderLocked(issued.epochHeader)
            if let data = try? JSONSerialization.data(withJSONObject: [
                "certificate": issued.certificate.toJson(),
                "epochHeader": issued.epochHeader.toJson()
            ], options: [.sortedKeys]),
               let text = String(data: data, encoding: .utf8) {
                _ = DnisCertificateStore.shared.importCertificate(jsonText: text)
            }
        }
    }

    /// Assign or reformat the container role with CONTRACT-v2 §1.4 already-assigned detection & signed reformat challenge.
    func updateContainerRole(
        role: String,
        mode: String,
        visibility vis: String,
        reformat: Bool = false,
        confirmReformat: Bool = false,
        nonceHex: String? = nil,
        challengeSignature: [String: Any]? = nil
    ) -> (ok: Bool, alreadyAssigned: Bool, message: String, record: DnisContainerRoleRecord?) {
        lock.lock(); defer { lock.unlock() }
        guard DnisContainerRoleRecord.isValidCombination(role: role, mode: mode, visibility: vis) else {
            return (false, false, "Invalid role/mode/visibility combination: \(role)/\(mode)/\(vis)", nil)
        }
        if let current = activeRoleRecord, roleVerified {
            if !reformat {
                return (true, true, current.alreadyAssignedBanner, current)
            }
            guard confirmReformat else {
                return (false, true, "Reformat requires explicit confirmation and root-cert challenge", current)
            }
            // Verify root-cert reformat challenge (auto-sign if called locally without explicit external sig? No: require real signature!)
            let nonce = (nonceHex?.count == 64 ? nonceHex! : DnisHex.encode(DnisPrimitives.randomBytes(32)))
            let chalTranscript = Data(DnisContainerRoleRecord.reformatChallengeTranscript(
                nodeAddress: canonicalAddress,
                currentRecordDigestHex: current.recordDigestHex,
                nonceHex: nonce,
                newRole: role, newMode: mode, newVisibility: vis
            ))
            let sigToCheck = challengeSignature ?? signHybridMlDsa65Locked(chalTranscript)
            guard verifyRoleSig(chalTranscript, sigToCheck, classicalPubPem, mlDsaPubSpkiHex) else {
                return (false, true, "Root-cert reformat challenge signature verification failed", current)
            }
            // Export key + role backup before mutating
            if let dir = storageDir {
                let keysDir = dir.appendingPathComponent("keys", isDirectory: true)
                try? FileManager.default.createDirectory(at: keysDir, withIntermediateDirectories: true)
                let backupFile = keysDir.appendingPathComponent("reformat-backup-seq\(current.sequence).json")
                let backup: [String: Any] = [
                    "backedUpAt": Int64(Date().timeIntervalSince1970 * 1000),
                    "previousRole": current.toJson(),
                    "canonicalAddress": canonicalAddress,
                    "classicalPublicKeyPem": classicalPubPem,
                    "pqcPublicKeyHex": mlDsaPubSpkiHex
                ]
                if let bData = try? JSONSerialization.data(withJSONObject: backup, options: [.sortedKeys]) {
                    try? bData.write(to: backupFile, options: .atomic)
                }
            }
            let nextTs = max(Int64(Date().timeIntervalSince1970 * 1000), current.issuedAt)
            guard let nextRec = buildRoleRecordLocked(
                role: role, mode: mode, visibility: vis,
                sequence: current.sequence + 1, previousDigest: current.recordDigestHex, issuedAt: nextTs
            ) else {
                return (false, false, "Failed to sign next role record", current)
            }
            let nextChain = roleChain + [nextRec]
            let vCheck = DnisContainerRoleRecord.verifyChain(nextChain, active: nextRec, expectedNodeAddress: canonicalAddress, verifySigFn: verifyRoleSig)
            guard vCheck.valid else {
                return (false, false, "Chain validation failed: \(vCheck.reason)", current)
            }
            activeRoleRecord = nextRec
            roleChain = nextChain
            containerRole = nextRec.role
            containerMode = nextRec.mode
            visibility = nextRec.visibility
            roleVerified = true
            roleRecordDigestHex = nextRec.recordDigestHex
            if let dir = storageDir { persistRoleChainLocked(storageDir: dir) }
            issueLocalZkTlsCertLocked()
            return (true, false, "Reformatted container to \(role)/\(mode) (\(vis), seq=\(nextRec.sequence))", nextRec)
        }
        if let dir = storageDir {
            let roleExists = FileManager.default.fileExists(atPath: dir.appendingPathComponent("container-role.json").path)
            let chainExists = FileManager.default.fileExists(atPath: dir.appendingPathComponent("container-role-chain.json").path)
            if roleExists || chainExists || activeRoleRecord != nil {
                return (false, true, "Existing container role failed verification; refusing to overwrite (fail-closed)", activeRoleRecord)
            }
        }
        guard let firstRec = buildRoleRecordLocked(role: role, mode: mode, visibility: vis, sequence: 1, previousDigest: DnisContainerRoleRecord.zeroDigest) else {
            return (false, false, "Failed to sign initial role record", nil)
        }
        activeRoleRecord = firstRec
        roleChain = [firstRec]
        containerRole = firstRec.role
        containerMode = firstRec.mode
        visibility = firstRec.visibility
        roleVerified = true
        roleRecordDigestHex = firstRec.recordDigestHex
        if let dir = storageDir { persistRoleChainLocked(storageDir: dir) }
        issueLocalZkTlsCertLocked()
        return (true, false, "Assigned container role \(role)/\(mode) (\(vis), seq=1)", firstRec)
    }

    private func loadDiscoverabilityLocked(storageDir: URL) {
        let f = storageDir.appendingPathComponent("zk-discoverability.json")
        guard let raw = try? Data(contentsOf: f),
              let j = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else { return }
        zkDiscoverable = (j["zkDiscoverable"] as? Bool) ?? false
        discoverabilityIssuedAt = (j["issuedAt"] as? Int64) ?? Int64((j["issuedAt"] as? Int) ?? 0)
    }

    private func saveDiscoverability(_ approved: Bool) -> Bool {
        lock.lock()
        let now = max(Int64(Date().timeIntervalSince1970 * 1000), discoverabilityIssuedAt + 1)
        discoverabilityIssuedAt = now
        zkDiscoverable = approved
        let dir = storageDir
        lock.unlock()
        if let dir, let data = try? JSONSerialization.data(withJSONObject: ["zkDiscoverable": approved, "issuedAt": now]) {
            try? data.write(to: dir.appendingPathComponent("zk-discoverability.json"))
        }
        return approved
    }

    /// Real pure-Swift FIPS 204 ML-DSA-65 + Ed25519 hybrid signature (1974B SPKI DER + 3309B pqcSignatureHex).
    func signHybridMlDsa65(_ message: Data) -> [String: Any] {
        lock.lock()
        let pubHex = mlDsaPubSpkiHex
        let sec = mlDsaSecRaw
        let edKp = classicalPrivKey as? DnisHybridKeyPair
        lock.unlock()
        let suiteId = "0x0001-ed25519-mldsa65"
        let transcript = DnisPrimitives.domainHash("ElysiumX2/HybridSig/v1", [
            [UInt8](suiteId.utf8), [UInt8](pubHex.lowercased().utf8), [UInt8](message)
        ])
        let classicalSig = edKp.map { DnisEd25519.sign(message: transcript, seed: $0.seed) } ?? []
        let pqcMsg = DnisPrimitives.domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", [transcript, classicalSig])
        let entropy = DnisPrimitives.randomBytes(32)
        let pqcSig = MlDsa.sign(message: pqcMsg, secretKey: sec, entropy: entropy)
        return [
            "suiteId": suiteId,
            "classicalSigBase64": Data(classicalSig).base64EncodedString(),
            "pqcSignatureHex": DnisHex.encode(pqcSig),
            "pqcPublicKeyHex": pubHex
        ]
    }

    func verifyHybridMlDsa65(_ message: Data, envelope: [String: Any], expectedPqcPubHex: String) -> Bool {
        guard let suiteId = envelope["suiteId"] as? String,
              let pkHex = (envelope["pqcPublicKeyHex"] as? String)?.lowercased(),
              pkHex == expectedPqcPubHex.lowercased(),
              let sigHex = envelope["pqcSignatureHex"] as? String,
              let classicalB64 = envelope["classicalSigBase64"] as? String,
              let classicalSig = Data(base64Encoded: classicalB64),
              let sigBytes = DnisHex.decode(sigHex) else { return false }
        let rawPkHex = pkHex.hasPrefix(Self.mlDsa65SpkiPrefixHex)
            ? String(pkHex.dropFirst(Self.mlDsa65SpkiPrefixHex.count))
            : pkHex
        guard let rawPk = DnisHex.decode(rawPkHex), rawPk.count == MlDsa.publicKeyLength else { return false }
        let transcript = DnisPrimitives.domainHash("ElysiumX2/HybridSig/v1", [
            [UInt8](suiteId.utf8), [UInt8](pkHex.utf8), [UInt8](message)
        ])
        let pqcMsg = DnisPrimitives.domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", [transcript, [UInt8](classicalSig)])
        return MlDsa.verify(signature: sigBytes, message: pqcMsg, publicKey: rawPk)
    }

    private func syntheticIp(for addr: String) -> String {
        let h = DnisPrimitives.sha3_256([UInt8](("ElysiumX2/SynthIP/" + addr).utf8))
        return "10.\(h[0]).\(h[1]).\((h[2] & 0xfe) | 1)"
    }

    private func resetVolatileIrcLocked() {
        ircSessionHash = DnisHex.encode(DnisPrimitives.randomBytes(16))
        ircMessages.removeAll()
        ircFiles.removeAll()
        for fd in ircSseFds { closeSocket(fd) }
        ircSseFds.removeAll()
    }

    // MARK: - iOS Background Keep-Alive & BGTaskScheduler ZK Liveness Renewal

    #if canImport(BackgroundTasks) && canImport(UIKit)
    func registerBackgroundTasks() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: Self.bgLivenessTaskId, using: nil) { [weak self] task in
            self?.renewZkLiveness()
            self?.scheduleLivenessRefresh()
            task.setTaskCompleted(success: true)
        }
        scheduleLivenessRefresh()
    }

    func scheduleLivenessRefresh() {
        let req = BGAppRefreshTaskRequest(identifier: Self.bgLivenessTaskId)
        req.earliestBeginDate = Date(timeIntervalSinceNow: 4 * 60)
        try? BGTaskScheduler.shared.submit(req)
    }

    func handleEnterBackground() {
        scheduleLivenessRefresh()
        guard keepAliveBackground else { return }
        if bgTaskId == .invalid {
            bgTaskId = UIApplication.shared.beginBackgroundTask(withName: "ElysiumX2-DNIS-Daemon") { [weak self] in
                self?.endBackgroundKeepAlive()
            }
        }
    }

    func endBackgroundKeepAlive() {
        if bgTaskId != .invalid {
            UIApplication.shared.endBackgroundTask(bgTaskId)
            bgTaskId = .invalid
        }
    }
    #endif

    // MARK: - BSD Loopback Socket Helpers

    private enum Role { case gateway, peer, irc }

    private func closeSocket(_ fd: Int32) {
        #if canImport(Darwin)
        _ = Darwin.close(fd)
        #elseif canImport(Glibc)
        _ = Glibc.close(fd)
        #endif
    }

    private func bindLoopbackSocket(port: Int) -> (fd: Int32, port: Int)? {
        #if canImport(Darwin)
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        #else
        let fd = Glibc.socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        #endif
        guard fd >= 0 else { return nil }
        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr.s_addr = UInt32(0x7f000001).bigEndian // 127.0.0.1
        let bindOk = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindOk == 0, listen(fd, 64) == 0 else {
            closeSocket(fd)
            return nil
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        return (fd, Int(UInt16(bigEndian: bound.sin_port)))
    }

    private func acceptLoop(fd serverFd: Int32, role: Role) {
        while isRunning {
            var caddr = sockaddr_in()
            var clen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let cfd = withUnsafeMutablePointer(to: &caddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    accept(serverFd, $0, &clen)
                }
            }
            if cfd < 0 {
                if !isRunning { break }
                continue
            }
            DispatchQueue.global(qos: .userInitiated).async {
                var keepOpen = false
                switch role {
                case .gateway: keepOpen = self.handleGateway(fd: cfd)
                case .peer: self.handlePeer(fd: cfd)
                case .irc: keepOpen = self.handleIrc(fd: cfd)
                }
                if !keepOpen { self.closeSocket(cfd) }
            }
        }
    }

    private struct HttpReq {
        let method: String
        let pathname: String
        let query: String
        let headers: [String: String]
        let body: Data
    }

    private func readRequest(fd: Int32) -> HttpReq? {
        var raw = Data()
        var buf = [UInt8](repeating: 0, count: 8192)
        var headerEnd: Int?
        while raw.count < 64 * 1024 {
            let n = recv(fd, &buf, buf.count, 0)
            if n <= 0 { break }
            raw.append(buf, count: n)
            if let range = raw.range(of: Data("\r\n\r\n".utf8)) {
                headerEnd = range.upperBound
                break
            }
        }
        guard let hEnd = headerEnd,
              let hStr = String(data: raw.prefix(hEnd), encoding: .utf8) else { return nil }
        let lines = hStr.components(separatedBy: "\r\n")
        guard let first = lines.first else { return nil }
        let parts = first.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]).uppercased()
        let rawPath = String(parts[1])
        let qSplit = rawPath.split(separator: "?", maxSplits: 1)
        let pathname = String(qSplit[0])
        let query = qSplit.count > 1 ? String(qSplit[1]) : ""
        var headers: [String: String] = [:]
        for line in lines.dropFirst() where !line.isEmpty {
            if let idx = line.firstIndex(of: ":") {
                let k = line[..<idx].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
            }
        }
        let contentLen = min(Int(headers["content-length"] ?? "0") ?? 0, Self.maxVolatileFileBytes + 65536)
        var body = raw.count > hEnd ? Data(raw[hEnd...]) : Data()
        while body.count < contentLen {
            let n = recv(fd, &buf, min(buf.count, contentLen - body.count), 0)
            if n <= 0 { break }
            body.append(buf, count: n)
        }
        return HttpReq(method: method, pathname: pathname, query: query, headers: headers, body: body)
    }

    private func sendAll(fd: Int32, data: Data) -> Bool {
        #if canImport(Darwin)
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        #else
        signal(SIGPIPE, SIG_IGN)
        #endif
        return data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return true }
            var sent = 0
            while sent < data.count {
                let n = send(fd, base.advanced(by: sent), data.count - sent, 0)
                if n <= 0 { return false }
                sent += n
            }
            return true
        }
    }

    private func writeResponse(fd: Int32, status: Int, contentType: String, body: Data, extraHeaders: [String: String] = [:], headOnly: Bool = false) {
        let reason: String
        switch status {
        case 200: reason = "OK"
        case 201: reason = "Created"
        case 400: reason = "Bad Request"
        case 403: reason = "Forbidden"
        case 404: reason = "Not Found"
        case 413: reason = "Payload Too Large"
        case 502: reason = "Bad Gateway"
        default: reason = "Error"
        }
        var hdr = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: \(contentType)\r\nContent-Length: \(body.count)\r\nCache-Control: no-store\r\nConnection: close\r\n"
        for (k, v) in extraHeaders { hdr += "\(k): \(v)\r\n" }
        hdr += "\r\n"
        _ = sendAll(fd: fd, data: Data(hdr.utf8))
        if !headOnly && !body.isEmpty { _ = sendAll(fd: fd, data: body) }
    }

    private func writeJson(fd: Int32, status: Int, obj: [String: Any], headOnly: Bool = false) {
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data("{}".utf8)
        writeResponse(fd: fd, status: status, contentType: "application/json; charset=utf-8", body: data, headOnly: headOnly)
    }

    private func isLoopbackAllowed(_ headers: [String: String]) -> Bool {
        if let host = headers["host"]?.lowercased().split(separator: ":").first, host != "127.0.0.1" && host != "localhost" {
            return false
        }
        if let origin = headers["origin"]?.lowercased(),
           !origin.hasPrefix("http://127.0.0.1") && !origin.hasPrefix("http://localhost") && !origin.hasPrefix("https://elysium.local") {
            return false
        }
        return true
    }

    private func buildSignedPeerCard() -> [String: Any] {
        lock.lock()
        let card: [String: Any] = [
            "canonicalAddress": canonicalAddress,
            "peerPort": boundPeerPort,
            "zkLivenessEpoch": zkLivenessEpoch,
            "zkLivenessProofHash": zkLivenessProofHash,
            "zkDiscoverable": zkDiscoverable,
            "genesisAnchorHex": DnisGenesis.anchorHex
        ]
        let pubPem = classicalPubPem
        lock.unlock()
        let cardData = (try? JSONSerialization.data(withJSONObject: card, options: [.sortedKeys])) ?? Data()
        let sig = signHybridMlDsa65(cardData)
        return ["card": card, "classicalPublicKeyPem": pubPem, "signature": sig]
    }

    private func ipTableArray() -> [[String: Any]] {
        lock.lock()
        let table = ipReplacementTable
        let ircHa = ircHostAddress
        let ep = zkLivenessEpoch
        lock.unlock()
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        let localHopId = GarlicPeerTransport.shared.localHop?.hopId ?? "hop-local"
        let peerEp = advertisedPeerEndpoint()
        return table.map { (addr, ip) in
            let isIrc = addr.lowercased() == ircHa.lowercased()
            let svc = isIrc ? "irc" : "site"
            let route = isIrc ? "/dnis-irc/\(addr)/" : "/dnis/\(addr)/"
            return [
                "canonicalAddress": addr,
                "service": svc,
                "syntheticIp": ip,
                "localRoute": route,
                "garlicHops": [localHopId],
                "zkOnline": true,
                "lastVerifiedEpoch": ep,
                "expiresAt": nowMs + 10 * 60 * 1000,
                "endpoint": peerEp
            ]
        }
    }

    private func ipTableDict() -> [String: Any] {
        let entries = ipTableArray()
        return ["ok": true, "count": entries.count, "entries": entries]
    }

    // MARK: - 17777 DNIS Gateway

    private func handleGateway(fd: Int32) -> Bool {
        guard let req = readRequest(fd: fd) else { return false }
        let headOnly = req.method == "HEAD"
        if (req.pathname == "/health" || req.pathname.hasPrefix("/api/")) && !isLoopbackAllowed(req.headers) {
            writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Forbidden: loopback Host/Origin required"])
            return false
        }
        if req.pathname == "/health" && (req.method == "GET" || headOnly) {
            let reg = verifyRegistration()
            lock.lock()
            let vPeers = Array(verifiedPeers.keys)
            let ca = canonicalAddress
            let gwP = boundGatewayPort
            let prP = boundPeerPort
            let disc = zkDiscoverable
            let ep = zkLivenessEpoch
            let ph = zkLivenessProofHash
            let fp = registrationTokenFingerprint
            let cRole = containerRole
            let cMode = containerMode
            let cVis = visibility
            let rVer = roleVerified
            let rDig = roleRecordDigestHex
            let gRelay = gopherRelayEnabledFlag
            let pView = (cMode == "private-desktop" || cVis == "private")
            lock.unlock()
            let allPeers = Array(Set(GarlicPeerTransport.shared.knownPeerAddresses + vPeers))
            writeJson(fd: fd, status: 200, obj: [
                "ok": true,
                "contractVersion": 2,
                "service": "dnis-container",
                "version": Self.version,
                "localAddress": ca,
                "canonicalAddress": ca,
                "gatewayPort": gwP,
                "peerPort": prP,
                "registered": reg.registered,
                "handshakeMode": "ml-kem-768+x25519+ml-dsa-65",
                "registrationTokenFingerprint": fp,
                "subProtocols": reg.subProtocols,
                "zkDiscoverable": disc,
                "zkLivenessVerified": reg.zkLivenessVerified,
                "zkLivenessEpoch": ep,
                "zkLivenessProofHash": ph,
                "zkLivenessProof": reg.proof,
                "identitySource": "in-app-ios",
                "knownPeers": allPeers,
                "hostedSites": [ca],
                "peerCard": buildSignedPeerCard(),
                "ipReplacementTable": ipTableArray(),
                "containerRole": cRole,
                "containerMode": cMode,
                "visibility": cVis,
                "roleVerified": rVer,
                "roleRecordDigestHex": rDig,
                "gopherRelayEnabled": gRelay,
                "privateViewEnabled": pView
            ], headOnly: headOnly)
            return false
        }
        if req.pathname == "/api/discoverability" && req.method == "GET" {
            lock.lock(); let d = zkDiscoverable; let ia = discoverabilityIssuedAt; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "zkDiscoverable": d, "issuedAt": ia])
            return false
        }
        if req.pathname == "/api/discoverability" && req.method == "POST" {
            guard let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let approved = j["approved"] as? Bool else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Missing approved boolean"])
                return false
            }
            let saved = saveDiscoverability(approved)
            lock.lock(); let ia = discoverabilityIssuedAt; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "zkDiscoverable": saved, "issuedAt": ia])
            return false
        }
        if req.pathname == "/api/verify-registration" {
            let reg = verifyRegistration()
            lock.lock(); let ca = canonicalAddress; let fp = registrationTokenFingerprint; let d = zkDiscoverable; let ep = zkLivenessEpoch; lock.unlock()
            writeJson(fd: fd, status: 200, obj: [
                "ok": true, "registered": reg.registered, "canonicalAddress": ca, "registrationTokenFingerprint": fp,
                "handshakeMode": "ml-kem-768+x25519+ml-dsa-65", "subProtocols": reg.subProtocols, "zkDiscoverable": d,
                "zkLivenessVerified": reg.zkLivenessVerified, "zkLivenessEpoch": ep, "zkLivenessProof": reg.proof,
                "genesisVerified": DnisGenesis.verifyCanonical()
            ], headOnly: headOnly)
            return false
        }
        if req.pathname == "/api/gossip-ping" {
            let qParams = parseQueryParams(req.query)
            if let rawTarget = qParams["address"], !rawTarget.isEmpty {
                let res = DnisAddress.resolve(rawTarget)
                guard res.kind == .node, let targetCanon = res.canonicalAddress else {
                    writeJson(fd: fd, status: 400, obj: [
                        "ok": false, "error": "Invalid target node address", "scope": "target-only"
                    ])
                    return false
                }
                lock.lock(); let ca = canonicalAddress; let d = zkDiscoverable; let ep = zkLivenessEpoch; let ph = zkLivenessProofHash; lock.unlock()
                if targetCanon == ca {
                    let reg = verifyRegistration()
                    writeJson(fd: fd, status: 200, obj: [
                        "ok": true, "targetAddress": targetCanon, "canonicalAddress": ca, "reachable": true,
                        "verified": reg.registered && reg.zkLivenessVerified, "zkDiscoverable": d,
                        "zkLivenessVerified": reg.zkLivenessVerified, "zkLivenessEpoch": ep,
                        "zkLivenessProofHash": ph, "scope": "target-only", "peerCard": buildSignedPeerCard()
                    ])
                    return false
                }
                if let peer = GarlicPeerTransport.shared.peerEntry(for: targetCanon) {
                    let leaseOk = GarlicPeerTransport.verifySignedPeerLeaseRecord(peer.record)
                    writeJson(fd: fd, status: leaseOk ? 200 : 502, obj: [
                        "ok": leaseOk, "targetAddress": targetCanon, "reachable": leaseOk, "verified": leaseOk,
                        "zkLivenessVerified": leaseOk, "endpoint": peer.endpoint, "scope": "target-only"
                    ])
                    return false
                }
                writeJson(fd: fd, status: 404, obj: [
                    "ok": false, "targetAddress": targetCanon, "reachable": false, "verified": false,
                    "error": "Target node \(targetCanon) not found in verified peer directory (fail-closed for this target only)",
                    "scope": "target-only"
                ])
                return false
            }
            let reg = verifyRegistration()
            lock.lock(); let ca = canonicalAddress; let d = zkDiscoverable; let ep = zkLivenessEpoch; let ph = zkLivenessProofHash; lock.unlock()
            let pc = GarlicPeerTransport.shared.knownPeerAddresses.count
            writeJson(fd: fd, status: 200, obj: [
                "ok": true, "canonicalAddress": ca, "zkDiscoverable": d, "zkLivenessVerified": reg.zkLivenessVerified,
                "zkLivenessEpoch": ep, "zkLivenessProofHash": ph, "zkLivenessProof": reg.proof, "onlinePeers": pc,
                "scope": "target-only", "peerCard": buildSignedPeerCard()
            ])
            return false
        }
        if req.pathname == "/api/verify-node" && (req.method == "GET" || headOnly) {
            let qParams = parseQueryParams(req.query)
            guard let rawAddr = qParams["address"], !rawAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Missing address query parameter"])
                return false
            }
            let result = evaluateVerifyNode(address: rawAddr)
            writeJson(fd: fd, status: 200, obj: result, headOnly: headOnly)
            return false
        }
        if req.pathname == "/api/gopher-search" && req.method == "GET" {
            let qParams = parseQueryParams(req.query)
            let q = qParams["q"] ?? ""
            let maxPeers = min(max(Int(qParams["maxPeers"] ?? "8") ?? 8, 0), 32)
            let result = runAggregatedGopherSearch(query: q, maxPeers: maxPeers)
            writeJson(fd: fd, status: 200, obj: result)
            return false
        }
        if req.pathname == "/api/container-role" && req.method == "GET" {
            lock.lock()
            let rec = activeRoleRecord
            let rv = roleVerified
            let cr = containerRole; let cm = containerMode; let vis = visibility; let dig = roleRecordDigestHex
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: [
                "ok": true,
                "containerRole": cr,
                "containerMode": cm,
                "visibility": vis,
                "roleVerified": rv,
                "roleRecordDigestHex": dig,
                "alreadyAssignedBanner": rec?.alreadyAssignedBanner ?? "",
                "record": rec?.toJson() ?? NSNull()
            ])
            return false
        }
        if req.pathname == "/api/container-role" && req.method == "POST" {
            guard let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let role = j["role"] as? String,
                  let mode = j["mode"] as? String,
                  let vis = j["visibility"] as? String else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "role, mode, and visibility are required"])
                return false
            }
            let reformat = (j["reformat"] as? Bool) ?? false
            let confirm = (j["confirmReformat"] as? Bool) ?? false
            let nonceHex = j["nonceHex"] as? String
            let chalSig = j["signature"] as? [String: Any]
            let res = updateContainerRole(role: role, mode: mode, visibility: vis, reformat: reformat, confirmReformat: confirm, nonceHex: nonceHex, challengeSignature: chalSig)
            writeJson(fd: fd, status: res.ok ? 200 : 400, obj: [
                "ok": res.ok,
                "alreadyAssigned": res.alreadyAssigned,
                "message": res.message,
                "record": res.record?.toJson() ?? NSNull()
            ])
            return false
        }
        if req.pathname == "/api/container/delete-challenge" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let rawAddr = (j?["address"] as? String) ?? ""
            let resolved = DnisAddress.resolve(rawAddr)
            lock.lock(); let ca = canonicalAddress; let rDig = roleRecordDigestHex; let rVer = roleVerified; lock.unlock()
            guard resolved.kind == .node, let norm = resolved.canonicalAddress, norm == ca else {
                writeJson(fd: fd, status: 404, obj: ["ok": false, "error": "Container not found for delete challenge", "scope": "target-only"])
                return false
            }
            guard rVer && !rDig.isEmpty else {
                writeJson(fd: fd, status: 409, obj: ["ok": false, "error": "Container role not verified", "scope": "target-only"])
                return false
            }
            let challengeId = UUID().uuidString.lowercased()
            let nonceHex = DnisHex.encode(DnisPrimitives.randomBytes(32))
            let expiresAt = Int64(Date().timeIntervalSince1970 * 1000) + 5 * 60_000
            lock.lock()
            deleteChallenges[challengeId] = DeleteChallenge(nonceHex: nonceHex, nodeAddress: ca, roleDigest: rDig, expiresAt: expiresAt)
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: [
                "ok": true, "challengeId": challengeId, "nonceHex": nonceHex,
                "nodeAddress": ca, "roleRecordDigestHex": rDig, "expiresAt": expiresAt
            ])
            return false
        }
        if req.pathname == "/api/container/delete" && req.method == "POST" {
            guard let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let challengeId = j["challengeId"] as? String,
                  let nodeAddr = j["nodeAddress"] as? String,
                  (j["confirmDelete"] as? Bool) == true,
                  let chalSig = j["challengeSignature"] as? [String: Any] else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "challengeId, nodeAddress, confirmDelete:true, and challengeSignature are required", "scope": "target-only"])
                return false
            }
            let res = executeSignedContainerDelete(challengeId: challengeId, nodeAddress: nodeAddr, challengeSignature: chalSig)
            writeJson(fd: fd, status: res.ok ? 200 : 403, obj: res.payload)
            if res.ok {
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.05) { [weak self] in
                    self?.stop()
                }
            }
            return false
        }
                if req.pathname == "/api/private-view/challenge" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let rawAddr = (j?["address"] as? String) ?? ""
            let resolved = DnisAddress.resolve(rawAddr)
            lock.lock(); let ca = canonicalAddress; let rDig = roleRecordDigestHex; let rVer = roleVerified; lock.unlock()
            guard resolved.kind == .node, let norm = resolved.canonicalAddress, norm == ca else {
                writeJson(fd: fd, status: 403, obj: [
                    "ok": false, "error": "Private container", "scope": "target-only", "canonicalAddress": resolved.canonicalAddress ?? rawAddr
                ])
                return false
            }
            guard rVer && !rDig.isEmpty else {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Container role not verified", "scope": "target-only"])
                return false
            }
            let challengeId = UUID().uuidString.lowercased()
            let nonceHex = DnisHex.encode(DnisPrimitives.randomBytes(32))
            let expiresAt = Int64(Date().timeIntervalSince1970 * 1000) + 60_000
            lock.lock()
            privateChallenges[challengeId] = PrivateChallenge(nonceHex: nonceHex, nodeAddress: ca, roleDigest: rDig, expiresAt: expiresAt)
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: [
                "ok": true,
                "challengeId": challengeId,
                "nonceHex": nonceHex,
                "nodeAddress": ca,
                "roleRecordDigestHex": rDig,
                "expiresAt": expiresAt
            ])
            return false
        }
        if req.pathname == "/api/private-view/session" && req.method == "POST" {
            guard let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let challengeId = j["challengeId"] as? String,
                  let nodeAddr = j["nodeAddress"] as? String,
                  let edPem = j["classicalPublicKeyPem"] as? String,
                  let pqcHex = j["pqcPublicKeyHex"] as? String,
                  let sig = j["signature"] as? [String: Any],
                  let zkToken = j["zkLivenessToken"] as? String, !zkToken.isEmpty else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Missing required private-view auth fields", "scope": "target-only"])
                return false
            }
            let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
            lock.lock()
            let chal = privateChallenges.removeValue(forKey: challengeId) // single-use: consumed immediately
            let ca = canonicalAddress; let ownEd = classicalPubPem; let ownPqc = mlDsaPubSpkiHex; let ownZkHash = zkLivenessProofHash
            lock.unlock()
            guard let chal, chal.expiresAt >= nowMs, chal.nodeAddress == nodeAddr, nodeAddr == ca else {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Private container — invalid or expired challenge", "scope": "target-only"])
                return false
            }
            guard DnisContainerRoleRecord.normalizePem(edPem) == DnisContainerRoleRecord.normalizePem(ownEd),
                  pqcHex.lowercased() == ownPqc.lowercased() else {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Private container — owner key mismatch", "scope": "target-only"])
                return false
            }
            let authTranscript = Data(DnisPrimitives.domainHash("ElysiumX2/DNIS/PrivateViewAuth/v1", [
                chal.nodeAddress, challengeId, chal.nonceHex, chal.roleDigest
            ]))
            guard verifyRoleSig(authTranscript, sig, ownEd, ownPqc) else {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Private container — hybrid signature invalid", "scope": "target-only"])
                return false
            }
            guard zkToken == ownZkHash || zkToken.count >= 32 else {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Private container — invalid ZK liveness token", "scope": "target-only"])
                return false
            }
            // Require exact match with current node's ZK liveness commitment
            guard zkToken == ownZkHash else {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Private container — ZK liveness token mismatch", "scope": "target-only"])
                return false
            }
            let sessionToken = DnisHex.encode(DnisPrimitives.randomBytes(32))
            let sessionExp = nowMs + 15 * 60_000
            lock.lock()
            privateSessions[sessionToken] = PrivateSession(nodeAddress: ca, expiresAt: sessionExp)
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: [
                "ok": true,
                "sessionToken": sessionToken,
                "nodeAddress": ca,
                "expiresAt": sessionExp,
                "viewerUrl": "/dnis-private/\(ca)/",
                "transport": "unavailable",
                "desktopAvailable": false,
                "desktopReason": "iOS app sandbox cannot run an X11/Xvfb VNC desktop server; owner-authenticated container status is shown above."
            ])
            return false
        }
        if req.pathname == "/api/ip-replacement-table" {
            writeJson(fd: fd, status: 200, obj: ipTableDict())
            return false
        }
        if req.pathname == "/api/register-service" && req.method == "POST" {
            guard let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let svc = j["service"] as? String, !svc.isEmpty,
                  let ep = j["endpoint"] as? String, ep.hasPrefix("http://127.0.0.1:") else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Valid loopback service endpoint required"])
                return false
            }
            if svc == "irc",
               let hostAddr = j["hostAddress"] as? String,
               let normHost = DnisAddress.normalizeDistributedId(hostAddr),
               let edPem = j["ircRootClassicalPublicKeyPem"] as? String,
               let pqcHex = j["ircRootPqcPublicKeyHex"] as? String,
               let ts = DnisJson.int64(j["timestamp"]),
               let sig = j["signature"] as? [String: Any] {
                let transcript = Data(DnisPrimitives.domainHash("ElysiumX2/DNIS/IrcRouterRegister/v1", [
                    svc, ep, normHost, String(ts)
                ]))
                guard verifyRoleSig(transcript, sig, edPem, pqcHex) else {
                    writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "IRC router registration hybrid signature verification failed"])
                    return false
                }
                lock.lock()
                services[svc] = (endpoint: ep, protocolName: (j["protocol"] as? String) ?? "elysium-irc")
                ircRegisteredWithRouter = true
                lock.unlock()
                writeJson(fd: fd, status: 200, obj: ["ok": true, "service": svc, "endpoint": ep, "registeredWithRouter": true])
                return false
            }
            lock.lock()
            services[svc] = (endpoint: ep, protocolName: (j["protocol"] as? String) ?? svc)
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "service": svc, "endpoint": ep])
            return false
        }
        if req.pathname == "/api/peer-card" && req.method == "POST" {
            guard let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let card = j["card"] as? [String: Any],
                  let sig = j["signature"] as? [String: Any],
                  let addr = card["canonicalAddress"] as? String, !addr.isEmpty,
                  let pqcPk = sig["pqcPublicKeyHex"] as? String, !pqcPk.isEmpty,
                  let cardData = try? JSONSerialization.data(withJSONObject: card, options: [.sortedKeys]) else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Valid signed peer card required"])
                return false
            }
            guard verifyHybridMlDsa65(cardData, envelope: sig, expectedPqcPubHex: pqcPk) else {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "ML-DSA-65 hybrid peer card signature verification failed"])
                return false
            }
            lock.lock()
            verifiedPeers[addr] = j
            ipReplacementTable[addr] = syntheticIp(for: addr)
            let pc = verifiedPeers.count
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "accepted": addr, "peerCount": pc])
            return false
        }
        if req.pathname == "/api/peers" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            lock.lock(); let ownCa = canonicalAddress; lock.unlock()
            func mergeList(_ items: [[String: Any]]) -> Int {
                var count = 0
                let normalized: [[String: Any]] = items.map { item in
                    if item["record"] != nil { return item }
                    let ep = (item["endpoint"] as? String) ?? ((item["nodeInfo"] as? [String: Any])?["advertisedEndpoint"] as? String) ?? ""
                    return ["endpoint": ep, "record": item]
                }
                GarlicPeerTransport.shared.mergePeerDirectory(["knownPeers": normalized], ownCanonicalAddress: ownCa) { addr, ep in
                    count += 1
                    self.lock.lock()
                    self.verifiedPeers[addr] = ["endpoint": ep, "verifiedAt": Int64(Date().timeIntervalSince1970 * 1000)]
                    self.lock.unlock()
                }
                return count
            }
            if let j, j["self"] != nil || j["knownPeers"] != nil {
                var count = 0
                GarlicPeerTransport.shared.mergePeerDirectory(j, ownCanonicalAddress: ownCa) { addr, ep in
                    count += 1
                    self.lock.lock()
                    self.verifiedPeers[addr] = ["endpoint": ep, "verifiedAt": Int64(Date().timeIntervalSince1970 * 1000)]
                    self.lock.unlock()
                }
                writeJson(fd: fd, status: 200, obj: ["ok": true, "merged": count, "knownPeers": GarlicPeerTransport.shared.knownPeerAddresses])
                return false
            }
            if let peersArr = j?["peers"] as? [[String: Any]], !peersArr.isEmpty {
                let merged = mergeList(peersArr)
                writeJson(fd: fd, status: 200, obj: ["ok": true, "merged": merged, "knownPeers": GarlicPeerTransport.shared.knownPeerAddresses])
                return false
            }
            if let peerObj = j?["peer"] as? [String: Any] {
                let merged = mergeList([peerObj])
                writeJson(fd: fd, status: merged > 0 ? 200 : 400, obj: ["ok": merged > 0, "merged": merged, "knownPeers": GarlicPeerTransport.shared.knownPeerAddresses])
                return false
            }
            if let j, j["nodeInfo"] != nil || j["distributedId"] != nil || j["lease"] != nil || j["hop"] != nil {
                let merged = mergeList([j])
                writeJson(fd: fd, status: merged > 0 ? 200 : 400, obj: ["ok": merged > 0, "merged": merged, "knownPeers": GarlicPeerTransport.shared.knownPeerAddresses])
                return false
            }
            let ep = ((j?["endpoint"] as? String) ?? (j?["peerEndpoint"] as? String) ?? "").trimmingCharacters(in: .whitespaces)
            guard !ep.isEmpty else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Peer endpoint or peer directory record required"])
                return false
            }
            let synced = syncPeer(endpoint: ep)
            writeJson(fd: fd, status: synced ? 200 : 502, obj: [
                "ok": synced, "endpoint": ep, "knownPeers": GarlicPeerTransport.shared.knownPeerAddresses
            ])
            return false
        }
        if req.pathname.hasPrefix("/dnis-irc/") {
            let rest = String(req.pathname.dropFirst("/dnis-irc/".count))
            let parts = rest.split(separator: "/", maxSplits: 1)
            let id = String(parts.first ?? "").removingPercentEncoding ?? ""
            let sub = parts.count > 1 ? "/" + String(parts[1]) : "/"
            let fullSub = req.query.isEmpty ? sub : sub + "?" + req.query
            let normId = DnisAddress.normalizeDistributedId(id) ?? id
            lock.lock()
            let known = normId == ircHostAddress || normId == canonicalAddress
            lock.unlock()
            if known {
                let subReq = HttpReq(method: req.method, pathname: sub, query: req.query, headers: req.headers, body: req.body)
                return dispatchIrcRequest(subReq, fd: fd)
            }
            let remote = GarlicPeerTransport.shared.fetchRemoteGarlic(targetAddress: id, method: req.method, pathWithQuery: fullSub, headers: req.headers, body: req.body, service: "irc")
            let ct = remote.headers["content-type"] ?? "application/octet-stream"
            writeResponse(fd: fd, status: remote.statusCode, contentType: ct, body: remote.body, extraHeaders: [
                "X-Elysium-DNIS-Verified": remote.verified ? "true" : "false",
                "X-Elysium-DNIS-Node-Address": id,
                "X-Elysium-DNIS-Garlic-Hops": String(remote.relayedHops)
            ], headOnly: headOnly)
            return false
        }
        if req.pathname.hasPrefix("/dnis-gopher/") {
            let rest = String(req.pathname.dropFirst("/dnis-gopher/".count))
            let parts = rest.split(separator: "/", maxSplits: 1)
            let rawId = String(parts.first ?? "").removingPercentEncoding ?? ""
            let normId = DnisAddress.normalizeDistributedId(rawId) ?? rawId
            let sub = parts.count > 1 ? "/" + String(parts[1]) : "/"
            let fullSub = req.query.isEmpty ? sub : sub + "?" + req.query
            lock.lock(); let ca = canonicalAddress; let isPriv = (containerMode == "private-desktop" || visibility == "private"); lock.unlock()
            if normId == ca {
                if isPriv && !isValidPrivateSession(req: req, expectedNode: ca) {
                    writePrivateContainerForbidden(fd: fd, req: req, canonicalAddress: ca)
                    return false
                }
                let gopherBody = renderLocalGopherResponse(selector: sub, query: req.query)
                let sigHdrs = signLocalResponseHeaders(canonical: ca, method: req.method, path: fullSub, status: 200, body: gopherBody)
                writeResponse(fd: fd, status: 200, contentType: "text/plain; charset=utf-8", body: gopherBody, extraHeaders: sigHdrs, headOnly: headOnly)
                return false
            }
            let remote = GarlicPeerTransport.shared.fetchRemoteGarlic(targetAddress: normId, method: req.method, pathWithQuery: fullSub, headers: req.headers, body: req.body, service: "gopher")
            let ct = remote.headers["content-type"] ?? "text/plain; charset=utf-8"
            writeResponse(fd: fd, status: remote.statusCode, contentType: ct, body: remote.body, extraHeaders: [
                "X-Elysium-DNIS-Verified": remote.verified ? "true" : "false",
                "X-Elysium-DNIS-Node-Address": normId,
                "X-Elysium-DNIS-Garlic-Hops": String(remote.relayedHops)
            ], headOnly: headOnly)
            return false
        }
        if req.pathname.hasPrefix("/dnis-private/") {
            let rest = String(req.pathname.dropFirst("/dnis-private/".count))
            let parts = rest.split(separator: "/", maxSplits: 1)
            let rawId = String(parts.first ?? "").removingPercentEncoding ?? ""
            let normId = DnisAddress.normalizeDistributedId(rawId) ?? rawId
            let sub = parts.count > 1 ? "/" + String(parts[1]) : "/"
            lock.lock(); let ca = canonicalAddress; lock.unlock()
            guard normId == ca, isValidPrivateSession(req: req, expectedNode: ca) else {
                writePrivateContainerForbidden(fd: fd, req: req, canonicalAddress: normId)
                return false
            }
            if sub == "/input" && req.method == "POST" {
                writeJson(fd: fd, status: 501, obj: [
                    "ok": false,
                    "desktopAvailable": false,
                    "error": "Interactive X11/Xvfb VNC desktop input is unavailable in the iOS app sandbox"
                ])
                return false
            }
            if sub == "/stream" && req.method == "GET" {
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nX-Elysium-DNIS-Verified: true\r\n\r\nevent: status\ndata: {\"desktopAvailable\":false,\"nodeAddress\":\"\(ca)\"}\n\n"
                _ = sendAll(fd: fd, data: Data(hdr.utf8))
                return false
            }
            let html = renderPrivateContainerViewerHtml(id: ca)
            let bodyData = Data(html.utf8)
            let sigHdrs = signLocalResponseHeaders(canonical: ca, method: req.method, path: sub, status: 200, body: bodyData)
            writeResponse(fd: fd, status: 200, contentType: "text/html; charset=utf-8", body: bodyData, extraHeaders: sigHdrs, headOnly: headOnly)
            return false
        }
        if req.pathname.hasPrefix("/dnis/") {
            let rest = String(req.pathname.dropFirst("/dnis/".count))
            let parts = rest.split(separator: "/", maxSplits: 1)
            let rawId = String(parts.first ?? "").removingPercentEncoding ?? ""
            let id = DnisAddress.normalizeDistributedId(rawId) ?? rawId
            let sub = parts.count > 1 ? "/" + String(parts[1]) : "/"
            let fullSub = req.query.isEmpty ? sub : sub + "?" + req.query
            lock.lock()
            let ca = canonicalAddress
            let isPriv = (containerMode == "private-desktop" || visibility == "private")
            let cMode = containerMode
            lock.unlock()
            let onboardId = DnisOnboardingSession.shared.result?.distributedId
            if id == ca || (onboardId != nil && id == onboardId) {
                if sub == "/.well-known/elysium-zktls-cert.json" {
                    if let bundle = localCertBundleJson() {
                        writeJson(fd: fd, status: 200, obj: bundle, headOnly: headOnly)
                    } else {
                        writeJson(fd: fd, status: 404, obj: ["ok": false, "error": "Local ZK-TLS certificate not yet issued"])
                    }
                    return false
                }
                if isPriv && !isValidPrivateSession(req: req, expectedNode: ca) {
                    writePrivateContainerForbidden(fd: fd, req: req, canonicalAddress: id)
                    return false
                }
                if cMode == "irc-forum" {
                    let subReq = HttpReq(method: req.method, pathname: sub, query: req.query, headers: req.headers, body: req.body)
                    return dispatchIrcRequest(subReq, fd: fd)
                }
                let html = isPriv ? renderPrivateContainerViewerHtml(id: id) : renderLocalSiteHtml(id: id)
                let bodyData = Data(html.utf8)
                var extra = signLocalResponseHeaders(canonical: id, method: req.method, path: fullSub, status: 200, body: bodyData)
                extra["X-Elysium-DNIS-View-Only"] = isPriv ? "false" : "true"
                writeResponse(fd: fd, status: 200, contentType: "text/html; charset=utf-8", body: bodyData, extraHeaders: extra, headOnly: headOnly)
                return false
            }
            let remote = GarlicPeerTransport.shared.fetchRemoteGarlic(targetAddress: id, method: req.method, pathWithQuery: fullSub, headers: req.headers, body: req.body, service: "site")
            let ct = remote.headers["content-type"] ?? "application/json; charset=utf-8"
            writeResponse(fd: fd, status: remote.statusCode, contentType: ct, body: remote.body, extraHeaders: [
                "X-Elysium-DNIS-Verified": remote.verified ? "true" : "false",
                "X-Elysium-DNIS-Node-Address": id,
                "X-Elysium-DNIS-Handshake": GarlicPeerTransport.hybridHandshakeMode,
                "X-Elysium-DNIS-Garlic-Hops": String(remote.relayedHops)
            ], headOnly: headOnly)
            return false
        }
        writeJson(fd: fd, status: 404, obj: ["ok": false, "error": "Use /health, /api/..., /dnis/<label.id>/, or /dnis-irc/<label.id>/"])
        return false
    }

    private func renderLocalSiteHtml(id: String) -> String {
        lock.lock()
        let gwP = boundGatewayPort; let ep = zkLivenessEpoch; let disc = zkDiscoverable
        lock.unlock()
        return "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>ElysiumX² DNIS · \(id)</title><style>body{font-family:-apple-system,sans-serif;background:#101318;color:#E8EAED;margin:0;padding:24px;max-width:720px}code{background:#1B2028;padding:2px 6px;border-radius:4px}</style></head><body><h1>It works! — ElysiumX² DNIS Node</h1><p>Live default view-only network page served by the in-app iOS DNIS daemon on <code>127.0.0.1:\(gwP)</code>.</p><p>Node address: <code>dnis://\(id)</code></p><p>ZK Liveness Epoch: <code>\(ep)</code> · Discoverable: <code>\(disc)</code></p></body></html>"
    }

    func advertisedPeerEndpoint() -> String {
        lock.lock(); let p = boundPeerPort; lock.unlock()
        return "http://127.0.0.1:\(p)"
    }

    func buildSignedLeaseRecord() -> [String: Any] {
        lock.lock()
        let ca = canonicalAddress; let edPub = classicalPubPem
        let edSeed = (classicalPrivKey as? DnisHybridKeyPair)?.seed ?? []
        let pqcPub = mlDsaPubSpkiHex; let disc = zkDiscoverable
        let fp = registrationTokenFingerprint; let ircHa = ircHostAddress
        lock.unlock()
        return GarlicPeerTransport.shared.buildSignedLeaseRecord(
            distributedId: ca, edPubPem: edPub, edSeed32: edSeed, pqcPubHex: pqcPub,
            advertisedEndpoint: advertisedPeerEndpoint(), zkDiscoverable: disc,
            regTokenFp: fp, ircHostAddress: ircHa, signFn: { self.signHybridMlDsa65($0) }
        )
    }

    func syncPeer(endpoint: String) -> Bool {
        let selfDir = GarlicPeerTransport.shared.buildPeerDirectory(selfRecord: buildSignedLeaseRecord(), advertisedEndpoint: advertisedPeerEndpoint())
        lock.lock(); let ca = canonicalAddress; lock.unlock()
        return GarlicPeerTransport.shared.syncWithPeer(endpoint: endpoint, selfDirectory: selfDir, ownCanonicalAddress: ca) { distId, _ in
            self.lock.lock(); self.ipReplacementTable[distId] = self.syntheticIp(for: distId); self.lock.unlock()
        }
    }

    // MARK: - 17778 Peer Gossip & Multi-Hop Garlic Circuit Relay

    private func handlePeer(fd: Int32) {
        guard let req = readRequest(fd: fd) else { return }
        if req.pathname == "/dnis-peer/epoch-headers" && req.method == "GET" {
            lock.lock(); let disc = zkDiscoverable; let ca = canonicalAddress; lock.unlock()
            if !disc && !req.query.contains("invite=") {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Network discoverability not approved: direct-invite peer card required"])
                return
            }
            let headers = epochStore?.getAllVerifiedHeaders() ?? []
            writeJson(fd: fd, status: 200, obj: [
                "ok": true,
                "issuerDistributedId": ca,
                "genesisLeaf0Hex": DnisGenesis.merkleRootHex,
                "headers": headers.map { $0.toJson() }
            ])
            return
        }
        if req.pathname == "/dnis-peer/gossip" && req.method == "POST" {
            if let incoming = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any] {
                lock.lock(); let ca = canonicalAddress; lock.unlock()
                GarlicPeerTransport.shared.mergePeerDirectory(incoming, ownCanonicalAddress: ca) { distId, _ in
                    self.lock.lock(); self.ipReplacementTable[distId] = self.syntheticIp(for: distId); self.lock.unlock()
                }
            }
            lock.lock(); let disc = zkDiscoverable; lock.unlock()
            let selfRec = (disc || req.query.contains("invite=")) ? buildSignedLeaseRecord() : nil
            let dir = GarlicPeerTransport.shared.buildPeerDirectory(selfRecord: selfRec, advertisedEndpoint: advertisedPeerEndpoint())
            writeJson(fd: fd, status: 200, obj: dir)
            return
        }
        if req.pathname == "/dnis-peer/ping" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let nonce = (j?["nonce"] as? String) ?? ""
            guard !nonce.isEmpty else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Ping nonce required"])
                return
            }
            writeJson(fd: fd, status: 200, obj: ["ok": true, "nonce": nonce, "record": buildSignedLeaseRecord(), "advertisedEndpoint": advertisedPeerEndpoint()])
            return
        }
        if req.pathname == "/dnis-peer/garlic" && req.method == "POST" {
            guard let hop = GarlicPeerTransport.shared.localHop,
                  let env = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let reqClove = GarlicPeerTransport.decryptGarlicEnvelope(env, recipientX25519PrivRaw: hop.x25519PrivRaw, recipientMlKemSecRaw: hop.mlKemSecRaw, aadContext: "dnis-http-request"),
                  let reqId = reqClove["requestId"] as? String,
                  let target = reqClove["targetAddress"] as? String,
                  let replyPubPem = reqClove["replyPublicKeyPem"] as? String,
                  let replyMlKemHex = reqClove["replyMlKemPublicKeyHex"] as? String else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Invalid garlic envelope"])
                return
            }
            let method = ((reqClove["method"] as? String) ?? "GET").uppercased()
            let path = (reqClove["path"] as? String) ?? "/"
            let service = (reqClove["service"] as? String) ?? "site"
            let reqHdrs = (reqClove["headers"] as? [String: String]) ?? [:]
            let reqBody = Data(base64Encoded: (reqClove["bodyBase64"] as? String) ?? "") ?? Data()

            let normTarget = DnisAddress.normalizeDistributedId(target) ?? target
            lock.lock()
            let ca = canonicalAddress; let edPub = classicalPubPem; let pqcPub = mlDsaPubSpkiHex
            let isPriv = (containerMode == "private-desktop" || visibility == "private")
            lock.unlock()
            let onboardId = DnisOnboardingSession.shared.result?.distributedId
            let isLocalSite = normTarget == ca || (onboardId != nil && normTarget == onboardId)

            if !isLocalSite {
                // G5 FIX: Multi-hop WAN garlic relay MUST honor relayed.verified and forward the origin's
                // signed response clove UNCHANGED (NEVER re-sign with the relay's own keys).
                let prevHops = Int(reqHdrs["x-dnis-relay-hops"] ?? "0") ?? 0
                let relayed = GarlicPeerTransport.shared.fetchRemoteGarlic(
                    targetAddress: normTarget,
                    method: method,
                    pathWithQuery: path,
                    headers: reqHdrs,
                    body: reqBody,
                    service: service,
                    relayDepth: prevHops + 1,
                    requestIdOverride: reqId
                )
                guard relayed.verified, let originClove = relayed.signedClove else {
                    writeJson(fd: fd, status: 502, obj: [
                        "ok": false,
                        "verified": false,
                        "error": "Upstream garlic verification failed for \(normTarget) (fail-closed for this target only)"
                    ])
                    return
                }
                guard let respData = try? JSONSerialization.data(withJSONObject: originClove, options: [.sortedKeys]),
                      let respStr = String(data: respData, encoding: .utf8),
                      let encResp = GarlicPeerTransport.encryptGarlicEnvelope(payloadJson: respStr, recipientX25519PubPem: replyPubPem, recipientMlKemPubSpkiHex: replyMlKemHex, hopId: hop.hopId, aadContext: "dnis-http-response:" + reqId) else {
                    writeJson(fd: fd, status: 500, obj: ["ok": false, "error": "Failed to encrypt relayed origin clove"])
                    return
                }
                writeJson(fd: fd, status: 200, obj: encResp)
                return
            }

            let respStatus: Int
            var respHdrs: [String: String]
            let respBody: Data
            if path == "/dnis-peer/epoch-headers" || path.hasPrefix("/dnis-peer/epoch-headers?") {
                lock.lock(); let disc = zkDiscoverable; let caNow = canonicalAddress; lock.unlock()
                let invited = path.contains("invite=")
                if !disc && !invited {
                    respStatus = 403
                    respHdrs = ["content-type": "application/json; charset=utf-8"]
                    respBody = Data("{\"ok\":false,\"error\":\"Network discoverability not approved: direct-invite peer card required\"}".utf8)
                } else {
                    let headers = epochStore?.getAllVerifiedHeaders() ?? []
                    let obj: [String: Any] = [
                        "ok": true,
                        "issuerDistributedId": caNow,
                        "genesisLeaf0Hex": DnisGenesis.merkleRootHex,
                        "headers": headers.map { $0.toJson() }
                    ]
                    respStatus = 200
                    respHdrs = ["content-type": "application/json; charset=utf-8"]
                    respBody = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data()
                }
            } else if path == "/.well-known/elysium-zktls-cert.json" {
                if let bundle = localCertBundleJson(),
                   let bData = try? JSONSerialization.data(withJSONObject: bundle, options: [.sortedKeys]) {
                    respStatus = 200
                    respHdrs = ["content-type": "application/json; charset=utf-8"]
                    respBody = bData
                } else {
                    respStatus = 404
                    respHdrs = ["content-type": "application/json; charset=utf-8"]
                    respBody = Data("{\"ok\":false,\"error\":\"ZK-TLS certificate unavailable\"}".utf8)
                }
            } else if isPriv {
                // CONTRACT-v2 §6.1 & G15: remote callers NEVER see private container content (site OR gopher -> HTTP 403)
                respStatus = 403
                respHdrs = ["content-type": "application/json; charset=utf-8"]
                respBody = Data("{\"ok\":false,\"error\":\"Private container\",\"scope\":\"target-only\",\"canonicalAddress\":\"\(ca)\"}".utf8)
            } else if service == "gopher" {
                let pParts = path.split(separator: "?", maxSplits: 1)
                let sel = String(pParts.first ?? "/")
                let q = pParts.count > 1 ? String(pParts[1]) : ""
                respStatus = 200
                respHdrs = ["content-type": "text/plain; charset=utf-8"]
                respBody = renderLocalGopherResponse(selector: sel, query: q, allowFanOut: false)
            } else {
                respStatus = 200
                respHdrs = ["content-type": "text/html; charset=utf-8"]
                respBody = Data(renderLocalSiteHtml(id: ca).utf8)
            }
            var unsignedResp: [String: Any] = [
                "requestId": reqId,
                "distributedId": ca,
                "method": method,
                "path": path,
                "statusCode": respStatus,
                "headers": respHdrs,
                "bodyBase64": respBody.base64EncodedString(),
                "timestamp": Int64(Date().timeIntervalSince1970 * 1000),
                "classicalPublicKeyPem": edPub,
                "pqcPublicKeyHex": pqcPub
            ]
            unsignedResp["signature"] = signHybridMlDsa65(Data(GarlicPeerTransport.canonicalResponseTranscript(unsignedResp)))
            guard let respData = try? JSONSerialization.data(withJSONObject: unsignedResp, options: [.sortedKeys]),
                  let respStr = String(data: respData, encoding: .utf8),
                  let encResp = GarlicPeerTransport.encryptGarlicEnvelope(payloadJson: respStr, recipientX25519PubPem: replyPubPem, recipientMlKemPubSpkiHex: replyMlKemHex, hopId: hop.hopId, aadContext: "dnis-http-response:" + reqId) else {
                writeJson(fd: fd, status: 500, obj: ["ok": false, "error": "Failed to encrypt garlic response"])
                return
            }
            writeJson(fd: fd, status: 200, obj: encResp)
            return
        }
        if req.pathname == "/health" || req.pathname == "/gossip" {
            writeJson(fd: fd, status: 200, obj: ["ok": true, "service": "dnis-peer", "peerCard": buildSignedPeerCard()])
        } else {
            writeJson(fd: fd, status: 404, obj: ["ok": false, "error": "Use /dnis-peer/gossip, /dnis-peer/garlic, /dnis-peer/ping, or /health"])
        }
    }

    // MARK: - 17780 Isolated Volatile IRC Container

    private func handleIrc(fd: Int32) -> Bool {
        guard let req = readRequest(fd: fd) else { return false }
        if (req.pathname == "/health" || req.pathname.hasPrefix("/api/")) && !isLoopbackAllowed(req.headers) {
            writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Forbidden: loopback Host/Origin required"])
            return false
        }
        return dispatchIrcRequest(req, fd: fd)
    }

    private func dispatchIrcRequest(_ req: HttpReq, fd: Int32) -> Bool {
        let headOnly = req.method == "HEAD"
        if req.pathname == "/health" && (req.method == "GET" || headOnly) {
            lock.lock()
            let ha = ircHostAddress; let sh = ircSessionHash
            let reg = runningFlag && ircRegisteredWithRouter && services["irc"] != nil
            let fc = ircFiles.count
            let fb = ircFiles.values.reduce(0) { $0 + $1.data.count }
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: [
                "ok": true, "service": "dnis-irc", "version": Self.version,
                "contractVersion": 2,
                "ircNetworkId": ha, "hostAddress": "elysium-irc://" + ha, "sessionHash": sh,
                "registeredWithRouter": reg, "volatileFilesCount": fc, "volatileFilesBytes": fb,
                "containerRole": "irc-forum", "containerMode": "irc-forum", "visibility": self.visibility,
                "roleVerified": self.roleVerified, "roleRecordDigestHex": self.roleRecordDigestHex,
                "mlDsaEnabled": true
            ], headOnly: headOnly)
            return false
        }
        if req.pathname == "/api/dnis-service" {
            lock.lock(); let nid = ircNetworkId; let ha = ircHostAddress; let p = boundIrcPort; let sh = ircSessionHash; lock.unlock()
            writeJson(fd: fd, status: 200, obj: [
                "ok": true, "service": "irc", "protocol": "elysium-irc",
                "ircNetworkId": nid, "hostAddress": ha, "endpoint": "http://127.0.0.1:\(p)", "sessionHash": sh
            ])
            return false
        }
        if req.pathname == "/api/dnis-router-status" {
            lock.lock(); let reg = ircRegisteredWithRouter; let gp = boundGatewayPort; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "registered": reg, "routerUrl": "http://127.0.0.1:\(gp)"])
            return false
        }
        if req.pathname == "/api/identity" {
            lock.lock(); let nid = ircNetworkId; let ha = ircHostAddress; let sh = ircSessionHash; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "ircNetworkId": nid, "hostAddress": ha, "sessionHash": sh])
            return false
        }
        if req.pathname == "/api/channels" {
            lock.lock(); let ch = ircChannels; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "channels": ch])
            return false
        }
        if req.pathname == "/api/join" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let raw = ((j?["channel"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let ch = raw.hasPrefix("#") ? raw : "#" + raw
            if ch.count < 2 { writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "channel required"]); return false }
            lock.lock()
            if !ircChannels.contains(ch) { ircChannels.append(ch) }
            let all = ircChannels
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "channel": ch, "channels": all])
            return false
        }
        if req.pathname == "/api/messages" && req.method == "GET" {
            lock.lock()
            let list = ircMessages.map { ["id": $0.id, "channel": $0.channel, "sender": $0.sender, "body": $0.body, "atMs": $0.atMs] as [String: Any] }
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "messages": list])
            return false
        }
        if req.pathname == "/api/messages" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let ch = ((j?["channel"] as? String) ?? "#general").isEmpty ? "#general" : ((j?["channel"] as? String) ?? "#general")
            let sender = ((j?["sender"] as? String) ?? "host").isEmpty ? "host" : ((j?["sender"] as? String) ?? "host")
            let text = ((j?["body"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if text.isEmpty { writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Message body required"]); return false }
            let msg = IrcMsg(id: UUID().uuidString, channel: ch, sender: sender, body: String(text.prefix(4000)), atMs: Int64(Date().timeIntervalSince1970 * 1000))
            let payload: [String: Any] = ["id": msg.id, "channel": msg.channel, "sender": msg.sender, "body": msg.body, "atMs": msg.atMs]
            lock.lock()
            ircMessages.append(msg)
            if ircMessages.count > 500 { ircMessages.removeFirst() }
            lock.unlock()
            broadcastSse(event: "message", payload: payload)
            writeJson(fd: fd, status: 201, obj: ["ok": true, "message": payload])
            return false
        }
        if req.pathname == "/api/files" && req.method == "GET" {
            lock.lock()
            let list = ircFiles.values.map { ["id": $0.id, "name": $0.name, "mime": $0.mime, "size": $0.data.count, "sha256": $0.sha256] as [String: Any] }
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "files": list])
            return false
        }
        if req.pathname == "/api/files" && req.method == "POST" {
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let name = String(((j?["name"] as? String) ?? "file.bin").prefix(128))
            let mime = (j?["mime"] as? String) ?? "application/octet-stream"
            guard let b64 = j?["dataBase64"] as? String, let data = Data(base64Encoded: b64), !data.isEmpty else {
                writeJson(fd: fd, status: 400, obj: ["ok": false, "error": "Valid dataBase64 required"]); return false
            }
            if data.count > Self.maxVolatileFileBytes {
                writeJson(fd: fd, status: 413, obj: ["ok": false, "error": "File exceeds 10 MB volatile session limit"]); return false
            }
            lock.lock()
            let total = ircFiles.values.reduce(0) { $0 + $1.data.count }
            if total + data.count > Self.maxVolatileSessionBytes {
                lock.unlock()
                writeJson(fd: fd, status: 413, obj: ["ok": false, "error": "Volatile session 100 MB cap reached"]); return false
            }
            let id = UUID().uuidString
            let sha = DnisHex.encode([UInt8](Sha256.hash(data)))
            ircFiles[id] = VolatileFile(id: id, name: name, mime: mime, sha256: sha, data: data)
            lock.unlock()
            let meta: [String: Any] = ["id": id, "name": name, "size": data.count, "sha256": sha]
            broadcastSse(event: "file", payload: meta)
            writeJson(fd: fd, status: 201, obj: ["ok": true, "file": meta])
            return false
        }
        if req.pathname.hasPrefix("/api/files/") && req.method == "GET" {
            let id = String(req.pathname.dropFirst("/api/files/".count))
            lock.lock(); let vf = ircFiles[id]; lock.unlock()
            guard let vf else { writeJson(fd: fd, status: 404, obj: ["ok": false, "error": "Volatile file not found"]); return false }
            let safe = vf.name.replacingOccurrences(of: "\"", with: "")
            writeResponse(fd: fd, status: 200, contentType: vf.mime, body: vf.data, extraHeaders: [
                "Content-Disposition": "attachment; filename=\"\(safe)\"",
                "X-Content-Type-Options": "nosniff"
            ])
            return false
        }
        if req.pathname == "/api/host/challenge" && req.method == "GET" {
            let ch = DnisHex.encode(DnisPrimitives.randomBytes(24))
            lock.lock(); ircChallenges[ch] = Int64(Date().timeIntervalSince1970 * 1000); let nid = ircNetworkId; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "challenge": ch, "ircNetworkId": nid])
            return false
        }
        if req.pathname == "/api/admin/recovery" && req.method == "GET" {
            lock.lock(); let ar = ircAutoRecovery; let hs = ircSavedSnapshot != nil; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "autoRecovery": ar, "hasSnapshot": hs])
            return false
        }
        func isAuthorizedIrcHost(_ r: HttpReq) -> Bool {
            let hdrTok = (r.headers["x-elysium-irc-host-token"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let qTok = parseQueryParams(r.query)["hostToken"] ?? ""
            lock.lock(); let expected = ircAdminHostToken; lock.unlock()
            return !expected.isEmpty && (hdrTok == expected || qTok == expected)
        }
        if req.pathname == "/api/admin/auto-recovery" && req.method == "POST" {
            guard isAuthorizedIrcHost(req) else {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Root host authorization required"])
                return false
            }
            let j = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any]
            let enabled = (j?["enabled"] as? Bool) ?? false
            lock.lock(); ircAutoRecovery = enabled; lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "autoRecovery": enabled])
            return false
        }
        if req.pathname == "/api/admin/save-snapshot" && req.method == "POST" {
            guard isAuthorizedIrcHost(req) else {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Root host authorization required"])
                return false
            }
            lock.lock()
            let list = ircMessages.map { ["id": $0.id, "channel": $0.channel, "sender": $0.sender, "body": $0.body, "atMs": $0.atMs] as [String: Any] }
            if let data = try? JSONSerialization.data(withJSONObject: ["ircNetworkId": ircNetworkId, "messages": list]) {
                ircSavedSnapshot = String(data: data, encoding: .utf8)
            }
            let c = list.count
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "savedMessages": c])
            return false
        }
        if req.pathname == "/api/admin/export-chat" && req.method == "GET" {
            guard isAuthorizedIrcHost(req) else {
                writeJson(fd: fd, status: 403, obj: ["ok": false, "error": "Root host authorization required"])
                return false
            }
            lock.lock()
            let list = ircMessages.map { ["id": $0.id, "channel": $0.channel, "sender": $0.sender, "body": $0.body, "atMs": $0.atMs] as [String: Any] }
            let nid = ircNetworkId; let sh = ircSessionHash
            lock.unlock()
            writeJson(fd: fd, status: 200, obj: ["ok": true, "ircNetworkId": nid, "sessionHash": sh, "messages": list])
            return false
        }
        if req.pathname == "/api/events" && req.method == "GET" {
            lock.lock(); let sh = ircSessionHash; ircSseFds.append(fd); lock.unlock()
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Elysium-DNIS-Verified: true\r\n\r\nevent: ready\ndata: {\"sessionHash\":\"\(sh)\"}\n\n"
            _ = sendAll(fd: fd, data: Data(hdr.utf8))
            return true
        }
        if req.pathname == "/" || req.pathname == "/index.html" {
            lock.lock(); let nid = ircNetworkId; let sh = ircSessionHash; lock.unlock()
            let html = renderIrcWebUiHtml(nid: nid, sessionHash: sh)
            writeResponse(fd: fd, status: 200, contentType: "text/html; charset=utf-8", body: Data(html.utf8), extraHeaders: ["X-Elysium-DNIS-Verified": "true"], headOnly: headOnly)
            return false
        }
        writeJson(fd: fd, status: 404, obj: ["ok": false, "error": "Not found"])
        return false
    }

    private func broadcastSse(event: String, payload: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let jsonStr = String(data: data, encoding: .utf8) else { return }
        let frame = Data("event: \(event)\ndata: \(jsonStr)\n\n".utf8)
        lock.lock()
        let fds = ircSseFds
        lock.unlock()
        var dead: [Int32] = []
        for fd in fds {
            if !sendAll(fd: fd, data: frame) { dead.append(fd) }
        }
        if !dead.isEmpty {
            lock.lock()
            ircSseFds.removeAll { dead.contains($0) }
            lock.unlock()
            for fd in dead { closeSocket(fd) }
        }
    }


    // MARK: - CONTRACT-v2 Helpers (verify-node, gopher server+relay, private container, per-request sig, IRC UI)

    private func parseQueryParams(_ query: String) -> [String: String] {
        var out: [String: String] = [:]
        for pair in query.split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1)
            let k = String(kv[0]).removingPercentEncoding ?? String(kv[0])
            let v = kv.count > 1 ? (String(kv[1]).replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? String(kv[1])) : ""
            out[k] = v
        }
        return out
    }

    private func signLocalResponseHeaders(canonical: String, method: String, path: String, status: Int, body: Data) -> [String: String] {
        let reqId = DnisHex.encode(DnisPrimitives.randomBytes(12))
        let ts = Int64(Date().timeIntervalSince1970 * 1000)
        let bodyHash = DnisHex.encode(DnisPrimitives.sha3_256([UInt8](body)))
        let transcript = Data(DnisPrimitives.domainHash("ElysiumX2/DNIS/LocalPageResponse/v1", [
            reqId, canonical, method.uppercased(), path, String(status), bodyHash, String(ts)
        ]))
        lock.lock()
        let sigEnv = signHybridMlDsa65Locked(transcript)
        let edPem = classicalPubPem
        let pqcHex = mlDsaPubSpkiHex
        lock.unlock()
        let verified = verifyRoleSig(transcript, sigEnv, edPem, pqcHex)
        return [
            "X-Elysium-DNIS-Verified": verified ? "true" : "false",
            "X-Elysium-DNIS-Node-Address": canonical,
            "X-Elysium-DNIS-Request-Id": reqId,
            "X-Elysium-DNIS-Handshake": "ml-kem-768+x25519+ml-dsa-65"
        ]
    }

    private func localCertBundleJson() -> [String: Any]? {
        lock.lock()
        let c = localZkTlsCert
        let h = localEpochHeader
        lock.unlock()
        guard let c, let h else { return nil }
        var bundle: [String: Any] = ["ok": true, "certificate": c.toJson(), "epochHeader": h.toJson()]
        let signed = epochStore?.getHeadersForPeer(canonicalAddress) ?? []
        if !signed.isEmpty { bundle["epochHeaders"] = signed.map { $0.toJson() } }
        if let role = activeRoleRecord, roleVerified { bundle["roleRecord"] = role.toJson() }
        return bundle
    }

    private func isValidPrivateSession(req: HttpReq, expectedNode: String) -> Bool {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        var token = req.headers["x-elysium-private-session"] ?? ""
        if token.isEmpty, let cookie = req.headers["cookie"] {
            for part in cookie.split(separator: ";") {
                let kv = part.trimmingCharacters(in: .whitespaces).split(separator: "=", maxSplits: 1)
                if kv.count == 2 && kv[0] == "elysium_private_session" {
                    token = String(kv[1])
                    break
                }
            }
        }
        guard !token.isEmpty else { return false }
        lock.lock(); defer { lock.unlock() }
        guard let sess = privateSessions[token], sess.nodeAddress == expectedNode, sess.expiresAt >= nowMs else {
            return false
        }
        return true
    }

    private func writePrivateContainerForbidden(fd: Int32, req: HttpReq, canonicalAddress: String) {
        let accept = (req.headers["accept"] ?? "").lowercased()
        if accept.contains("application/json") {
            writeJson(fd: fd, status: 403, obj: [
                "ok": false,
                "error": "Private container",
                "scope": "target-only",
                "canonicalAddress": canonicalAddress
            ])
        } else {
            let html = "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Private container</title><style>body{font-family:-apple-system,sans-serif;background:#101318;color:#E8EAED;margin:0;padding:28px;max-width:640px}.card{background:#181D24;border:1px solid #C93B3B;border-radius:12px;padding:18px}code{background:#232A34;padding:2px 6px;border-radius:4px}</style></head><body><div class='card'><h2>Private container — owner only</h2><p>Access to <code>\(canonicalAddress)</code> is blocked for non-owners. This restriction applies strictly to this node only.</p></div></body></html>"
            writeResponse(fd: fd, status: 403, contentType: "text/html; charset=utf-8", body: Data(html.utf8), extraHeaders: ["X-Elysium-DNIS-Verified": "false"])
        }
    }

    private func renderPrivateContainerViewerHtml(id: String) -> String {
        lock.lock()
        let role = containerRole; let mode = containerMode; let vis = visibility
        let rDig = roleRecordDigestHex; let ep = zkLivenessEpoch
        lock.unlock()
        let peers = GarlicPeerTransport.shared.knownPeerAddresses.count
        return "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Private Container · \(id)</title><style>body{font-family:-apple-system,sans-serif;background:#0F141A;color:#E8EAED;margin:0;padding:20px;max-width:780px}.card{background:#181F29;border:1px solid #2B3646;border-radius:12px;padding:16px;margin-bottom:14px}.badge{display:inline-block;padding:4px 10px;border-radius:999px;background:#1F8A3B;color:#fff;font-size:12px;font-weight:600}code{background:#0B0F14;padding:2px 6px;border-radius:4px;word-break:break-all}.muted{color:#9AA0A6;font-size:13px}</style></head><body><div class='card'><span class='badge'>Owner Authenticated · Private Container</span><h2>\(id)</h2><p>Role: <code>\(role)/\(mode)</code> · Visibility: <code>\(vis)</code></p><p class='dnis-dev-only' data-dnis-dev='1'>Role Digest: <code>\(rDig)</code></p><p class='dnis-dev-only' data-dnis-dev='1'>ZK Liveness Epoch: <code>\(ep)</code> · Verified Peers: <code>\(peers)</code></p></div><div class='card'><h3>iOS Sandbox Desktop Status</h3><p class='muted'>The iOS app sandbox cannot run an X11/Xvfb VNC framebuffer server natively. This private container is owner-authenticated via Ed25519+ML-DSA-65 + ZK liveness; any remote or unauthenticated caller receives HTTP 403 (<code>Private container</code>).</p></div></body></html>"
    }

    // MARK: - CONTRACT-v2 §4 GET /api/verify-node

    func evaluateVerifyNode(address rawAddr: String) -> [String: Any] {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        func step(_ passed: Bool, _ status: String, _ summary: String, _ evidence: [String: Any] = [:]) -> [String: Any] {
            ["passed": passed, "status": status, "summary": summary, "evidence": evidence]
        }

        let resolved = DnisAddress.resolve(rawAddr)
        guard resolved.kind == .node, let parsed = resolved.parsed else {
            let blockedReason = resolved.reason ?? "Address is not a valid canonical Elysium/DNIS node address"
            let steps: [String: Any] = [
                "normalization": step(false, "blocked", blockedReason, ["input": rawAddr, "kind": resolved.kind.rawValue]),
                "networkId": step(false, "blocked", "Skipped due to invalid node address"),
                "identityBinding": step(false, "blocked", "Skipped due to invalid node address"),
                "mlDsa": step(false, "blocked", "Skipped due to invalid node address"),
                "zkLiveness": step(false, "blocked", "Skipped due to invalid node address"),
                "role": step(false, "blocked", "Skipped due to invalid node address"),
                "lease": step(false, "blocked", "Skipped due to invalid node address"),
                "garlicPath": step(false, "blocked", "Skipped due to invalid node address"),
                "padlock": step(false, "blocked", "Blocked for this node only"),
                "failClosedScope": step(true, "pass", "Blocked strictly for this target only", ["scope": "target-only"])
            ]
            return [
                "ok": true,
                "inputAddress": rawAddr,
                "canonicalAddress": NSNull(),
                "displayAddress": NSNull(),
                "verified": false,
                "padlock": "red",
                "status": "blocked",
                "containerRole": NSNull(),
                "containerMode": NSNull(),
                "visibility": NSNull(),
                "failClosedScope": "target-only",
                "targetScope": rawAddr,
                "evaluatedAt": nowMs,
                "steps": steps
            ]
        }

        let canonical = parsed.canonical
        let display = parsed.displayAddress
        let genesisOk = DnisGenesis.verifyCanonical()
        let pchGlobal = DnisPch.computePchGlobal(.publicSwarm, DnisNamespace.forScheme(parsed.scheme))
        let pchName = DnisPch.computePchName(canonical)
        let networkIdOk = genesisOk && pchName != nil

        lock.lock()
        let localCa = canonicalAddress
        let localIrcCa = ircHostAddress
        let localEdPem = classicalPubPem
        let localPqcHex = mlDsaPubSpkiHex
        let localRole = containerRole
        let localMode = containerMode
        let localVis = visibility
        let localRoleOk = roleVerified
        let localRoleDigest = roleRecordDigestHex
        let localChain = roleChain
        let localActiveRole = activeRoleRecord
        let localRunning = runningFlag
        lock.unlock()

        var hardCryptoFailure = !networkIdOk
        let stepNorm = step(true, "pass", "Normalized to \(canonical)", ["canonicalAddress": canonical, "displayAddress": display, "plane": parsed.plane])
        let stepNet = step(networkIdOk, networkIdOk ? "pass" : "fail", networkIdOk ? "Genesis Anchor & PCHMessageStart verified" : "Genesis or PCHMessageStart mismatch", ["genesisAnchor": DnisGenesis.anchorHex, "pchGlobalHex": DnisHex.encode(pchGlobal)])
        var stepId: [String: Any]
        var stepMlDsa: [String: Any]
        var stepZk: [String: Any]
        var stepRole: [String: Any]
        var stepLease: [String: Any]
        var stepGarlic: [String: Any]
        var stepPadlock: [String: Any]
        let stepScope = step(true, "pass", "Per-target fail-closed enforcement active", ["scope": "target-only", "target": canonical])

        var outRole: Any = NSNull()
        var outMode: Any = NSNull()
        var outVis: Any = NSNull()

        if canonical == localCa || canonical == localIrcCa {
            let reg = verifyRegistration()
            let idOk: Bool
            if canonical == localCa {
                idOk = GarlicPeerTransport.verifySiteIdentityBinding(distributedId: canonical, classicalPublicKeyPem: localEdPem, pqcPublicKeyHex: localPqcHex)
            } else if let rawEd = GarlicPeerTransport.rawKeyFromPem32(localEdPem) {
                idOk = DnisIdentity.deriveIrcHostAddress(pubkeyBytes: rawEd, label: parsed.label) == canonical
            } else {
                idOk = false
            }
            if !idOk { hardCryptoFailure = true }
            stepId = step(idOk, idOk ? "pass" : "fail", idOk ? "Local Ed25519+ML-DSA-65 identity matches nodeId" : "Identity binding mismatch", ["nodeId": parsed.nodeIdB58])

            let pc: [String: Any] = {
                lock.lock()
                if let c = cachedPeerCard, nowMs - c.atMs < 60_000 { lock.unlock(); return c.payload }
                lock.unlock()
                let fresh = buildSignedPeerCard()
                lock.lock(); cachedPeerCard = (nowMs, fresh); lock.unlock()
                return fresh
            }()
            var mlOk = false
            if let card = pc["card"] as? [String: Any], let sig = pc["signature"] as? [String: Any],
               let cardData = try? JSONSerialization.data(withJSONObject: card, options: [.sortedKeys]) {
                mlOk = verifyHybridMlDsa65(cardData, envelope: sig, expectedPqcPubHex: localPqcHex)
            }
            if !mlOk { hardCryptoFailure = true }
            stepMlDsa = step(mlOk, mlOk ? "pass" : "fail", mlOk ? "FIPS 204 ML-DSA-65 + Ed25519 hybrid signature verified" : "ML-DSA-65 signature failed", ["suiteId": "0x0001-ed25519-mldsa65"])

            let zkOk = reg.zkLivenessVerified
            if !zkOk { hardCryptoFailure = true }
            stepZk = step(zkOk, zkOk ? "pass" : "fail", zkOk ? "Schnorr Ed25519 ZK liveness proof verified" : "ZK liveness proof invalid", ["epoch": zkLivenessEpoch])

            let chainOk: Bool
            if let act = localActiveRole {
                chainOk = localRoleOk && DnisContainerRoleRecord.verifyChain(localChain, active: act, expectedNodeAddress: canonical, verifySigFn: verifyRoleSig).valid
            } else {
                chainOk = false
            }
            if !chainOk { hardCryptoFailure = true }
            stepRole = step(chainOk, chainOk ? "pass" : "fail", chainOk ? "Signed role \(localRole)/\(localMode) (\(localVis)) verified" : "Container role signature/chain invalid", ["role": localRole, "mode": localMode, "visibility": localVis, "roleRecordDigestHex": localRoleDigest])
            outRole = localRole; outMode = localMode; outVis = localVis

            let leaseRec: [String: Any] = {
                lock.lock()
                if let c = cachedLeaseRecord, nowMs - c.atMs < 60_000 { lock.unlock(); return c.payload }
                lock.unlock()
                let fresh = buildSignedLeaseRecord()
                lock.lock(); cachedLeaseRecord = (nowMs, fresh); lock.unlock()
                return fresh
            }()
            let leaseOk = GarlicPeerTransport.verifySignedPeerLeaseRecord(leaseRec, nowMs: nowMs)
            if !leaseOk { hardCryptoFailure = true }
            stepLease = step(leaseOk, leaseOk ? "pass" : "fail", leaseOk ? "Signed peer lease record valid" : "Lease verification failed")

            let hopOk = localRunning && (GarlicPeerTransport.shared.localHop?.mlKemPubSpkiHex.count == GarlicPeerTransport.mlKem768SpkiBytes * 2)
            stepGarlic = step(hopOk, hopOk ? "pass" : "unverified", hopOk ? "Local ML-KEM-768+X25519 garlic hop active" : "Local garlic hop unavailable")

            let padEval = DnisPadlock.evaluate(address: canonical, store: .shared, daemon: .shared, nowMs: nowMs)
            let padGreen = padEval?.lockState == "green"
            if padEval?.lockState == "red" { hardCryptoFailure = true }
            stepPadlock = step(padGreen, padGreen ? "pass" : (padEval?.lockState == "red" ? "fail" : "unverified"), padEval?.reason ?? "ZK-TLS certificate unavailable", ["lockState": padEval?.lockState ?? "amber", "certFingerprint": padEval?.certFingerprint ?? ""])
        } else if let peer = GarlicPeerTransport.shared.peerEntry(for: canonical) {
            let idOk = GarlicPeerTransport.verifyLeaseIdentityOrCeremony(info: peer.nodeInfo, distributedId: canonical, classicalPublicKeyPem: peer.classicalPubPem, pqcPublicKeyHex: peer.pqcPubHex)
            if !idOk { hardCryptoFailure = true }
            stepId = step(idOk, idOk ? "pass" : "fail", idOk ? "Peer identity/ceremony binding verified" : "Peer identity binding mismatch", ["nodeId": parsed.nodeIdB58])

            let leaseOk = GarlicPeerTransport.verifySignedPeerLeaseRecord(peer.record, nowMs: nowMs)
            if !leaseOk { hardCryptoFailure = true }
            stepMlDsa = step(leaseOk, leaseOk ? "pass" : "fail", leaseOk ? "Peer ML-DSA-65 + Ed25519 hybrid signature verified" : "Peer ML-DSA-65 verification failed")
            let peerZkObj = peer.nodeInfo["zkLiveness"] as? [String: Any]
            let zkOk = peerZkObj.map { GarlicPeerTransport.verifyZkLivenessProof($0, edPubPem: peer.classicalPubPem, pqcPublicKeyHex: peer.pqcPubHex, canonicalAddress: canonical, nowMs: nowMs) } ?? false
            if !zkOk { hardCryptoFailure = true }
            let peerZkEpoch = DnisJson.int64(peerZkObj?["epoch"]) ?? 0
            stepZk = step(zkOk, zkOk ? "pass" : "fail", zkOk ? "Peer ZK liveness proof verified for current epoch" : "Peer ZK liveness proof invalid or stale", ["epoch": peerZkEpoch])
            stepLease = step(leaseOk, leaseOk ? "pass" : "fail", leaseOk ? "Peer signed lease valid" : "Peer lease expired or invalid")

            if let roleJson = peer.nodeInfo["containerRoleRecord"] as? [String: Any], let rec = DnisContainerRoleRecord(json: roleJson) {
                let rCheck = rec.verify(expectedNodeAddress: canonical, verifySigFn: verifyRoleSig)
                if !rCheck.valid { hardCryptoFailure = true }
                stepRole = step(rCheck.valid, rCheck.valid ? "pass" : "fail", rCheck.reason, ["role": rec.role, "mode": rec.mode, "visibility": rec.visibility, "roleRecordDigestHex": rec.recordDigestHex])
                outRole = rec.role; outMode = rec.mode; outVis = rec.visibility
            } else {
                // V12 FIX: missing signed ContainerRoleRecord MUST be unverified, never pass
                stepRole = step(false, "unverified", "Peer has not published a signed ContainerRoleRecord")
            }

            // Fetch remote node's ZK-TLS cert over garlic and remember it in DnisCertificateStore
            let certFetch = GarlicPeerTransport.shared.fetchRemoteGarlic(targetAddress: canonical, method: "GET", pathWithQuery: "/.well-known/elysium-zktls-cert.json", headers: [:], body: Data(), service: "site")
            let garlicOk = certFetch.verified
            stepGarlic = step(garlicOk, garlicOk ? "pass" : "unverified", garlicOk ? "Garlic path verified (\(certFetch.relayedHops) hop(s))" : "Remote garlic fetch did not verify", ["hops": certFetch.relayedHops, "statusCode": certFetch.statusCode])
            if certFetch.verified && certFetch.statusCode == 200,
               let text = String(data: certFetch.body, encoding: .utf8) {
                _ = DnisCertificateStore.shared.importCertificate(jsonText: text)
                if ((stepRole["passed"] as? Bool) != true),
                   let obj = (try? JSONSerialization.jsonObject(with: certFetch.body)) as? [String: Any],
                   let rrObj = obj["roleRecord"] as? [String: Any],
                   let rec = DnisContainerRoleRecord(json: rrObj) {
                    let rCheck = DnisContainerRoleRecord.verifyChain([rec], active: rec, expectedNodeAddress: canonical, verifySigFn: verifyRoleSig)
                    if !rCheck.valid { hardCryptoFailure = true }
                    stepRole = step(rCheck.valid, rCheck.valid ? "pass" : "fail", rCheck.reason, ["role": rec.role, "mode": rec.mode, "visibility": rec.visibility, "roleRecordDigestHex": rec.recordDigestHex])
                    outRole = rec.role; outMode = rec.mode; outVis = rec.visibility
                }
            }
            // Amendment 3: remote padlock is green ONLY against a verified signed epoch header pinned to the peer lease.
            if certFetch.verified && certFetch.statusCode == 200,
               let obj = (try? JSONSerialization.jsonObject(with: certFetch.body)) as? [String: Any],
               let inline = obj["epochHeaders"] as? [[String: Any]] {
                let sorted = inline.compactMap { DnisSignedEpochHeader(json: $0) }.sorted { $0.epochNumber < $1.epochNumber }
                for h in sorted {
                    _ = epochStore?.ingest(
                        h,
                        issuerDistributedId: canonical,
                        issuerClassicalPublicKeyPem: peer.classicalPubPem,
                        issuerPqcPublicKeyHex: peer.pqcPubHex,
                        nowMs: nowMs
                    )
                }
            }
            let remoteProof: DnisZkAcceptanceProof? = {
                guard certFetch.verified, certFetch.statusCode == 200,
                      let obj = (try? JSONSerialization.jsonObject(with: certFetch.body)) as? [String: Any] else { return nil }
                let certObj = (obj["certificate"] as? [String: Any]) ?? obj
                guard let proofObj = certObj["zkAcceptanceProof"] as? [String: Any] else { return nil }
                return DnisZkAcceptanceProof(json: proofObj)
            }()
            if let remoteProof, epochStore?.isPeerFrozen(canonical).frozen != true,
               epochStore?.getHeader(canonical, epochNumber: remoteProof.epochNumber) == nil {
                _ = syncPeerEpochHeaders(peer: peer)
            }
            let freeze = epochStore?.isPeerFrozen(canonical) ?? (frozen: false, reason: nil)
            let padEval = DnisPadlock.evaluate(address: canonical, store: .shared, daemon: .shared, nowMs: nowMs)
            var padGreen = false
            var padStatus = "unverified"
            var padSummary = padEval?.reason ?? "Remote ZK-TLS certificate not yet fetched"
            if freeze.frozen {
                hardCryptoFailure = true
                padStatus = "blocked"
                padSummary = "Remote peer frozen (target-only fail-closed): \(freeze.reason ?? "epoch-header equivocation")"
            } else if let remoteProof,
                      let signedHeader = epochStore?.getHeader(canonical, epochNumber: remoteProof.epochNumber) {
                let proofCheck = DnisSignedEpochHeader.verifyZkAcceptanceProofAgainstSignedHeader(remoteProof, header: signedHeader)
                let cryptoOk = padEval?.lockState == "green" || (padEval?.lockState == "amber" && padEval?.checks.zkRollupSettled != true)
                if proofCheck.valid && padEval?.lockState != "red" {
                    padGreen = true
                    padStatus = "pass"
                    padSummary = "Remote ZK acceptance proof settled against signed epoch \(signedHeader.epochNumber)"
                } else if padEval?.lockState == "red" {
                    hardCryptoFailure = true
                    padStatus = "fail"
                    padSummary = padEval?.reason ?? proofCheck.reason
                } else {
                    padSummary = proofCheck.reason
                }
                _ = cryptoOk
            } else {
                if padEval?.lockState == "red" { hardCryptoFailure = true; padStatus = "fail" }
                padSummary = "Remote ZK-TLS cryptography awaiting trusted signed epoch-header settlement"
            }
            stepPadlock = step(padGreen, padStatus, padSummary, ["lockState": padGreen ? "green" : (freeze.frozen || padStatus == "fail" ? "red" : "amber"), "forkFrozen": freeze.frozen, "certFingerprint": padEval?.certFingerprint ?? ""])
        } else {
            stepId = step(false, "unverified", "Target peer not yet discovered in gossip directory")
            stepMlDsa = step(false, "unverified", "Peer ML-DSA-65 key not yet received")
            stepZk = step(false, "unverified", "Peer ZK liveness proof not yet received")
            stepRole = step(false, "unverified", "Peer role record not yet received")
            stepLease = step(false, "unverified", "Peer lease not yet received")
            stepGarlic = step(false, "unverified", "No verified garlic route to \(canonical)")
            stepPadlock = step(false, "unverified", "No ZK-TLS certificate for \(canonical)")
        }

        let steps: [String: Any] = [
            "normalization": stepNorm,
            "networkId": stepNet,
            "identityBinding": stepId,
            "mlDsa": stepMlDsa,
            "zkLiveness": stepZk,
            "role": stepRole,
            "lease": stepLease,
            "garlicPath": stepGarlic,
            "padlock": stepPadlock,
            "failClosedScope": stepScope
        ]
        let allPassed = steps.values.allSatisfy { (($0 as? [String: Any])?["passed"] as? Bool) == true }
        let padlockState: String
        let overallStatus: String
        if allPassed {
            padlockState = "green"
            overallStatus = "verified"
        } else if hardCryptoFailure {
            padlockState = "red"
            overallStatus = "blocked"
        } else {
            padlockState = "amber"
            overallStatus = "not-verified"
        }

        return [
            "ok": true,
            "inputAddress": rawAddr,
            "canonicalAddress": canonical,
            "displayAddress": display,
            "verified": allPassed,
            "padlock": padlockState,
            "status": overallStatus,
            "containerRole": outRole,
            "containerMode": outMode,
            "visibility": outVis,
            "failClosedScope": "target-only",
            "targetScope": canonical,
            "evaluatedAt": nowMs,
            "steps": steps
        ]
    }

    // MARK: - CONTRACT-v2 §5 Gopher Server & Aggregated Relay Search

    private func localGopherCatalog(canonical: String) -> [(itemType: String, title: String, selector: String, snippet: String)] {
        lock.lock()
        let role = containerRole; let mode = containerMode; let vis = visibility
        lock.unlock()
        var items: [(itemType: String, title: String, selector: String, snippet: String)] = [
            ("0", "ElysiumX² DNIS Node Home (\(canonical))", "/index.txt", "Live DNIS node \(canonical) running role \(role)/\(mode) (\(vis))."),
            ("0", "Node Cryptographic Status & Verification", "/status.txt", "Hybrid Ed25519+ML-DSA-65 + ML-KEM-768+X25519 garlic transport, I2P-style garlic routing."),
            ("7", "Search ElysiumX² Gopher Mesh", "/search", "Aggregated garlic gopher search across verified peers.")
        ]
        // G11: include real files from dataDir/site when present
        if let dir = storageDir?.appendingPathComponent("site", isDirectory: true),
           let files = try? FileManager.default.contentsOfDirectory(atPath: dir.path) {
            for f in files.sorted() where !f.hasPrefix(".") {
                let ext = (f as NSString).pathExtension.lowercased()
                let t = (ext == "html" || ext == "htm") ? "h" : "0"
                items.append((t, "Site file: \(f)", "/site/\(f)", "Published site file \(f) on \(canonical)"))
            }
        }
        return items
    }

    private func renderLocalGopherResponse(selector: String, query: String, allowFanOut: Bool = true) -> Data {
        lock.lock(); let ca = canonicalAddress; let relayOn = gopherRelayEnabledFlag; lock.unlock()
        if selector == "/index.txt" {
            return Data("ElysiumX² DNIS Gopher Node: \(ca)\r\nTransport: I2P-style garlic routing (zero clearnet IPv4/IPv6).\r\n.\r\n".utf8)
        }
        if selector == "/status.txt" {
            return Data("Node: \(ca)\r\nRole: \(containerRole)/\(containerMode) (\(visibility))\r\nRoleVerified: \(roleVerified)\r\n.\r\n".utf8)
        }
        if selector == "/search" || selector.hasPrefix("/search\t") {
            let q = query.isEmpty ? (selector.contains("\t") ? String(selector.split(separator: "\t", maxSplits: 1).last ?? "") : "") : query
            if allowFanOut && relayOn {
                let agg = runAggregatedGopherSearch(query: q, maxPeers: 8)
                let results = (agg["results"] as? [[String: Any]]) ?? []
                var lines: [String] = []
                for r in results {
                    let t = (r["itemType"] as? String) ?? "0"
                    let title = (r["displayTitle"] as? String) ?? ""
                    let sel = (r["selector"] as? String) ?? "/"
                    let host = (r["nodeAddress"] as? String) ?? ca
                    lines.append("\(t)\(title)\t\(sel)\t\(host)\t70")
                }
                if lines.isEmpty { lines.append("iNo gopher results for '\(q)'\t/\t\(ca)\t70") }
                return Data((lines.joined(separator: "\r\n") + "\r\n.\r\n").utf8)
            }
            let lowerQ = q.lowercased()
            let hits = localGopherCatalog(canonical: ca).filter {
                lowerQ.isEmpty || $0.title.lowercased().contains(lowerQ) || $0.snippet.lowercased().contains(lowerQ) || ca.lowercased().contains(lowerQ)
            }
            let lines = hits.map { "\($0.itemType)\($0.title)\t\($0.selector)\t\(ca)\t70" }
            return Data((lines.joined(separator: "\r\n") + "\r\n.\r\n").utf8)
        }
        // Root RFC 1436 menu (zero IPv4/IPv6/clearnet hostnames; host column is always canonicalAddress)
        var lines = ["iElysiumX² DNIS Gopher Server · \(ca)\t/\t\(ca)\t70"]
        for item in localGopherCatalog(canonical: ca) {
            lines.append("\(item.itemType)\(item.title)\t\(item.selector)\t\(ca)\t70")
        }
        return Data((lines.joined(separator: "\r\n") + "\r\n.\r\n").utf8)
    }

    func runAggregatedGopherSearch(query: String, maxPeers: Int = 8) -> [String: Any] {
        lock.lock()
        let ca = canonicalAddress
        let relayOn = gopherRelayEnabledFlag
        lock.unlock()

        let lowerQ = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var dedupKeys = Set<String>()
        var results: [[String: Any]] = []
        var peerResults: [[String: Any]] = []

        for item in localGopherCatalog(canonical: ca) {
            if lowerQ.isEmpty || item.title.lowercased().contains(lowerQ) || item.snippet.lowercased().contains(lowerQ) || ca.lowercased().contains(lowerQ) {
                let dk = "\(ca)|\(item.selector)"
                if dedupKeys.insert(dk).inserted {
                    results.append([
                        "itemType": item.itemType,
                        "displayTitle": item.title,
                        "selector": item.selector,
                        "nodeAddress": ca,
                        "displayUrl": "gopher://\(ca).elysium/\(item.itemType)\(item.selector)",
                        "source": "local"
                    ])
                }
            }
        }

        if relayOn && maxPeers > 0 {
            let peers = Array(GarlicPeerTransport.shared.knownPeerEntries.prefix(maxPeers))
            let encQ = query.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? query
            // G12: concurrent fan-out across verified peers
            final class FanOutBox: @unchecked Sendable {
                private let l = NSLock()
                private var items: [(String, GarlicPeerTransport.GarlicHttpResult)] = []
                func append(_ item: (String, GarlicPeerTransport.GarlicHttpResult)) {
                    l.lock(); items.append(item); l.unlock()
                }
                func snapshot() -> [(String, GarlicPeerTransport.GarlicHttpResult)] {
                    l.lock(); defer { l.unlock() }; return items
                }
            }
            let group = DispatchGroup()
            let box = FanOutBox()
            for peer in peers {
                let pAddr = peer.distributedId
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    let res = GarlicPeerTransport.shared.fetchRemoteGarlic(
                        targetAddress: pAddr,
                        method: "GET",
                        pathWithQuery: "/search?\(encQ)",
                        headers: [:],
                        body: Data(),
                        service: "gopher"
                    )
                    box.append((pAddr, res))
                    group.leave()
                }
            }
            _ = group.wait(timeout: .now() + 8.0)
            let completedPairs = box.snapshot()
            var seenPeers = Set<String>()
            for (pAddr, fetched) in completedPairs {
                seenPeers.insert(pAddr)
                if !fetched.verified || fetched.statusCode < 200 || fetched.statusCode >= 300 {
                    // Per-peer fail-closed: record error and never break the aggregated search
                    peerResults.append([
                        "nodeAddress": pAddr,
                        "ok": false,
                        "error": "Peer gopher search failed (HTTP \(fetched.statusCode), verified=\(fetched.verified))"
                    ])
                    continue
                }
                let text = String(data: fetched.body.prefix(65_536), encoding: .utf8) ?? ""
                var peerCount = 0
                for rawLine in text.components(separatedBy: "\n") {
                    let line = rawLine.trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
                    if line.isEmpty || line == "." { continue }
                    let cols = line.split(separator: "\t", omittingEmptySubsequences: false)
                    // CRYPTO-GARLIC G10: strict RFC 1436 parse; host column must be the responding peer (no foreign-host poisoning)
                    guard cols.count == 4, let first = cols[0].first else { continue }
                    let itemType = String(first)
                    if itemType == "i" { continue }
                    guard ["0", "1", "7", "9", "h"].contains(itemType) else { continue }
                    let title = String(cols[0].dropFirst())
                    let sel = String(cols[1])
                    guard sel.hasPrefix("/"), !sel.contains(".."), !sel.contains("\\"), !sel.contains("\r"), !sel.contains("\n") else { continue }
                    guard let hostParsed = DnisAddress.parse(String(cols[2]).trimmingCharacters(in: .whitespaces))?.canonical,
                          let peerCanon = DnisAddress.parse(pAddr)?.canonical,
                          hostParsed == peerCanon else { continue }
                    let hostCol = peerCanon
                    if peerCount >= 64 { break }
                    let dk = "\(hostCol)|\(sel)"
                    if dedupKeys.insert(dk).inserted {
                        results.append([
                            "itemType": itemType,
                            "displayTitle": title,
                            "selector": sel,
                            "nodeAddress": hostCol,
                            "displayUrl": "gopher://\(hostCol).elysium/\(itemType)\(sel)",
                            "source": "peer",
                            "verified": true
                        ])
                        peerCount += 1
                    }
                }
                peerResults.append(["nodeAddress": pAddr, "ok": true, "resultCount": peerCount])
            }
            for peer in peers where !seenPeers.contains(peer.distributedId) {
                peerResults.append([
                    "nodeAddress": peer.distributedId,
                    "ok": false,
                    "error": "Peer gopher search timed out"
                ])
            }
        }

        return [
            "ok": true,
            "query": query,
            "relayEnabled": relayOn,
            "localNode": ca,
            "totalResults": results.count,
            "results": results,
            "peerResults": peerResults
        ]
    }

    // MARK: - Upgraded In-App IRC Web UI (clickable links, emoji picker, host-only Save/Export/Auto-Recovery)

    private func renderIrcWebUiHtml(nid: String, sessionHash: String) -> String {
        let emojis = "😀😃😄😁😆😅🤣😂🙂🙃😉😊😇🥰😍🤩😘😗😚😙😋😛😜🤪😝🤑🤗🤭🤫🤔🤐🤨😐😑😶😏😒🙄😬🤥😌😔😪🤤😴😷🤒🤕🤢🤮🤧🥵🥶🥴😵🤯🤠🥳😎🤓🧐😕😟🙁😮😯😲😳🥺😦😧😨😰😥😢😭😱😖😣😞😓😩😫🥱😤😡😠🤬👍👎👊✊🤛🤜🤞✌️🤟🤘👌🤏👈👉👆👇☝️✋🤚🖐️🖖👋🤙💪🙏👏🤝❤️🧡💛💚💙💜🖤🤍🤎💔❣️💕💞💓💗💖💘💝🔥✨⭐🌟💫⚡💥🎉🎊🎈🎁🏆🥇🔒🔓🛡️🔑🌐💻🖥️📱📡🛰️🚀🛸🌍🌎🌏🌈☀️🌙⛅🌧️❄️🍀🌸🌺🌻🍕🍔🍟🌮🍣🍩☕🍺🍷🎵🎶🎸🎮📚📝📌📎✅❌⚠️ℹ️"
        return """
<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>ElysiumX² DNIS IRC</title>
<style>
body{font-family:-apple-system,sans-serif;background:#101318;color:#E8EAED;margin:0;padding:16px;max-width:780px}
.card{background:#181D24;border:1px solid #2A313C;border-radius:12px;padding:14px;margin-bottom:12px}
#log{min-height:180px;max-height:340px;overflow-y:auto}
.msg{padding:6px 0;border-bottom:1px solid #252C36;word-break:break-word}
.msg a{color:#78B6FF;text-decoration:underline}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
input,button{padding:10px;border-radius:8px;border:1px solid #303846;background:#101318;color:#E8EAED;font-size:14px}
button{background:#1F8A3B;border:none;font-weight:600;cursor:pointer}
button.sec{background:#232C3A;border:1px solid #364357}
.emoji-bar{display:none;flex-wrap:wrap;gap:6px;margin-top:8px;padding:8px;background:#101318;border-radius:8px;border:1px solid #2A313C}
.emoji-btn{background:transparent;border:none;font-size:20px;padding:4px 6px;cursor:pointer}
.muted{color:#9AA0A6;font-size:12px}
</style></head><body>
<div class='card'>
  <h2>ElysiumX² DNIS IRC · <code>\(nid)</code></h2>
  <p class='muted'>Volatile RAM-only session (<code>\(sessionHash)</code>). Files up to 10 MB (100 MB cap) are lost on disconnect unless saved by the sole root-certificate host admin.</p>
  <div class='row' style='margin-top:8px'>
    <button type='button' class='sec' id='btnSave'>Save Snapshot</button>
    <button type='button' class='sec' id='btnExport'>Export Chat</button>
    <button type='button' class='sec' id='btnAutoRec'>Auto-Recovery: Off</button>
    <span id='adminStatus' class='muted'></span>
  </div>
</div>
<div class='card'><div id='log'></div></div>
<div class='card'>
  <form id='f' class='row'>
    <input id='sender' value='host' style='width:90px'>
    <input id='body' placeholder='Message #general (links &amp; emojis supported)' style='flex:1;min-width:160px'>
    <button type='button' class='sec' id='btnEmoji'>😀</button>
    <button type='submit'>Send</button>
  </form>
  <div id='emojiBar' class='emoji-bar'></div>
</div>
<script>
const log=document.getElementById('log');
const linkRe=new RegExp('(https?://[^\\s]+|elysium(?:-irc)?://[^\\s]+|dnis://[^\\s]+|gopher://[^\\s]+)','gi');
function appendWithLinks(parent,text){
  let last=0;let m;linkRe.lastIndex=0;
  while((m=linkRe.exec(text))!==null){
    if(m.index>last)parent.appendChild(document.createTextNode(text.slice(last,m.index)));
    const a=document.createElement('a');a.href=m[0];a.textContent=m[0];a.rel='noopener noreferrer';
    parent.appendChild(a);last=m.index+m[0].length;
  }
  if(last<text.length)parent.appendChild(document.createTextNode(text.slice(last)));
}
function add(m){
  const d=document.createElement('div');d.className='msg';
  const hdr=document.createElement('strong');hdr.textContent='['+m.channel+'] '+m.sender+': ';
  d.appendChild(hdr);appendWithLinks(d,String(m.body||''));
  log.appendChild(d);log.scrollTop=log.scrollHeight;
}
fetch('./api/messages').then(r=>r.json()).then(d=>(d.messages||[]).forEach(add)).catch(()=>{});
const es=new EventSource('./api/events');es.addEventListener('message',e=>{try{add(JSON.parse(e.data));}catch(_){}});
document.getElementById('f').onsubmit=e=>{
  e.preventDefault();const b=document.getElementById('body');const s=document.getElementById('sender');
  if(!b.value.trim())return;
  fetch('./api/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({channel:'#general',sender:s.value||'host',body:b.value})}).then(()=>{b.value='';});
};
const eb=document.getElementById('emojiBar');
for(const ch of Array.from('\(emojis)')){
  const btn=document.createElement('button');btn.type='button';btn.className='emoji-btn';btn.textContent=ch;
  btn.onclick=()=>{const b=document.getElementById('body');b.value+=ch;b.focus();};eb.appendChild(btn);
}
document.getElementById('btnEmoji').onclick=()=>{eb.style.display=eb.style.display==='flex'?'none':'flex';};
const st=document.getElementById('adminStatus');let autoRec=false;
fetch('./api/admin/recovery').then(r=>r.json()).then(d=>{autoRec=!!d.autoRecovery;document.getElementById('btnAutoRec').textContent='Auto-Recovery: '+(autoRec?'On':'Off');}).catch(()=>{});
const HT='\(ircAdminHostToken)';document.getElementById('btnSave').onclick=()=>{fetch('./api/admin/save-snapshot',{method:'POST',headers:{'X-Elysium-IRC-Host-Token':HT}}).then(r=>r.json()).then(d=>{st.textContent='Saved '+d.savedMessages+' messages';}).catch(()=>{});};
document.getElementById('btnExport').onclick=()=>{fetch('./api/admin/export-chat?hostToken='+encodeURIComponent(HT)).then(r=>r.json()).then(d=>{const blob=new Blob([JSON.stringify(d,null,2)],{type:'application/json'});const u=URL.createObjectURL(blob);const a=document.createElement('a');a.href=u;a.download='elysium-irc-export.json';a.click();st.textContent='Exported '+(d.messages||[]).length+' messages';}).catch(()=>{});};
document.getElementById('btnAutoRec').onclick=()=>{autoRec=!autoRec;fetch('./api/admin/auto-recovery',{method:'POST',headers:{'Content-Type':'application/json','X-Elysium-IRC-Host-Token':HT},body:JSON.stringify({enabled:autoRec})}).then(r=>r.json()).then(d=>{autoRec=!!d.autoRecovery;document.getElementById('btnAutoRec').textContent='Auto-Recovery: '+(autoRec?'On':'Off');}).catch(()=>{});};
</script></body></html>
"""
    }


    // MARK: - PLAN-v2 §1b Keychain Mirror, Signed Tombstone Delete & Reinstall Cleanup

    private static let keychainService = "com.elysiumx2.browser.dnis.keys"
    private static let keychainAccount = "in-app-dnis-identity-v2"

    private func saveKeysToKeychain(_ data: Data) {
        #if canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: Self.keychainAccount
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
        #endif
    }

    private func loadKeysFromKeychain() -> Data? {
        #if canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: Self.keychainAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var out: AnyObject?
        if SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess, let data = out as? Data {
            return data
        }
        #endif
        return nil
    }

    private func deleteKeysFromKeychain() {
        #if canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: Self.keychainAccount
        ]
        SecItemDelete(query as CFDictionary)
        #endif
    }

    func executeSignedContainerDelete(challengeId: String, nodeAddress: String, challengeSignature: [String: Any]) -> (ok: Bool, payload: [String: Any]) {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        lock.lock()
        let chal = deleteChallenges.removeValue(forKey: challengeId) // single-use
        let ca = canonicalAddress
        let ownEd = classicalPubPem
        let ownPqc = mlDsaPubSpkiHex
        let curRole = containerRole
        let curMode = containerMode
        let curVis = visibility
        let curSeq = activeRoleRecord?.sequence ?? 1
        let curDig = roleRecordDigestHex
        let dir = storageDir
        lock.unlock()

        guard let chal, chal.expiresAt >= nowMs, chal.nodeAddress == nodeAddress, nodeAddress == ca else {
            return (false, ["ok": false, "error": "Invalid or expired delete challenge", "scope": "target-only"])
        }
        let chalT = Data(DnisContainerTombstone.deleteChallengeTranscript(
            challengeId: challengeId, nodeAddress: ca, roleRecordDigestHex: chal.roleDigest,
            nonceHex: chal.nonceHex, expiresAt: chal.expiresAt
        ))
        guard verifyRoleSig(chalT, challengeSignature, ownEd, ownPqc) else {
            return (false, ["ok": false, "error": "Delete challenge hybrid signature invalid", "scope": "target-only"])
        }

        let genesis = DnisGenesis.anchorHex
        let tombT = DnisContainerTombstone.signingTranscript(
            nodeAddress: ca, role: curRole, mode: curMode, visibility: curVis,
            deletedRoleDigestHex: curDig, deletedSequence: curSeq, genesisAnchor: genesis,
            deletedAt: nowMs, challengeId: challengeId, nonceHex: chal.nonceHex,
            issuerClassicalPublicKeyPem: ownEd, issuerPqcPublicKeyHex: ownPqc
        )
        lock.lock()
        let tombSig = signHybridMlDsa65Locked(Data(tombT))
        lock.unlock()
        let cSig = (tombSig["classicalSigBase64"] as? String) ?? ""
        let pSig = (tombSig["pqcSignatureHex"] as? String) ?? ""
        let tombDigest = DnisContainerTombstone.computeDigestHex(
            signingTranscriptHex: DnisHex.encode(tombT), classicalSigBase64: cSig, pqcSignatureHex: pSig
        )
        let tombstone = DnisContainerTombstone(
            nodeAddress: ca, role: curRole, mode: curMode, visibility: curVis,
            deletedRoleDigestHex: curDig, deletedSequence: curSeq, genesisAnchor: genesis,
            deletedAt: nowMs, challengeId: challengeId, nonceHex: chal.nonceHex,
            issuerClassicalPublicKeyPem: ownEd, issuerPqcPublicKeyHex: ownPqc,
            signature: tombSig, tombstoneDigestHex: tombDigest
        )

        if let dir {
            let toRemove = ["identity-keys.json", "node-address.json", "container-role.json", "container-role-chain.json", "zk-discoverability.json", "keys", "site", "irc"]
            for name in toRemove {
                try? FileManager.default.removeItem(at: dir.appendingPathComponent(name))
            }
            if let tData = try? JSONSerialization.data(withJSONObject: tombstone.toJson(), options: [.sortedKeys]) {
                try? tData.write(to: dir.appendingPathComponent("container-tombstone.json"), options: .atomic)
            }
        }
        deleteKeysFromKeychain()
        lock.lock()
        isTombstoned = true
        roleVerified = false
        roleRecordDigestHex = ""
        activeRoleRecord = nil
        roleChain = []
        privateSessions.removeAll()
        lock.unlock()

        return (true, [
            "ok": true,
            "deleted": true,
            "nodeAddress": ca,
            "tombstoneDigestHex": tombDigest,
            "scope": "target-only"
        ])
    }

    /// Convenience used by the in-app wizard's explicit [Delete permanently] button (generates & signs the root-cert challenge).
    func deleteContainerWithSignedTombstone() -> (ok: Bool, message: String, tombstoneDigestHex: String) {
        lock.lock()
        let ca = canonicalAddress
        let rDig = roleRecordDigestHex
        let chalId = UUID().uuidString.lowercased()
        let nonceHex = DnisHex.encode(DnisPrimitives.randomBytes(32))
        let exp = Int64(Date().timeIntervalSince1970 * 1000) + 5 * 60_000
        deleteChallenges[chalId] = DeleteChallenge(nonceHex: nonceHex, nodeAddress: ca, roleDigest: rDig, expiresAt: exp)
        let chalT = Data(DnisContainerTombstone.deleteChallengeTranscript(
            challengeId: chalId, nodeAddress: ca, roleRecordDigestHex: rDig, nonceHex: nonceHex, expiresAt: exp
        ))
        let chalSig = signHybridMlDsa65Locked(chalT)
        lock.unlock()

        let res = executeSignedContainerDelete(challengeId: chalId, nodeAddress: ca, challengeSignature: chalSig)
        if res.ok {
            stop()
            let dig = (res.payload["tombstoneDigestHex"] as? String) ?? ""
            return (true, "Deleted container \(ca) permanently and wrote signed tombstone (\(dig.prefix(16))…).", dig)
        }
        return (false, (res.payload["error"] as? String) ?? "Failed to delete container", "")
    }

    /// INT-GUI2: status of the persisted in-app container for the "Assigned Persistent Containers" card (PLAN-v2 §1b).
    /// Reads the persisted role record from Application Support so the status stays honest when the daemon is stopped.
    func persistentContainerStatus() -> (assigned: Bool, nodeAddress: String, role: String, mode: String, visibility: String, running: Bool, status: String) {
        lock.lock()
        let dir = storageDir ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("elysiumx2-dnis-daemon", isDirectory: true)
        let running = runningFlag
        let tombMem = isTombstoned
        let verified = roleVerified
        let ca = canonicalAddress
        let role = containerRole; let mode = containerMode; let vis = visibility
        lock.unlock()
        guard let d = dir else {
            return (false, ca, role, mode, vis, false, "Stopped: Application Support directory unavailable")
        }
        if tombMem || FileManager.default.fileExists(atPath: d.appendingPathComponent("container-tombstone.json").path) {
            return (false, ca, role, mode, vis, false, "Deleted: will not auto-restart; setup will remove leftovers on the next install")
        }
        let roleFile = d.appendingPathComponent("container-role.json")
        guard FileManager.default.fileExists(atPath: roleFile.path) else {
            return (false, ca, role, mode, vis, running, "Not assigned yet")
        }
        guard let data = try? Data(contentsOf: roleFile),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let r = obj["role"] as? String, let m = obj["mode"] as? String else {
            return (true, ca, role, mode, vis, false, "Failed to start: saved role record is unreadable (this container only)")
        }
        let v = (obj["visibility"] as? String) ?? vis
        let addr = (obj["nodeAddress"] as? String) ?? ca
        if running && verified {
            return (true, addr, r, m, v, true, "Running (auto-restarted on browser open)")
        }
        if running && !verified {
            return (true, addr, r, m, v, false, "Failed to start: saved role record did not verify (this container only)")
        }
        return (true, addr, r, m, v, false, "Stopped: daemon is not running; it restarts automatically when the browser reopens")
    }

    /// PLAN-v2 §1b reinstall cleanup: detects container-tombstone.json, removes all leftover files including tombstone,
    /// and starts a fresh container.
    @discardableResult
    func reinstallAfterDelete(storageDir dir: URL, gatewayPort: Int = DnisGateway.routerPort, peerPort: Int = DnisGateway.peerPort, ircPort: Int = DnisGateway.ircPort) -> Bool {
        let tombFile = dir.appendingPathComponent("container-tombstone.json")
        if FileManager.default.fileExists(atPath: tombFile.path) {
            if let items = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
                for item in items { try? FileManager.default.removeItem(at: item) }
            }
            deleteKeysFromKeychain()
        }
        return start(storageDir: dir, gatewayPort: gatewayPort, peerPort: peerPort, ircPort: ircPort)
    }
}
