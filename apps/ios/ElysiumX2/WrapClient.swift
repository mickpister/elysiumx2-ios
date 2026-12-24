import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

let wrapWellKnown = "/.well-known/elysiumx2-pqc"
let wrapLabel = "ELYSIUMX2-SERVER-WRAP-V1"
let wrapV2Label = "ELYSIUMX2-CHILD-DELEGATION-V2"
let wrapperRepo = "https://github.com/mickpister/elysiumx2-pqc-certbot"
let unidirectionalWarning = "This unidirectional overlay binds the server's certificate and protects local cookies, but does not prevent plaintext from being read or interpreted in transit if the site's pre-existing TLS certificate is weak. Notify the webmaster to install the ElysiumX² server-side PQC wrapper."
let twoPartyTitle = "Full Two-Party Post-Quantum Encryption (PQC-to-PQC Active)"
let twoPartySuite = "ML-KEM + ML-DSA-65 + K_sess AEAD"
let unidirectionalLayer = "Unidirectional Browser-Side PQC Overlay + Tier-2 Cookie Vault"

struct LockInspection {
    let mode: String
    let lock: String
    let fingerprint: String
    let tlsVersion: String
    let layer: String
    let warning: String?
    let wrapperRepo: String?
    let title: String
    let suite: String?
    let endToEnd: Bool
    var protocolVersion: String? = nil
    var parentBinding: String? = nil
    var childDelegation: String? = nil
    var zkPok: String? = nil
    var dnsAnchor: String? = nil
    var dnsAnchorName: String? = nil
    var badge: String? = nil
    var algSuite: String? = nil
    var zkChallenge: String? = nil
    var certFirewall: String? = nil
    var matchedIp: String? = nil
    var matchedPort: Int? = nil
    var epSha3: String? = nil
    var dnsQuorum: String? = nil
    var ipfsLock: String? = nil
    var ipfsCid: String? = nil
    var ipfsEpoch: Int? = nil
    var issuedAt: Int64? = nil
    var expiresAt: Int64? = nil
    var genesis: String? = nil
    var gateway: String? = nil
    var reason: String? = nil
}

struct WrapReport {
    let protocolVersion: String
    let parentBinding: String
    let childDelegation: String
    let zkPok: String
    let dnsAnchor: String
    let dnsAnchorName: String?
    var badge: String? = nil
    var title: String? = nil
    var algSuite: String? = nil
    var certFirewall: String? = nil
    var matchedIp: String? = nil
    var matchedPort: Int? = nil
    var epSha3: String? = nil
    var dnsQuorum: String? = nil
    var ipfsLock: String? = nil
    var ipfsCid: String? = nil
    var ipfsEpoch: Int? = nil
    var issuedAt: Int64? = nil
    var expiresAt: Int64? = nil
    var genesis: String? = nil
    var gateway: String? = nil
    var reason: String? = nil
}

final class WrapSession {
    let host: String
    let origin: String
    let pkTls: Data
    let sid: Data
    let kSess: Data
    let tunnelPath: String
    let directionalNonces: Bool
    let ephemeralX25519: Bool
    let endpointNonce: String?
    var nTx: UInt64 = 0
    var nRx: UInt64 = 0

    init(host: String, origin: String, pkTls: Data, sid: Data, kSess: Data, tunnelPath: String, directionalNonces: Bool = false, ephemeralX25519: Bool = false, endpointNonce: String? = nil) {
        self.host = host
        self.origin = origin
        self.pkTls = pkTls
        self.sid = sid
        self.kSess = kSess
        self.tunnelPath = tunnelPath
        self.directionalNonces = directionalNonces
        self.ephemeralX25519 = ephemeralX25519
        self.endpointNonce = endpointNonce
    }
}

enum WrapRuntime {
    /// T10: true only for origins served through the two-party PQC tunnel.
    static func isPqcWrappedOrigin(_ host: String) -> Bool {
        let mode = WrapRuntime.modes[host.lowercased()]
        return mode == "TWO_PARTY_PQC" || mode == "IPFS_EXPIRED"
    }
    /// T10: ordinary (non-wrapped) site cookies kept by the origin client, since custom-scheme responses
    /// cannot rely on WebKit's cookie store. Keyed by host.
    private static let ordinaryLock = NSLock()
    private static var ordinaryCookies: [String: [String: String]] = [:]

    static func rememberOrdinaryCookies(host: String, response: HTTPURLResponse) {
        guard !isPqcWrappedOrigin(host) else { return }
        var found: [(String, String)] = []
        for (key, value) in response.allHeaderFields where String(describing: key).lowercased() == "set-cookie" {
            let raw = String(describing: value)
            // Multiple Set-Cookie headers may be folded with commas; split only before a new cookie pair.
            for piece in raw.components(separatedBy: ", ") {
                let pair = piece.split(separator: ";", maxSplits: 1).first.map(String.init) ?? piece
                let parts = pair.split(separator: "=", maxSplits: 1)
                guard parts.count == 2 else { continue }
                let name = parts[0].trimmingCharacters(in: .whitespaces)
                if name.contains(" ") && !found.isEmpty { continue }
                let expired = piece.lowercased().contains("max-age=0")
                found.append((name, expired ? "" : parts[1].trimmingCharacters(in: .whitespaces)))
            }
        }
        guard !found.isEmpty else { return }
        ordinaryLock.lock(); defer { ordinaryLock.unlock() }
        var jar = ordinaryCookies[host] ?? [:]
        for (n, v) in found {
            if v.isEmpty { jar.removeValue(forKey: n) } else { jar[n] = v }
        }
        ordinaryCookies[host] = jar
    }

    static func ordinaryCookieHeader(host: String) -> String? {
        ordinaryLock.lock(); defer { ordinaryLock.unlock() }
        guard let jar = ordinaryCookies[host], !jar.isEmpty else { return nil }
        return jar.keys.sorted().map { "\($0)=\(jar[$0]!)" }.joined(separator: "; ")
    }

    static var sessions: [String: WrapSession] = [:]
    static var modes: [String: String] = [:]
    static var reports: [String: WrapReport] = [:]
    static var txtLookup: ((String) -> [String])?
    private static let dsa = MlDsa.keygen(seed: [UInt8](VaultCrypto.random(32)))
    private static let lock = NSLock()

    static func inspection(host: String, fingerprint: String, tlsVersion: String, failed: Bool) -> LockInspection {
        let report = reports[host]
        if failed || modes[host] == "FAIL_CLOSED" {
            var inspection = LockInspection(mode: "FAIL_CLOSED", lock: "red", fingerprint: fingerprint, tlsVersion: tlsVersion, layer: "Fail-closed", warning: report?.reason ?? "The origin leaf certificate changed. Session keys were zeroized until an explicit reset.", wrapperRepo: nil, title: report?.reason == nil ? "Fail-closed" : (report?.title ?? "Tamper / Cert-Firewall Violation / Rogue Reinstall"), suite: nil, endToEnd: false)
            apply(report, to: &inspection)
            inspection.badge = report?.badge ?? "Tamper / Cert-Firewall Violation / Rogue Reinstall"
            return inspection
        }
        if modes[host] == "IPFS_EXPIRED" {
            var inspection = LockInspection(mode: "IPFS_EXPIRED", lock: "amber", fingerprint: fingerprint, tlsVersion: tlsVersion, layer: twoPartyTitle, warning: "IPFS Anchor Expired — awaiting renewal", wrapperRepo: nil, title: "IPFS Anchor Expired — awaiting renewal", suite: twoPartySuite, endToEnd: true, protocolVersion: report?.protocolVersion ?? "v1", parentBinding: report?.parentBinding ?? "verified", childDelegation: report?.childDelegation ?? "not-advertised", zkPok: report?.zkPok ?? "not-advertised", dnsAnchor: report?.dnsAnchor ?? "not-checked", dnsAnchorName: report?.dnsAnchorName)
            apply(report, to: &inspection)
            inspection.badge = "IPFS Anchor Expired — awaiting renewal"
            return inspection
        }
        if modes[host] == "TWO_PARTY_PQC" {
            var inspection = LockInspection(mode: "TWO_PARTY_PQC", lock: "green", fingerprint: fingerprint, tlsVersion: tlsVersion, layer: twoPartyTitle, warning: nil, wrapperRepo: nil, title: twoPartyTitle, suite: twoPartySuite, endToEnd: true, protocolVersion: report?.protocolVersion ?? "v1", parentBinding: report?.parentBinding ?? "verified", childDelegation: report?.childDelegation ?? "not-advertised", zkPok: report?.zkPok ?? "not-advertised", dnsAnchor: report?.dnsAnchor ?? "not-checked", dnsAnchorName: report?.dnsAnchorName)
            apply(report, to: &inspection)
            inspection.badge = report?.badge ?? "Verified 2-Tier"
            return inspection
        }
        var inspection = LockInspection(mode: "UNIDIRECTIONAL", lock: "maroon", fingerprint: fingerprint, tlsVersion: tlsVersion, layer: unidirectionalLayer, warning: unidirectionalWarning, wrapperRepo: wrapperRepo, title: "Unidirectional browser-side overlay", suite: nil, endToEnd: false)
        inspection.badge = "Browser-side PQC overlay only"
        inspection.ipfsLock = "Not Enabled"
        return inspection
    }

    private static func apply(_ report: WrapReport?, to inspection: inout LockInspection) {
        inspection.badge = report?.badge
        inspection.algSuite = report?.algSuite
        inspection.zkChallenge = report?.zkPok
        inspection.certFirewall = report?.certFirewall
        inspection.matchedIp = report?.matchedIp
        inspection.matchedPort = report?.matchedPort
        inspection.epSha3 = report?.epSha3
        inspection.dnsQuorum = report?.dnsQuorum
        inspection.ipfsLock = report?.ipfsLock ?? "Not Enabled"
        inspection.ipfsCid = report?.ipfsCid
        inspection.ipfsEpoch = report?.ipfsEpoch
        inspection.issuedAt = report?.issuedAt
        inspection.expiresAt = report?.expiresAt
        inspection.genesis = report?.genesis
        inspection.gateway = report?.gateway
        inspection.reason = report?.reason
    }

    static func routed(_ origin: String, path: String, address: String) -> URL? {
        guard var components = URLComponents(string: origin.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + path) else { return nil }
        components.host = address
        return components.url
    }

    static func isWrapProtocol(_ doc: [String: Any]) -> Bool {
        let protocolName = doc["protocol"] as? String ?? ""
        if protocolName == "elysiumx2-pqc-v1" || protocolName == "elysiumx2-pqc-v2" { return true }
        let versions = doc["supported_versions"] as? [String] ?? []
        return versions.contains("elysiumx2-pqc-v1") || versions.contains("elysiumx2-pqc-v2")
    }

    static func advertisesV2(_ doc: [String: Any]) -> Bool {
        if (doc["protocol"] as? String) == "elysiumx2-pqc-v2" { return true }
        if ((doc["supported_versions"] as? [String]) ?? []).contains("elysiumx2-pqc-v2") { return true }
        return doc["child_delegation"] != nil || ((doc["zk_challenge_path"] as? String)?.isEmpty == false)
    }

    static func ensure(session: URLSession, origin: String, host: String, address: String, pkTls: Data, port: Int = 443, tlsVersion: String = "", completion: @escaping (WrapSession?) -> Void) {
        lock.lock()
        if let existing = sessions[host] {
            lock.unlock()
            completion(existing)
            return
        }
        if modes[host] == "UNIDIRECTIONAL" {
            lock.unlock()
            completion(nil)
            return
        }
        lock.unlock()
        guard let url = routed(origin, path: wrapWellKnown, address: address) else {
            completion(nil)
            return
        }
        var request = URLRequest(url: url)
        request.setValue(host, forHTTPHeaderField: "Host")
        session.dataTask(with: request) { data, response, _ in
            guard let http = response as? HTTPURLResponse, http.statusCode == 200, let data,
                  let doc = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  isWrapProtocol(doc) else {
                modes[host] = "UNIDIRECTIONAL"
                completion(nil)
                return
            }
            guard verifyDiscovery(doc, pkTls: pkTls) else {
                modes[host] = "FAIL_CLOSED"
                completion(nil)
                return
            }
            if advertisesV2(doc) {
                verifyV2(session: session, origin: origin, host: host, address: address, pkTls: pkTls, doc: doc) { ok, report in
                    if !ok {
                        reports[host] = report
                        modes[host] = "FAIL_CLOSED"
                        completion(nil)
                        return
                    }
                    finishCoherence(session: session, origin: origin, host: host, address: address, port: port, tlsVersion: tlsVersion, pkTls: pkTls, doc: doc, report: report, completion: completion)
                }
                return
            }
            let report = WrapReport(protocolVersion: "v1", parentBinding: "verified", childDelegation: "not-advertised", zkPok: "not-advertised", dnsAnchor: "not-checked", dnsAnchorName: nil)
            finishCoherence(session: session, origin: origin, host: host, address: address, port: port, tlsVersion: tlsVersion, pkTls: pkTls, doc: doc, report: report, completion: completion)
        }.resume()
    }

    private static func verifyV2(session: URLSession, origin: String, host: String, address: String, pkTls: Data, doc: [String: Any], completion: @escaping (Bool, WrapReport) -> Void) {
        guard verifyChildDelegation(doc, pkTls: pkTls),
              let childHash = CertbotWire.childHash(doc) else {
            completion(false, WrapReport(protocolVersion: "v2", parentBinding: "failed", childDelegation: "failed", zkPok: "not-advertised", dnsAnchor: "not-checked", dnsAnchorName: nil))
            return
        }
        proveZk(session: session, origin: origin, host: host, address: address, pkTls: pkTls, doc: doc) { zkOk in
            if !zkOk {
                completion(false, WrapReport(protocolVersion: "v2", parentBinding: "verified", childDelegation: "verified", zkPok: "failed", dnsAnchor: "not-checked", dnsAnchorName: nil))
                return
            }
            DispatchQueue.global().async {
                let advertised = doc["dns_anchor_record"] as? String
                let anchor = DnsAnchor.lookup(host: host, expectedChildSha3: childHash, advertised: advertised, override: txtLookup)
                let report = WrapReport(protocolVersion: "v2", parentBinding: "verified", childDelegation: "verified", zkPok: "verified", dnsAnchor: anchor.status, dnsAnchorName: anchor.name)
                completion(anchor.status != "mismatch", report)
            }
        }
    }

    private static func decodeZkMaterial(_ text: String?) -> Data? {
        guard let decoded = CertbotWire.decodeKeyMaterial(text), (16...64).contains(decoded.count) else { return nil }
        return decoded
    }

    private static func proveZk(session: URLSession, origin: String, host: String, address: String, pkTls: Data, doc: [String: Any], completion: @escaping (Bool) -> Void) {
        let path = (doc["zk_challenge_path"] as? String) ?? "/.well-known/elysiumx2-pqc/zk-challenge"
        let sid = VaultCrypto.random(32)
        let challenge = VaultCrypto.random(32)
        guard let url = routed(origin, path: path, address: address),
              let payload = try? JSONSerialization.data(withJSONObject: ["sid": sid.hex, "challenge": challenge.hex]) else {
            completion(false)
            return
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = payload
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(host, forHTTPHeaderField: "Host")
        session.dataTask(with: request) { data, response, _ in
            guard let http = response as? HTTPURLResponse, http.statusCode == 200, let data,
                  let body = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                completion(false)
                return
            }
            if (body["commitment_R"] as? String)?.isEmpty != false {
                guard let childHex = body["child_pk"] as? String, let childPk = Data(hex: childHex),
                      let rHex = body["R"] as? String, let r = Data(hex: rHex),
                      let sHex = body["s"] as? String, let s = Data(hex: sHex) else {
                    completion(false)
                    return
                }
                if let expected = (doc["child_delegation"] as? [String: Any])?["child_pk"] as? String, expected != childHex {
                    completion(false)
                    return
                }
                if let expectedHash = CertbotWire.childHash(doc) {
                    let proofHash = VaultCrypto.sha3_256(childPk).hex
                    let mlText = (doc["ml_dsa_pk"] as? String) ?? ((doc["child_delegation"] as? [String: Any])?["ml_dsa_pk"] as? String)
                    let mlHash = CertbotWire.decodeKeyMaterial(mlText).map { VaultCrypto.sha3_256($0).hex }
                    if proofHash != expectedHash && mlHash != expectedHash {
                        completion(false)
                        return
                    }
                }
                completion(Schnorr.verify(childPk: childPk, nonce: challenge, r: r, sBytes: s))
                return
            }
            guard (body["group"] as? String) == "P-256",
                  let rText = body["commitment_R"] as? String, let rBytes = Data(base64Encoded: rText),
                  let yText = body["pub_Y"] as? String, let yBytes = Data(base64Encoded: yText),
                  let sText = body["response_s"] as? String, let sBytes = Data(base64Encoded: sText),
                  sBytes.count == 32 else {
                completion(false)
                return
            }
            let advertisedText = ((doc["child_delegation"] as? [String: Any])?["zk_pub_y"] as? String) ?? (doc["zk_pub_y"] as? String)
            guard let advertised = CertbotWire.decodeKeyMaterial(advertisedText), advertised.count == 33, advertised == yBytes else {
                completion(false)
                return
            }
            if let tlsHash = body["pk_tls_sha3_256"] as? String, !tlsHash.isEmpty, tlsHash.lowercased() != VaultCrypto.sha3_256(pkTls).hex {
                completion(false)
                return
            }
            if let echoedText = body["sid"] as? String, !echoedText.isEmpty {
                guard let echoed = decodeZkMaterial(echoedText), echoed == sid else {
                    completion(false)
                    return
                }
            }
            completion(Schnorr.verifyCertbot(rBytes: rBytes, yBytes: yBytes, sBytes: sBytes, pkTls: pkTls, challenge: challenge, sid: sid))
        }.resume()
    }

    private static func finishCoherence(session: URLSession, origin: String, host: String, address: String, port: Int, tlsVersion: String, pkTls: Data, doc: [String: Any], report: WrapReport, completion: @escaping (WrapSession?) -> Void) {
        DispatchQueue.global().async {
            let updated = verifyCoherence(host: host, address: address, port: port, tlsVersion: tlsVersion, pkTls: pkTls, doc: doc, report: report)
            reports[host] = updated
            if updated.reason != nil, updated.badge != "IPFS Anchor Expired — awaiting renewal", updated.badge?.hasPrefix("Verified") != true {
                modes[host] = "FAIL_CLOSED"
                completion(nil)
                return
            }
            handshake(session: session, origin: origin, host: host, address: address, pkTls: pkTls, doc: doc, completion: completion)
        }
    }

    private static func verifyCoherence(host: String, address: String, port: Int, tlsVersion: String, pkTls: Data, doc: [String: Any], report: WrapReport) -> WrapReport {
        var updated = report
        let anchorName = CertbotWire.anchorName(host: host, advertised: doc["dns_anchor_record"] as? String)
        let v4 = DnsAnchor.lookupQuorum(name: anchorName, override: txtLookup)
        let v6 = DnsAnchor.lookupQuorum(name: "_elysiumx2-pqc-v6.\(host)", override: txtLookup)
        let quorum = (v4.quorum == "split" || v6.quorum == "split") ? "split" : ((v4.quorum == "ok" || v6.quorum == "ok") ? "majority" : "unconfigured")
        var fields = DnsAnchor.parseFields(v4.records)
        for (key, value) in DnsAnchor.parseFields(v6.records) { fields[key] = value }
        updated.algSuite = (doc["alg_suite"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? (tlsVersion.contains("1.3") ? "X25519MLKEM768" : tlsVersion)
        updated.dnsQuorum = quorum
        updated.ipfsLock = (fields["ipfs_cid"] ?? "").isEmpty ? "Not Enabled" : "Enabled"
        updated.ipfsCid = fields["ipfs_cid"]
        if quorum == "split" {
            updated.badge = "Tamper / Cert-Firewall Violation / Rogue Reinstall"
            updated.title = updated.badge
            updated.reason = "DNS TXT quorum split"
            return updated
        }
        let ecdsaPk = (HybridSig.decodeKey(doc["parent_pub_b64"] as? String) ?? HybridSig.decodeKey(doc["parent_ecdsa_pk"] as? String)).flatMap(Schnorr.compressed)
        let mldsaPk = HybridSig.decodeKey((doc["parent_mldsa65_pub_b64"] as? String) ?? (doc["parent_mldsa_pk"] as? String))
        let parentFp = ((doc["parent_pub_fp"] as? String) ?? (ecdsaPk.map(IpfsLock.parentFingerprint) ?? mldsaPk.map(IpfsLock.parentFingerprint) ?? "")).lowercased()
        let delegation = doc["child_delegation"] as? [String: Any]
        let childFp = CertbotWire.childHash(doc) ?? (doc["child_pub_fp"] as? String) ?? ""
        let ecdsaSig = (doc["parent_ecdsa_sig"] as? String) ?? (delegation?["ecdsa_sig"] as? String)
        if let ecdsaSig, !ecdsaSig.isEmpty, let ecdsaPk, let childHex = (delegation?["child_pk"] as? String) ?? (delegation?["zk_pub_y"] as? String), let childPk = Data(hex: childHex) {
            var material = [UInt8](pkTls)
            material.append(contentsOf: childPk)
            material.append(contentsOf: wrapV2Label.utf8)
            let digest = Data(Keccak.sha3_256(material))
            if let signature = Data(base64Encoded: ecdsaSig), !Schnorr.verifyEcdsa(publicKey: ecdsaPk, message: digest, signature: signature) {
                updated.badge = "Tamper / Cert-Firewall Violation / Rogue Reinstall"
                updated.title = updated.badge
                updated.reason = "hybrid ECDSA delegation rejected"
                return updated
            }
        }
        let advertised = CertbotWire.discoveryFirewall(doc)
        if let dnsEp = fields["ep_sha3"], !dnsEp.isEmpty, advertised == nil {
            updated.badge = "Tamper / Cert-Firewall Violation / Rogue Reinstall"
            updated.title = updated.badge
            updated.reason = "endpoint_firewall missing"
            return updated
        }
        if let advertised, let left = advertised["ep_sha3"] as? String, let right = fields["ep_sha3"], !left.isEmpty, !right.isEmpty, left.lowercased() != right.lowercased() {
            updated.badge = "Tamper / Cert-Firewall Violation / Rogue Reinstall"
            updated.title = updated.badge
            updated.reason = "ep_sha3 DNS mismatch"
            return updated
        }
        let firewall = CertFirewall.verify(doc: advertised, host: host, port: port, remoteAddress: address.isEmpty ? host : address, pkTlsSha3: VaultCrypto.sha3_256(pkTls).hex)
        updated.certFirewall = firewall.status
        updated.matchedIp = firewall.ip
        updated.matchedPort = firewall.port
        updated.epSha3 = firewall.ep
        if !firewall.ok {
            updated.badge = "Tamper / Cert-Firewall Violation / Rogue Reinstall"
            updated.title = updated.badge
            updated.reason = "cert-firewall \(firewall.reason ?? "failed")"
            return updated
        }
        // F14: Reverse-compatible Taproot-style ECDSA P-384 curve merge verification
        if let taprootMeta = doc["taproot_merge"] as? [String: Any] {
            guard let liveLeafHex = TaprootMerge.extractP384Uncompressed(from: pkTls) else {
                updated.badge = "Tamper / Cert-Firewall Violation / Rogue Reinstall"
                updated.title = updated.badge
                updated.reason = "taproot_merge requires P-384 TLS leaf certificate"
                return updated
            }
            let normRemote = CertFirewall.normalizeIp(address.isEmpty ? host : address)
            let isV6 = normRemote.contains(":")
            let observedV4 = isV6 ? ((taprootMeta["bound_ipv4"] as? String) ?? "") : normRemote
            let observedV6 = isV6 ? normRemote : ((taprootMeta["bound_ipv6"] as? String) ?? "")
            let dsaBytes = Data(hex: (doc["ml_dsa_pk"] as? String) ?? "") ?? Data()
            let kemBytes = Data(hex: (doc["ml_kem_pk"] as? String) ?? "") ?? Data()
            let mergeRes = TaprootMerge.verify(
                meta: taprootMeta,
                observed: TaprootMergeObserved(
                    domain: host,
                    ipv4: observedV4,
                    ipv6: observedV6,
                    port: port,
                    pqcMldsa65PubSha256: Sha256.hash(dsaBytes).hex,
                    pqcMlkem768PubSha256: Sha256.hash(kemBytes).hex,
                    liveLeafPubKeyHex: liveLeafHex
                )
            )
            if !mergeRes.valid {
                updated.badge = "Tamper / Cert-Firewall Violation / Rogue Reinstall"
                updated.title = updated.badge
                let taprootReason = mergeRes.reason ?? "taproot_merge curve check failed"
                // Claim #4 diagnostic: the tweak binds SHA-256(ML-DSA-65) and SHA-256(ML-KEM) PQC key hashes.
                updated.reason = taprootReason.contains("curve check failed") && !taprootReason.contains("taproot PQC key mismatch")
                    ? "\(taprootReason) [taproot PQC key mismatch]"
                    : taprootReason
                return updated
            }
        }
        if let published = fields["parent_pub_fp"], !published.isEmpty, !parentFp.isEmpty, published.lowercased() != parentFp {
            updated.badge = "Tamper / Cert-Firewall Violation / Rogue Reinstall"
            updated.title = updated.badge
            updated.reason = "parent_pub_fp mismatch"
            return updated
        }
        let ipfs = IpfsLock.verify(dns: fields, domain: host, port: port, parentPubFp: parentFp, childPubFp: childFp, epSha3: firewall.ep ?? fields["ep_sha3"] ?? "", ecdsaPk: ecdsaPk, mldsaPk: mldsaPk)
        updated.ipfsLock = ipfs.enabled ? "Enabled" : "Not Enabled"
        updated.ipfsCid = ipfs.cid
        updated.ipfsEpoch = ipfs.epoch
        updated.issuedAt = ipfs.issuedAt
        updated.expiresAt = ipfs.expiresAt
        updated.genesis = ipfs.genesis
        updated.gateway = ipfs.gateway
        if ipfs.outcome == "failed" {
            updated.reason = ipfs.reason
            updated.title = ipfs.reason == rogueReinstall ? rogueReinstall : "Tamper / Cert-Firewall Violation / Rogue Reinstall"
            updated.badge = updated.title
            return updated
        }
        if ipfs.outcome == "expired" {
            updated.reason = ipfs.reason
            updated.title = "IPFS Anchor Expired — awaiting renewal"
            updated.badge = updated.title
            return updated
        }
        updated.reason = nil
        updated.title = twoPartyTitle
        let dnsConfirmed = updated.dnsQuorum == "majority" || updated.dnsAnchor == "verified"
        updated.badge = ipfs.outcome == "verified" ? "Verified 3-Tier IPFS-Locked" : (dnsConfirmed ? "Verified 2-Tier" : "Verified (DNS not confirmed)")
        return updated
    }

    private static func handshake(session: URLSession, origin: String, host: String, address: String, pkTls: Data, doc: [String: Any], completion: @escaping (WrapSession?) -> Void) {
        guard let kemHex = doc["ml_kem_pk"] as? String, let kemPk = Data(hex: kemHex) else {
            modes[host] = "FAIL_CLOSED"
            completion(nil)
            return
        }
        let sid = VaultCrypto.random(32)
        let message = [UInt8](VaultCrypto.random(32))
        // F13: Dynamically dispatch ML-KEM-1024 or ML-KEM-768 based on advertised suite / key length
        let kemSuite = (doc["ml_kem_suite"] as? String) ?? ""
        let kemParams = (kemSuite.contains("1024") || kemPk.count == MlKem.kem1024.pkLen) ? MlKem.kem1024 : MlKem.kem768
        let encapsulated = MlKem.encapsulate(publicKey: [UInt8](kemPk), message: message, params: kemParams)
        let digest = Keccak.sha3_256([UInt8](pkTls) + [UInt8](sid))
        let sigma = MlDsa.sign(message: digest, secretKey: dsa.secretKey, entropy: [UInt8](VaultCrypto.random(32)))
        // F3 + F16 + F23: directional_nonces, ephemeral X25519, and endpoint_nonce
        let endpointNonce = VaultCrypto.random(32).hex
        var body: [String: Any] = [
            "sid": sid.hex,
            "pkBr": Data(dsa.publicKey).hex,
            "ct": Data(encapsulated.cipherText).hex,
            "sigma": Data(sigma).hex,
            "directional_nonces": true,
            "endpoint_nonce": endpointNonce,
        ]
        #if canImport(CryptoKit)
        let clientX25519 = Curve25519.KeyAgreement.PrivateKey()
        body["client_x25519_pub"] = clientX25519.publicKey.rawRepresentation.base64EncodedString()
        #endif
        let path = (doc["handshake_path"] as? String) ?? "/.well-known/elysiumx2-pqc/handshake"
        guard let url = routed(origin, path: path, address: address),
              let payload = try? JSONSerialization.data(withJSONObject: body) else {
            completion(nil)
            return
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = payload
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(host, forHTTPHeaderField: "Host")
        session.dataTask(with: request) { data, response, _ in
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                modes[host] = "UNIDIRECTIONAL"
                completion(nil)
                return
            }
            let respJson = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
            let directionalNonces = (respJson?["directional_nonces"] as? Bool) == true
            // N10: once the server states its TLS secret mode, the newer handshake fields it implies are required.
            let ssTlsMode = (respJson?["ss_tls_mode"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let serverX25519Offered = ((respJson?["server_x25519_pub"] as? String) ?? "").isEmpty == false
            if ssTlsMode == "x25519_ephemeral" && !serverX25519Offered {
                modes[host] = "FAIL_CLOSED"
                completion(nil)
                return
            }
            if serverX25519Offered, let mode = ssTlsMode, mode != "x25519_ephemeral" {
                modes[host] = "FAIL_CLOSED"
                completion(nil)
                return
            }
            if let echoedSid = respJson?["sid"] as? String, echoedSid.lowercased() != sid.hex.lowercased() {
                modes[host] = "FAIL_CLOSED"
                completion(nil)
                return
            }
            let ssPqc = Data(encapsulated.sharedSecret)
            var material = pkTls
            material.append(sid)
            var usedX25519 = false
            #if canImport(CryptoKit)
            if let serverPubB64 = respJson?["server_x25519_pub"] as? String, !serverPubB64.isEmpty {
                guard let serverPubRaw = Data(base64Encoded: serverPubB64),
                      let serverPub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverPubRaw),
                      let shared = try? clientX25519.sharedSecretFromKeyAgreement(with: serverPub) else {
                    modes[host] = "FAIL_CLOSED"
                    completion(nil)
                    return
                }
                let ssEph = shared.withUnsafeBytes { Data($0) }
                if ssEph.allSatisfy({ $0 == 0 }) {
                    modes[host] = "FAIL_CLOSED"
                    completion(nil)
                    return
                }
                material.append(ssEph)
                usedX25519 = true
            }
            #endif
            let ssTls = VaultCrypto.sha3_256(material)
            let sigmaData = Data(sigma)
            var ikm = ssPqc
            ikm.append(ssTls)
            ikm.append(VaultCrypto.sha3_256(pkTls))
            ikm.append(VaultCrypto.sha3_256(sigmaData))
            let prk = VaultCrypto.hkdfExtract(salt: sid, ikm: ikm)
            let kSess = VaultCrypto.hkdfExpand(prk: prk, info: Data("ELYSIUMX2-SESS-V1".utf8), length: 32)
            // N10: verify sync_mac under kSync when the server offers it (older servers omit it).
            if let offeredB64 = respJson?["sync_mac"] as? String, !offeredB64.isEmpty {
                let kSync = VaultCrypto.hkdfExpand(prk: prk, info: Data("ELYSIUMX2-SYNC-V1".utf8), length: 32)
                var macInput = sid
                var n0 = UInt64(0).bigEndian
                withUnsafeBytes(of: &n0) { macInput.append(contentsOf: $0) }
                macInput.append(VaultCrypto.sha3_256(pkTls))
                let expected = VaultCrypto.hmacSHA3(key: kSync, data: macInput)
                guard let offered = Data(base64Encoded: offeredB64), offered.count == expected.count,
                      zip(offered, expected).reduce(UInt8(0), { $0 | ($1.0 ^ $1.1) }) == 0 else {
                    modes[host] = "FAIL_CLOSED"
                    completion(nil)
                    return
                }
            }
            // N10: verify the ML-DSA-65 server_hs_sig over the negotiated reply fields when advertised or present.
            let hsSigB64 = (respJson?["server_hs_sig"] as? String) ?? ""
            let advertisesHsSig = ((doc["handshake_capabilities"] as? [String: Any])?["server_hs_sig"] as? Bool) == true
            if advertisesHsSig || !hsSigB64.isEmpty {
                let window = (respJson?["window"] as? NSNumber)?.intValue ?? 64
                let canonical = [
                    "ELYSIUMX2-SERVER-HS-V2",
                    sid.hex.lowercased(),
                    VaultCrypto.sha3_256(pkTls).hex.lowercased(),
                    (respJson?["aead"] as? String) ?? "",
                    ssTlsMode ?? "pk_tls_bind",
                    directionalNonces ? "1" : "0",
                    (respJson?["server_x25519_pub"] as? String) ?? "",
                    String(window),
                ].joined(separator: "|")
                let digest = VaultCrypto.sha3_256(Data(canonical.utf8))
                guard !hsSigB64.isEmpty,
                      let sig = Data(base64Encoded: hsSigB64),
                      let dsaPk = CertbotWire.decodeKeyMaterial(doc["ml_dsa_pk"] as? String),
                      MlDsa.verify(signature: [UInt8](sig), message: [UInt8](digest), publicKey: [UInt8](dsaPk)) else {
                    modes[host] = "FAIL_CLOSED"
                    completion(nil)
                    return
                }
            }
            let wrap = WrapSession(
                host: host,
                origin: origin,
                pkTls: pkTls,
                sid: sid,
                kSess: kSess,
                tunnelPath: (doc["tunnel_path"] as? String) ?? "/.well-known/elysiumx2-pqc/tunnel",
                directionalNonces: directionalNonces,
                ephemeralX25519: usedX25519,
                endpointNonce: endpointNonce
            )
            lock.lock()
            sessions[host] = wrap
            modes[host] = reports[host]?.badge == "IPFS Anchor Expired — awaiting renewal" ? "IPFS_EXPIRED" : "TWO_PARTY_PQC"
            lock.unlock()
            completion(wrap)
        }.resume()
    }

    static func tunnel(session: URLSession, wrap: WrapSession, address: String, method: String, path: String, headers: [String: String], body: String, completion: @escaping ([String: Any]?) -> Void) {
        wrap.nTx += 1
        let inner: [String: Any] = ["method": method, "path": path, "headers": headers, "body": body]
        guard let plain = try? JSONSerialization.data(withJSONObject: inner) else {
            completion(nil)
            return
        }
        let sealed = seal(wrap: wrap, plain: [UInt8](plain), n: wrap.nTx)
        let envelope: [String: Any] = ["sid": wrap.sid.hex, "n": wrap.nTx, "ciphertext": sealed.0, "tag": sealed.1]
        guard let url = routed(wrap.origin, path: wrap.tunnelPath, address: address),
              let payload = try? JSONSerialization.data(withJSONObject: envelope) else {
            completion(nil)
            return
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = payload
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(wrap.host, forHTTPHeaderField: "Host")
        session.dataTask(with: request) { data, response, _ in
            guard let http = response as? HTTPURLResponse, http.statusCode == 200, let data,
                  let env = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let opened = open(wrap: wrap, envelope: env),
                  let json = try? JSONSerialization.jsonObject(with: Data(opened)) as? [String: Any] else {
                completion(nil)
                return
            }
            completion(json)
        }.resume()
    }

    static func verifyDiscovery(_ doc: [String: Any], pkTls: Data) -> Bool {
        guard isWrapProtocol(doc),
              (doc["pk_tls_sha3_256"] as? String) == VaultCrypto.sha3_256(pkTls).hex,
              let kemHex = doc["ml_kem_pk"] as? String, let kemPk = Data(hex: kemHex),
              let dsaHex = doc["ml_dsa_pk"] as? String, let dsaPk = Data(hex: dsaHex),
              let sigHex = doc["binding_sig"] as? String, let sig = Data(hex: sigHex) else { return false }
        var message = [UInt8](pkTls)
        message.append(contentsOf: kemPk)
        message.append(contentsOf: wrapLabel.utf8)
        let digest = Keccak.sha3_256(message)
        return MlDsa.verify(signature: [UInt8](sig), message: digest, publicKey: [UInt8](dsaPk))
    }

    static func verifyChildDelegation(_ doc: [String: Any], pkTls: Data) -> Bool {
        let certbot = ((CertbotWire.field(doc, "parent_delegation_sig") as? String)?.isEmpty == false) || ((CertbotWire.field(doc, "pk_child_dsa_sha3_256") as? String)?.isEmpty == false)
        if certbot { return verifyCertbotDelegation(doc, pkTls: pkTls) }
        guard let delegation = doc["child_delegation"] as? [String: Any],
              let childHex = delegation["child_pk"] as? String, let childPk = Data(hex: childHex),
              let dsaHex = doc["ml_dsa_pk"] as? String, let dsaPk = Data(hex: dsaHex),
              let sigHex = delegation["sig"] as? String, let sig = Data(hex: sigHex) else { return false }
        if let parent = delegation["parent_pk_tls_sha3_256"] as? String, !parent.isEmpty, parent != VaultCrypto.sha3_256(pkTls).hex { return false }
        if (delegation["child_dsa_sha3"] as? String) != VaultCrypto.sha3_256(childPk).hex { return false }
        var message = [UInt8](pkTls)
        message.append(contentsOf: childPk)
        message.append(contentsOf: wrapV2Label.utf8)
        return MlDsa.verify(signature: [UInt8](sig), message: Keccak.sha3_256(message), publicKey: [UInt8](dsaPk))
    }

    static func verifyCertbotDelegation(_ doc: [String: Any], pkTls: Data) -> Bool {
        let payload = CertbotWire.delegationPayload(doc)
        let required = ["version", "domain", "pk_tls_sha3_256", "pk_child_dsa_sha3_256", "ml_kem_suite", "ml_kem_pk", "ml_dsa_pk", "zk_pub_y", "issued_at", "valid_until", "parent_alg"]
        if required.contains(where: { key in
            let value = CertbotWire.payloadValue(payload, key)
            return value == nil || value is NSNull || String(describing: value!).isEmpty
        }) { return false }
        guard let tlsHash = CertbotWire.payloadValue(payload, "pk_tls_sha3_256") as? String,
              tlsHash.lowercased() == VaultCrypto.sha3_256(pkTls).hex,
              let child = CertbotWire.decodeKeyMaterial(CertbotWire.payloadValue(payload, "ml_dsa_pk") as? String),
              let childHash = CertbotWire.payloadValue(payload, "pk_child_dsa_sha3_256") as? String,
              VaultCrypto.sha3_256(child).hex == childHash.lowercased(),
              let signature = CertbotWire.field(doc, "parent_delegation_sig") as? String,
              let alg = CertbotWire.payloadValue(payload, "parent_alg") as? String else { return false }
        if let until = IpfsLock.parseAnchorTime(CertbotWire.payloadValue(payload, "valid_until")), Int64(Date().timeIntervalSince1970) > until { return false }
        let spki = CertbotWire.decodeSpki(CertbotWire.payloadValue(payload, "parent_root_spki") as? String, leaf: pkTls)
        return CertbotWire.verifyParentSig(alg: alg, spki: spki, message: CertbotWire.canonicalDelegationBytes(payload), signatureB64: signature)
    }

    static func envelopeNonce(kSess: Data, n: UInt64, direction: String = "c2s") -> Data {
        let label = direction == "s2c" ? "ENV-NONCE-S2C" : "ENV-NONCE"
        return VaultCrypto.hkdfExpand(prk: kSess, info: Data(label.utf8) + uint64(n), length: 12)
    }

    private static func seal(wrap: WrapSession, plain: [UInt8], n: UInt64) -> (String, String) {
        let nonce = envelopeNonce(kSess: wrap.kSess, n: n, direction: "c2s")
        var aad = uint64(n)
        aad.append(VaultCrypto.sha3_256(wrap.pkTls))
        aad.append(wrap.sid)
        aad.append(uint64(n))
        let blob = Aead.aesSeal(key: [UInt8](wrap.kSess), nonce: [UInt8](nonce), plain: plain, aad: [UInt8](aad))
        return (Data(blob.dropLast(16)).hex, Data(blob.suffix(16)).hex)
    }

    private static func open(wrap: WrapSession, envelope: [String: Any]) -> [UInt8]? {
        let n = (envelope["n"] as? NSNumber)?.uint64Value ?? 0
        if n <= wrap.nRx { return nil }
        guard let ct = envelope["ciphertext"] as? String, let tag = envelope["tag"] as? String,
              let cipher = Data(hex: ct), let mac = Data(hex: tag) else { return nil }
        let dir = wrap.directionalNonces ? "s2c" : "c2s"
        let nonce = envelopeNonce(kSess: wrap.kSess, n: n, direction: dir)
        var aad = uint64(n)
        aad.append(VaultCrypto.sha3_256(wrap.pkTls))
        aad.append(wrap.sid)
        aad.append(uint64(n))
        guard let plain = Aead.aesOpen(key: [UInt8](wrap.kSess), nonce: [UInt8](nonce), sealed: [UInt8](cipher + mac), aad: [UInt8](aad)) else { return nil }
        wrap.nRx = n
        return plain
    }

    private static func uint64(_ value: UInt64) -> Data {
        var n = value.bigEndian
        return Data(bytes: &n, count: 8)
    }
}

extension Data {
    init?(hex: String) {
        let clean = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard clean.count % 2 == 0 else { return nil }
        var data = Data(capacity: clean.count / 2)
        var index = clean.startIndex
        while index < clean.endIndex {
            let next = clean.index(index, offsetBy: 2)
            guard let byte = UInt8(clean[index..<next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        self = data
    }
}
