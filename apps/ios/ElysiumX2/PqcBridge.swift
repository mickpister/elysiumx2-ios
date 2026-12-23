import Foundation
import JavaScriptCore

final class PqcBridge {
    private let context = JSContext()!
    private(set) var lastStatus: String = "INIT"
    private var boundHosts = Set<String>()
    private var failedHosts = Set<String>()
    private var tlsVersions: [String: String] = [:]
    private var pkByHost: [String: Data] = [:]
    private var sidByHost: [String: String] = [:]
    private var cookieNames: [String: Set<String>] = [:]

    init() {
        if let url = Bundle.main.url(forResource: "elysium-pqc", withExtension: "js"),
           let source = try? String(contentsOf: url) {
            context.evaluateScript(source)
        }
    }

    func rememberTLS(host: String, version: String) {
        tlsVersions[host] = version
    }

    func tlsVersion(for host: String) -> String? {
        tlsVersions[host]
    }

    func hasSession(_ host: String) -> Bool {
        boundHosts.contains(host)
    }

    func isFailed(_ host: String) -> Bool {
        failedHosts.contains(host)
    }

    func leaf(for host: String) -> Data? { pkByHost[host] }
    /// Hosts with a bound overlay session (used by the elysium://pqc Security & Lock cards).
    var boundOriginHosts: Set<String> { boundHosts }
    /// Number of cookies sealed in the local Tier-2 vault for this host.
    func sealedCookieCount(for host: String) -> Int { cookieNames[host]?.count ?? 0 }
    func sid(for host: String) -> String? { sidByHost[host] }

    @discardableResult
    func bind(host: String, tlsVersion: String, pkTls: Data, ssTls: Data, allowRotation: Bool = false) -> Bool {
        if failedHosts.contains(host) {
            lastStatus = "FAIL_CLOSED"
            return false
        }
        if boundHosts.contains(host) {
            if pkByHost[host] == pkTls { return true }
            if !allowRotation {
                return observe(host: host, pkTls: pkTls)
            }
            boundHosts.remove(host)
        }
        let sid = randomHex(32)
        let bridge = context.objectForKeyedSubscript("ElysiumPqcBridge")
        let result = bridge?.invokeMethod("bind", withArguments: [[
            "host": host,
            "tlsVersion": tlsVersion,
            "pkTlsHex": pkTls.hex,
            "ssTlsHex": ssTls.hex,
            "sidHex": sid,
        ]])
        let state = result?.objectForKeyedSubscript("state")?.toString()
        guard state == "ACTIVE" else {
            lastStatus = state ?? "FAIL_CLOSED"
            boundHosts.remove(host)
            failedHosts.insert(host)
            return false
        }
        boundHosts.insert(host)
        tlsVersions[host] = tlsVersion
        pkByHost[host] = pkTls
        sidByHost[host] = sid
        lastStatus = "ACTIVE"
        return true
    }

    func observe(host: String, pkTls: Data) -> Bool {
        if failedHosts.contains(host) {
            lastStatus = "FAIL_CLOSED"
            return false
        }
        let bridge = context.objectForKeyedSubscript("ElysiumPqcBridge")
        let result = bridge?.invokeMethod("observe", withArguments: [host, pkTls.hex])
        let ok = result?.objectForKeyedSubscript("ok")?.toBool() ?? false
        if !ok {
            lastStatus = "FAIL_CLOSED"
            boundHosts.remove(host)
            failedHosts.insert(host)
            pkByHost.removeValue(forKey: host)
            sidByHost.removeValue(forKey: host)
            cookieNames.removeValue(forKey: host)
        }
        return ok
    }

    func sealCookie(host: String, name: String, value: String) {
        guard boundHosts.contains(host), !failedHosts.contains(host) else { return }
        let bridge = context.objectForKeyedSubscript("ElysiumPqcBridge")
        _ = bridge?.invokeMethod("sealCookie", withArguments: [host, name, value])
        cookieNames[host, default: []].insert(name)
    }

    func openCookie(host: String, name: String, pkTls: Data, sidHex: String) -> String? {
        let bridge = context.objectForKeyedSubscript("ElysiumPqcBridge")
        let result = bridge?.invokeMethod("openCookie", withArguments: [host, name, pkTls.hex, sidHex])
        if result == nil || result?.isNull == true || result?.isUndefined == true { return nil }
        return result?.toString()
    }

    func recallCookies(host: String) -> String? {
        guard let pk = pkByHost[host], let sid = sidByHost[host], boundHosts.contains(host) else { return nil }
        let parts = (cookieNames[host] ?? []).compactMap { name -> String? in
            guard let value = openCookie(host: host, name: name, pkTls: pk, sidHex: sid) else { return nil }
            return "\(name)=\(value)"
        }
        return parts.isEmpty ? nil : parts.joined(separator: "; ")
    }

    func statusJSON() -> String {
        let bridge = context.objectForKeyedSubscript("ElysiumPqcBridge")
        let value = bridge?.invokeMethod("status", withArguments: [])
        return value?.toString() ?? "{}"
    }

    private func randomHex(_ count: Int) -> String {
        (0..<count).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
    }
}

