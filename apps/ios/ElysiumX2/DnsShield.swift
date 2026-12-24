import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Network)
import Network
#endif

struct PublicResolver {
    let name: String
    let ip: String
    let doh: String
    let adFilter: Bool
}

final class DnsEngine {
    let resolvers: [PublicResolver] = [
        .init(name: "Cloudflare", ip: "1.1.1.1", doh: "https://cloudflare-dns.com/dns-query", adFilter: false),
        .init(name: "Google Public DNS", ip: "8.8.8.8", doh: "https://dns.google/dns-query", adFilter: false),
        .init(name: "Quad9", ip: "9.9.9.9", doh: "https://dns.quad9.net/dns-query", adFilter: true),
        .init(name: "OpenDNS", ip: "208.67.222.222", doh: "https://doh.opendns.com/dns-query", adFilter: false),
        .init(name: "AdGuard DNS", ip: "94.140.14.14", doh: "https://dns.adguard-dns.com/dns-query", adFilter: true),
        .init(name: "Control D", ip: "76.76.2.0", doh: "https://freedns.controld.com/p0", adFilter: true),
        .init(name: "NextDNS", ip: "45.90.28.0", doh: "https://dns.nextdns.io/dns-query", adFilter: true),
        .init(name: "Mullvad DNS", ip: "194.242.2.2", doh: "https://dns.mullvad.net/dns-query", adFilter: true),
        .init(name: "CleanBrowsing", ip: "185.228.168.9", doh: "https://doh.cleanbrowsing.org/doh/security-filter/", adFilter: true),
        .init(name: "Comodo Secure DNS", ip: "8.26.56.26", doh: "https://dns.comodo.com/dns-query", adFilter: true),
        .init(name: "Verisign", ip: "64.6.64.6", doh: "https://dns.verisign.com/dns-query", adFilter: false),
        .init(name: "DNS.WATCH", ip: "84.200.69.80", doh: "https://resolver2.dns.watch/dns-query", adFilter: false),
        .init(name: "Level3 / Lumen", ip: "4.2.2.1", doh: "", adFilter: false),
        .init(name: "Alternate DNS", ip: "76.76.19.19", doh: "https://dns.alternate-dns.com/dns-query", adFilter: true),
        .init(name: "Neustar / UltraDNS", ip: "156.154.70.1", doh: "https://dns.ultradns.com/dns-query", adFilter: false),
    ]

    private let rotationLock = NSLock()
    private var rotationIndex = 0
    private static let dohSession: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.httpShouldSetCookies = false
        cfg.httpCookieStorage = nil
        cfg.httpCookieAcceptPolicy = .never
        cfg.timeoutIntervalForRequest = 2.5
        cfg.timeoutIntervalForResource = 3.5
        return URLSession(configuration: cfg)
    }()

    /// Rotates across all 15 built-in resolvers per search so no single DNS server
    /// observes a continuous sequence of search queries.
    func nextRotatingResolver() -> PublicResolver {
        rotationLock.lock()
        defer { rotationLock.unlock() }
        let idx = rotationIndex % resolvers.count
        rotationIndex = (rotationIndex + 1) % resolvers.count
        return resolvers[idx]
    }

    /// Returns a rotated pool of DoH-capable resolvers starting from the next rotating slot.
    func nextRotatingDohPool(count: Int = 3) -> [PublicResolver] {
        let dohCapable = resolvers.filter { !$0.doh.isEmpty }
        guard !dohCapable.isEmpty else { return [] }
        rotationLock.lock()
        let start = rotationIndex % dohCapable.count
        rotationIndex = (rotationIndex + 1) % resolvers.count
        rotationLock.unlock()
        var out: [PublicResolver] = []
        let limit = min(max(1, count), dohCapable.count)
        for offset in 0..<limit {
            out.append(dohCapable[(start + offset) % dohCapable.count])
        }
        return out
    }

    func lookupRotatingSync(_ host: String) -> (resolver: PublicResolver, address: String?) {
        let pool = nextRotatingDohPool(count: 3)
        guard let primary = pool.first else {
            return (nextRotatingResolver(), nil)
        }
        for candidate in pool {
            let semaphore = DispatchSemaphore(value: 0)
            var chosen: String?
            query(candidate, host: host) { address in
                chosen = address
                semaphore.signal()
            }
            _ = semaphore.wait(timeout: .now() + 2.2)
            if let chosen {
                return (candidate, chosen)
            }
        }
        return (primary, nil)
    }

    func lookupSync(_ host: String) -> String? {
        let semaphore = DispatchSemaphore(value: 0)
        var chosen: String?
        lookup(host) { address in
            chosen = address
            semaphore.signal()
        }
        _ = semaphore.wait(timeout: .now() + 3)
        return chosen
    }

    func lookup(_ host: String, completion: @escaping (String?) -> Void) {
        let group = DispatchGroup()
        let lock = NSLock()
        var answers: [(String, TimeInterval)] = []
        for resolver in resolvers {
            group.enter()
            let started = Date()
            query(resolver, host: host) { address in
                if let address {
                    lock.lock()
                    answers.append((address, Date().timeIntervalSince(started)))
                    lock.unlock()
                }
                group.leave()
            }
        }
        group.notify(queue: .main) {
            completion(answers.sorted { $0.1 < $1.1 }.first?.0)
        }
    }

    private func query(_ resolver: PublicResolver, host: String, completion: @escaping (String?) -> Void) {
        if !resolver.doh.isEmpty, var components = URLComponents(string: resolver.doh) {
            components.queryItems = [URLQueryItem(name: "name", value: host), URLQueryItem(name: "type", value: "A")]
            if let url = components.url {
                var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 2.5)
                request.httpShouldHandleCookies = false
                request.setValue("application/dns-json", forHTTPHeaderField: "Accept")
                request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
                request.setValue("en-US,en;q=0.9", forHTTPHeaderField: "Accept-Language")
                Self.dohSession.dataTask(with: request) { data, _, _ in
                    guard let data,
                          let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                          let answers = json["Answer"] as? [[String: Any]],
                          let address = answers.compactMap({ $0["data"] as? String }).first(where: { $0.contains(".") }) else {
                        self.queryUdp(resolver, host: host, completion: completion)
                        return
                    }
                    completion(address)
                }.resume()
                return
            }
        }
        queryUdp(resolver, host: host, completion: completion)
    }

    private func queryUdp(_ resolver: PublicResolver, host: String, completion: @escaping (String?) -> Void) {
        #if canImport(Network)
        let connection = NWConnection(host: NWEndpoint.Host(resolver.ip), port: 53, using: .udp)
        connection.stateUpdateHandler = { state in
            if case .ready = state {
                connection.send(content: Self.encodeQuery(host), completion: .contentProcessed { _ in
                    connection.receive(minimumIncompleteLength: 12, maximumLength: 512) { data, _, _, _ in
                        completion(data.flatMap(Self.decodeAddress))
                        connection.cancel()
                    }
                })
            }
        }
        connection.start(queue: .global())
        #else
        completion(nil)
        #endif
    }

    static func encodeQuery(_ host: String) -> Data {
        var data = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        for label in host.split(separator: ".") {
            data.append(UInt8(label.count))
            data.append(contentsOf: label.utf8)
        }
        data.append(contentsOf: [0x00, 0x00, 0x01, 0x00, 0x01])
        return data
    }

    static func decodeAddress(_ data: Data) -> String? {
        guard data.count >= 16 else { return nil }
        let bytes = [UInt8](data)
        return bytes.suffix(4).map(String.init).joined(separator: ".")
    }

    func statusJSON() -> String {
        rotationLock.lock()
        let currentIdx = rotationIndex
        rotationLock.unlock()
        let payload: [String: Any] = [
            "resolverCount": resolvers.count,
            "dohCapableCount": resolvers.filter { !$0.doh.isEmpty }.count,
            "adFilterCount": resolvers.filter { $0.adFilter }.count,
            "rotationIndex": currentIdx,
            "resolvers": resolvers.map { r in
                ["name": r.name, "ip": r.ip, "doh": r.doh, "adFilter": r.adFilter] as [String: Any]
            },
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys]),
              let text = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return text
    }
}

final class ShieldEngine {
    let domains: [String]
    init(domains: [String]) { self.domains = domains.map { $0.lowercased() } }

    func blocked(_ url: URL) -> Bool {
        guard let host = url.host?.lowercased() else { return false }
        return domains.contains { host == $0 || host.hasSuffix("." + $0) }
    }

    func stripTracking(_ url: URL) -> URL {
        if let cleaned = ElysiumCore.unwrapAndSanitizeURL(url.absoluteString),
           let parsed = URL(string: cleaned) {
            return parsed
        }
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return url }
        components.queryItems = components.queryItems?.filter { item in
            let name = item.name.lowercased()
            return !name.hasPrefix("utm_") && !ElysiumCore.trackingQueryParams.contains(name)
        }
        return components.url ?? url
    }

    func ruleList() -> String {
        let rules = domains.map { domain in
            "{\"trigger\":{\"url-filter\":\".*\",\"if-domain\":[\"*" + domain + "\"]},\"action\":{\"type\":\"block\"}}"
        }
        return "[\(rules.joined(separator: ","))]"
    }

    func statusJSON() -> String {
        let payload: [String: Any] = [
            "enabled": true,
            "blockedDomainCount": domains.count,
            "trackingParamCount": ElysiumCore.trackingQueryParams.count,
            "sampleDomains": Array(domains.prefix(25)),
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys]),
              let text = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return text
    }
}
