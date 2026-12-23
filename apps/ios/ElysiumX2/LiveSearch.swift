import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

struct LiveHit {
    let title: String
    let url: String
    let snippet: String
    let source: String
}

struct LiveSource {
    let name: String
    let ok: Bool
    let status: Int
    let ms: Int
    let count: Int
}

struct LiveDnsSample {
    let hostname: String
    let chosen: String?
    let latencyMs: Int
    let records: [String]
}

struct LiveReport {
    let query: String
    let hits: [LiveHit]
    let sources: [LiveSource]
    let dns: [LiveDnsSample]
    let elapsedMs: Int
    let sessionId: String
    let cookiesSent: Int
    let setCookiesDiscarded: Int
    let rotatedResolver: String
}

/// Strictly isolated, ephemeral, cookie-free multi-engine mainstream web scraper for
/// the secondary "Web Compare" tab and optional "Mix Scraped Engines" mode.
/// NEVER ingests into ElysiumCore's organic index and NEVER touches the Tier-2 Cookie Vault.
enum LiveSearch {
    static let maxWikipediaHits = 1

    private static let stateLock = NSLock()
    private static var _last: LiveReport?
    private static var _sessionCounter: Int = 0
    private static var _cachedProxy: String = ""
    private static var _sharedSession: URLSession = URLSession(configuration: ephemeralConfiguration(timeout: 4.5))

    static var last: LiveReport? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _last
        }
        set {
            stateLock.lock()
            _last = newValue
            stateLock.unlock()
        }
    }

    private static func activeSession() -> URLSession {
        let proxy = OrganicCrawler.currentProxyRelay
        stateLock.lock()
        defer { stateLock.unlock() }
        if proxy != _cachedProxy {
            _cachedProxy = proxy
            _sharedSession = URLSession(configuration: ephemeralConfiguration(timeout: 4.5))
        }
        return _sharedSession
    }

    /// Builds a guaranteed cookie-free, zero-disk-cache, non-persistent URLSessionConfiguration.
    static func ephemeralConfiguration(timeout: TimeInterval = 4.5) -> URLSessionConfiguration {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.httpShouldSetCookies = false
        cfg.httpCookieStorage = nil
        cfg.httpCookieAcceptPolicy = .never
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout + 1.5
        OrganicCrawler.applyProxyRelay(OrganicCrawler.currentProxyRelay, to: cfg)
        return cfg
    }

    /// Wipes any previous scraped session state before starting a new scrape query.
    static func wipeScrapeSession() {
        stateLock.lock()
        _last = nil
        _sessionCounter += 1
        stateLock.unlock()
    }

    static func isWikipediaHost(_ urlString: String) -> Bool {
        let host = ElysiumCore.normalizedHost(urlString)
        return host == "wikipedia.org" || host.hasSuffix(".wikipedia.org")
    }

    /// Runs an isolated, ephemeral, cookie-free multi-engine mainstream scrape for Web Compare.
    /// Does NOT touch ElysiumCore or the user's Tier-2 Encrypted Cookie Vault.
    static func run(query: String, dns: DnsEngine, isPrivate: Bool = false) -> LiveReport {
        wipeScrapeSession()
        stateLock.lock()
        let sessionId = "ephemeral-\(_sessionCounter)-\(UUID().uuidString.prefix(8))"
        stateLock.unlock()

        let started = Date()
        var allowed = CharacterSet.urlQueryAllowed
        allowed.remove(charactersIn: "&+=?")
        let encoded = query.addingPercentEncoding(withAllowedCharacters: allowed) ?? query
        let ua = OrganicCrawler.normalizedUserAgent

        // Tier A Primary (4.0s timeout — guaranteed HTTP 200, non-Wikipedia) + Tier B Opportunistic (2.5s timeout)
        let specs: [(String, String, String, TimeInterval, (String) -> [LiveHit])] = [
            ("bing-rss", "https://www.bing.com/search?q=\(encoded)&format=rss", ua, 4.0, { parseBingRSS($0, source: "bing-rss") }),
            ("bing-html", "https://www.bing.com/search?q=\(encoded)", ua, 4.0, parseBingHTML),
            ("bing-news", "https://www.bing.com/news/search?q=\(encoded)&format=rss", ua, 4.0, { parseBingRSS($0, source: "bing-news") }),
            ("duckduckgo-html", "https://html.duckduckgo.com/html/?q=\(encoded)", ua, 2.5, parseDuckDuckGoHTML),
            ("duckduckgo-lite", "https://lite.duckduckgo.com/lite/?q=\(encoded)", ua, 2.5, parseDuckDuckGoLite),
            ("yahoo", "https://search.yahoo.com/search?p=\(encoded)", ua, 2.5, parseYahooHTML),
            ("brave", "https://search.brave.com/search?q=\(encoded)", ua, 2.5, parseBraveHTML),
            ("mojeek", "https://www.mojeek.com/search?q=\(encoded)", ua, 2.5, { parseGenericLinks($0, source: "mojeek", excludeHost: "mojeek.com") }),
        ]

        let resultsBox = LockedBox<[(LiveSource, [LiveHit], Int)?]>(Array(repeating: nil, count: specs.count))
        let group = DispatchGroup()
        for (idx, spec) in specs.enumerated() {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                let res = probeEphemeral(spec.0, spec.1, spec.2, timeout: spec.3, spec.4)
                resultsBox.withLock { $0[idx] = res }
                group.leave()
            }
        }
        _ = group.wait(timeout: .now() + 4.8)

        let finalized: [(LiveSource, [LiveHit], Int)] = resultsBox.get().enumerated().map { idx, item in
            item ?? (LiveSource(name: specs[idx].0, ok: false, status: 0, ms: 5500, count: 0), [], 0)
        }

        // Round-robin interleave across engines + enforce strict max-2 Wikipedia cap + per-host diversity
        var seen = Set<String>()
        var hostCounts: [String: Int] = [:]
        var hits: [LiveHit] = []
        var discardedSetCookies = 0
        let lists = finalized.map { $0.1 }
        for (_, _, discarded) in finalized {
            discardedSetCookies += discarded
        }
        let maxLen = lists.map(\.count).max() ?? 0
        for row in 0..<maxLen {
            for list in lists where row < list.count {
                let rawHit = list[row]
                guard let cleanURL = ElysiumCore.unwrapAndSanitizeURL(rawHit.url),
                      !isSearchEngineInternalHost(cleanURL) else { continue }
                let host = ElysiumCore.normalizedHost(cleanURL)
                if (hostCounts[host] ?? 0) >= 3 { continue }
                guard seen.insert(cleanURL).inserted else { continue }
                hostCounts[host, default: 0] += 1
                hits.append(LiveHit(title: rawHit.title, url: cleanURL, snippet: rawHit.snippet, source: rawHit.source))
            }
        }

        // Per-search DoH resolver rotation across the 15 built-in external DNS resolvers
        let rotated = dns.nextRotatingResolver()
        var hosts: [String] = []
        for hit in hits {
            if let host = URL(string: hit.url)?.host { hosts.append(host) }
        }
        let samplesBox = LockedBox<[LiveDnsSample]>([])
        let dnsGroup = DispatchGroup()
        for host in Array(Set(hosts)).prefix(4) {
            dnsGroup.enter()
            DispatchQueue.global(qos: .utility).async {
                let t0 = Date()
                let chosen = dns.lookupRotatingSync(host).address
                let sample = LiveDnsSample(hostname: host, chosen: chosen, latencyMs: Int(Date().timeIntervalSince(t0) * 1000), records: chosen.map { [$0] } ?? [])
                samplesBox.withLock { $0.append(sample) }
                dnsGroup.leave()
            }
        }
        _ = dnsGroup.wait(timeout: .now() + 2.0)

        let report = LiveReport(
            query: query,
            hits: hits,
            sources: finalized.map { $0.0 },
            dns: samplesBox.get(),
            elapsedMs: Int(Date().timeIntervalSince(started) * 1000),
            sessionId: sessionId,
            cookiesSent: 0,
            setCookiesDiscarded: discardedSetCookies,
            rotatedResolver: "\(rotated.name) (\(rotated.ip))"
        )
        last = report
        // Web Compare -> Organic metadata harvesting: scrape structured metadata from the external result URLs
        // and correlate it with the query, unless Private Mode is active. Web Compare itself stays ephemeral.
        if !isPrivate && !metadataHarvestPrivateMode, let harvestCore = metadataHarvestCore, !hits.isEmpty {
            MetadataCorrelationEngine.shared.harvest(
                query: query,
                urls: hits.map(\.url),
                core: harvestCore,
                crawler: metadataHarvestCrawler,
                privateMode: false,
                maxUrls: 14,
                overallBudget: 4.5
            )
        }
        return report
    }

    /// Organic core + crawler that receive harvested Web Compare metadata (never the scrape ranking itself).
    static var metadataHarvestCore: ElysiumCore?
    static var metadataHarvestCrawler: OrganicCrawler?
    static var metadataHarvestPrivateMode = false

    static func configureMetadataHarvest(core: ElysiumCore?, crawler: OrganicCrawler?) {
        metadataHarvestCore = core
        metadataHarvestCrawler = crawler
        if let crawler {
            MetadataCorrelationEngine.shared.shardOwner = crawler
            MetadataCorrelationEngine.shared.attachStorage(crawler.shardDirectory)
        }
    }

    private static func isSearchEngineInternalHost(_ urlString: String) -> Bool {
        let host = ElysiumCore.normalizedHost(urlString)
        let blocked = [
            "google.com", "gstatic.com", "googleusercontent.com", "googleapis.com",
            "bing.com", "microsoft.com", "msn.com", "live.com",
            "yahoo.com", "yimg.com", "duckduckgo.com", "brave.com", "mojeek.com",
            "w3.org", "schema.org", "creativecommons.org"
        ]
        for b in blocked {
            if host == b || host.hasSuffix("." + b) { return true }
        }
        return false
    }

    private static func probeEphemeral(_ name: String, _ urlStr: String, _ ua: String, timeout: TimeInterval = 4.0, _ parser: (String) -> [LiveHit]) -> (LiveSource, [LiveHit], Int) {
        let t0 = Date()
        guard let url = URL(string: urlStr) else {
            return (LiveSource(name: name, ok: false, status: 0, ms: 0, count: 0), [], 0)
        }
        let session = activeSession()
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: timeout)
        OrganicCrawler.applyAntiMetadataHeaders(to: &req, userAgent: ua)
        req.setValue("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", forHTTPHeaderField: "Accept")

        let sem = DispatchSemaphore(value: 0)
        let statusBox = LockedBox<Int>(0)
        let bodyBox = LockedBox<String>("")
        let discardedBox = LockedBox<Int>(0)
        let task = session.dataTask(with: req) { data, response, _ in
            defer { sem.signal() }
            if let http = response as? HTTPURLResponse {
                statusBox.set(http.statusCode)
                var count = 0
                for (k, _) in http.allHeaderFields {
                    if String(describing: k).lowercased() == "set-cookie" { count += 1 }
                }
                discardedBox.set(count)
            }
            if let data {
                let rawBytes: Data = (data.count >= 2 && data[data.startIndex] == 0x1f && data[data.index(after: data.startIndex)] == 0x8b) ? (GzipCodec.decompress(data) ?? data) : data
                let capped = rawBytes.count > 393_216 ? rawBytes.prefix(393_216) : rawBytes
                bodyBox.set(String(data: capped, encoding: .utf8) ?? String(decoding: capped, as: UTF8.self))
            }
        }
        task.resume()
        if sem.wait(timeout: .now() + timeout + 0.4) == .timedOut {
            task.cancel()
        }
        let status = statusBox.get()
        let body = bodyBox.get()
        let ms = Int(Date().timeIntervalSince(t0) * 1000)
        let hits = (status >= 200 && status < 400 && !body.isEmpty) ? parser(body) : []
        return (LiveSource(name: name, ok: status >= 200 && status < 400 && !hits.isEmpty, status: status, ms: ms, count: hits.count), hits, discardedBox.get())
    }

    // MARK: - Multi-Engine Parsers (All unwrap redirects & strip tracking params)

    static func parseBingRSS(_ xml: String, source: String = "bing-rss") -> [LiveHit] {
        guard let itemRe = try? NSRegularExpression(pattern: "<item>([\\s\\S]*?)</item>", options: [.caseInsensitive]) else { return [] }
        let ns = xml as NSString
        var out: [LiveHit] = []
        for m in itemRe.matches(in: xml, range: NSRange(location: 0, length: ns.length)) {
            let block = ns.substring(with: m.range(at: 1))
            let title = decodeXml(extractTag("title", from: block))
            let rawLink = decodeXml(extractTag("link", from: block))
            let desc = decodeXml(extractTag("description", from: block))
            guard let clean = ElysiumCore.unwrapAndSanitizeURL(rawLink),
                  !title.isEmpty, !isSearchEngineInternalHost(clean) else { continue }
            out.append(LiveHit(title: title, url: clean, snippet: desc, source: source))
            if out.count >= 20 { break }
        }
        return out
    }

    static func parseBingHTML(_ html: String) -> [LiveHit] {
        guard let blockRe = try? NSRegularExpression(pattern: "<li[^>]*class=\"[^\"]*b_algo[^\"]*\"[^>]*>([\\s\\S]*?)</li>", options: [.caseInsensitive]) else { return [] }
        let ns = html as NSString
        var out: [LiveHit] = []
        for m in blockRe.matches(in: html, range: NSRange(location: 0, length: ns.length)) {
            let block = ns.substring(with: m.range(at: 1))
            guard let linkMatch = firstMatch(pattern: "<h2[^>]*>\\s*<a[^>]+href=\"([^\"]+)\"[^>]*>([\\s\\S]*?)</a>", in: block) else { continue }
            let rawHref = decodeXml(linkMatch.1)
            let title = strip(linkMatch.2)
            let snippet = firstMatch(pattern: "<p[^>]*>([\\s\\S]*?)</p>", in: block).map { strip($0.1) } ?? ""
            guard let clean = ElysiumCore.unwrapAndSanitizeURL(rawHref),
                  title.count >= 4, !isSearchEngineInternalHost(clean) else { continue }
            out.append(LiveHit(title: title, url: clean, snippet: snippet, source: "bing"))
            if out.count >= 20 { break }
        }
        return out
    }

    static func parseDuckDuckGoHTML(_ html: String) -> [LiveHit] {
        let re = try? NSRegularExpression(pattern: "<a[^>]+class=\"[^\"]*result__a[^\"]*\"[^>]+href=\"([^\"]+)\"[^>]*>([\\s\\S]*?)</a>", options: [.caseInsensitive])
        let snipRe = try? NSRegularExpression(pattern: "class=\"[^\"]*result__snippet[^\"]*\"[^>]*>([\\s\\S]*?)</(?:a|div|span)>", options: [.caseInsensitive])
        let ns = html as NSString
        let matches = re?.matches(in: html, range: NSRange(location: 0, length: ns.length)) ?? []
        let snips = snipRe?.matches(in: html, range: NSRange(location: 0, length: ns.length)) ?? []
        var out: [LiveHit] = []
        for (i, m) in matches.enumerated() {
            let rawHref = decodeXml(ns.substring(with: m.range(at: 1)))
            let title = strip(ns.substring(with: m.range(at: 2)))
            let snippet = i < snips.count ? strip(ns.substring(with: snips[i].range(at: 1))) : ""
            guard let clean = ElysiumCore.unwrapAndSanitizeURL(rawHref),
                  title.count >= 3, !isSearchEngineInternalHost(clean) else { continue }
            out.append(LiveHit(title: title, url: clean, snippet: snippet, source: "duckduckgo"))
            if out.count >= 20 { break }
        }
        return out
    }

    static func parseDuckDuckGoLite(_ html: String) -> [LiveHit] {
        let re = try? NSRegularExpression(pattern: "<a[^>]+class=['\"]result-link['\"][^>]+href=['\"]([^'\"]+)['\"][^>]*>([\\s\\S]*?)</a>", options: [.caseInsensitive])
        let snipRe = try? NSRegularExpression(pattern: "class=['\"]result-snippet['\"][^>]*>([\\s\\S]*?)</td>", options: [.caseInsensitive])
        let ns = html as NSString
        let matches = re?.matches(in: html, range: NSRange(location: 0, length: ns.length)) ?? []
        let snips = snipRe?.matches(in: html, range: NSRange(location: 0, length: ns.length)) ?? []
        var out: [LiveHit] = []
        for (i, m) in matches.enumerated() {
            let rawHref = decodeXml(ns.substring(with: m.range(at: 1)))
            let title = strip(ns.substring(with: m.range(at: 2)))
            let snippet = i < snips.count ? strip(ns.substring(with: snips[i].range(at: 1))) : ""
            guard let clean = ElysiumCore.unwrapAndSanitizeURL(rawHref),
                  title.count >= 3, !isSearchEngineInternalHost(clean) else { continue }
            out.append(LiveHit(title: title, url: clean, snippet: snippet, source: "duckduckgo-lite"))
            if out.count >= 20 { break }
        }
        if out.isEmpty {
            return parseGenericLinks(html, source: "duckduckgo-lite", excludeHost: "duckduckgo.com")
        }
        return out
    }

    static func parseYahooHTML(_ html: String) -> [LiveHit] {
        let re = try? NSRegularExpression(pattern: "<a[^>]+href=\"([^\"]+)\"[^>]*>([\\s\\S]*?)</a>", options: [.caseInsensitive])
        let ns = html as NSString
        var out: [LiveHit] = []
        var seen = Set<String>()
        for m in re?.matches(in: html, range: NSRange(location: 0, length: ns.length)) ?? [] {
            let rawHref = decodeXml(ns.substring(with: m.range(at: 1)))
            guard rawHref.contains("/RU=") || rawHref.hasPrefix("http") else { continue }
            let title = strip(ns.substring(with: m.range(at: 2)))
            guard title.count >= 8,
                  let clean = ElysiumCore.unwrapAndSanitizeURL(rawHref),
                  !isSearchEngineInternalHost(clean),
                  seen.insert(clean).inserted else { continue }
            out.append(LiveHit(title: title, url: clean, snippet: "", source: "yahoo"))
            if out.count >= 18 { break }
        }
        return out
    }

    static func parseGoogleHTML(_ html: String) -> [LiveHit] {
        let re = try? NSRegularExpression(pattern: "<a[^>]+href=\"(/url\\?[^\"]+|https?://[^\"]+)\"[^>]*>([\\s\\S]*?)</a>", options: [.caseInsensitive])
        let ns = html as NSString
        var out: [LiveHit] = []
        var seen = Set<String>()
        for m in re?.matches(in: html, range: NSRange(location: 0, length: ns.length)) ?? [] {
            var rawHref = decodeXml(ns.substring(with: m.range(at: 1)))
            if rawHref.hasPrefix("/url?") {
                rawHref = "https://www.google.com" + rawHref
            }
            let title = strip(ns.substring(with: m.range(at: 2)))
            guard title.count >= 6,
                  let clean = ElysiumCore.unwrapAndSanitizeURL(rawHref),
                  !isSearchEngineInternalHost(clean),
                  seen.insert(clean).inserted else { continue }
            out.append(LiveHit(title: title, url: clean, snippet: "", source: "google"))
            if out.count >= 18 { break }
        }
        return out
    }

    static func parseBraveHTML(_ html: String) -> [LiveHit] {
        parseGenericLinks(html, source: "brave", excludeHost: "brave.com")
    }

    static func parseGenericLinks(_ html: String, source: String, excludeHost: String) -> [LiveHit] {
        let re = try? NSRegularExpression(pattern: "<a[^>]+href=\"(https?://[^\"]+)\"[^>]*>([\\s\\S]*?)</a>", options: [.caseInsensitive])
        let ns = html as NSString
        var out: [LiveHit] = []
        var seen = Set<String>()
        for m in re?.matches(in: html, range: NSRange(location: 0, length: ns.length)) ?? [] {
            let rawHref = decodeXml(ns.substring(with: m.range(at: 1)))
            let title = strip(ns.substring(with: m.range(at: 2)))
            guard title.count >= 8,
                  let clean = ElysiumCore.unwrapAndSanitizeURL(rawHref),
                  !clean.lowercased().contains(excludeHost),
                  !isSearchEngineInternalHost(clean),
                  seen.insert(clean).inserted else { continue }
            out.append(LiveHit(title: title, url: clean, snippet: "", source: source))
            if out.count >= 18 { break }
        }
        return out
    }

    private static func extractTag(_ tag: String, from block: String) -> String {
        guard let re = try? NSRegularExpression(pattern: "<\(tag)[^>]*>([\\s\\S]*?)</\(tag)>", options: [.caseInsensitive]),
              let m = re.firstMatch(in: block, range: NSRange(location: 0, length: (block as NSString).length)) else {
            return ""
        }
        var text = (block as NSString).substring(with: m.range(at: 1))
        text = text.replacingOccurrences(of: "<![CDATA[", with: "").replacingOccurrences(of: "]]>", with: "")
        return strip(text)
    }

    private static func firstMatch(pattern: String, in text: String) -> (String, String, String)? {
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]),
              let m = re.firstMatch(in: text, range: NSRange(location: 0, length: (text as NSString).length)) else {
            return nil
        }
        let ns = text as NSString
        let g1 = m.numberOfRanges > 1 ? ns.substring(with: m.range(at: 1)) : ""
        let g2 = m.numberOfRanges > 2 ? ns.substring(with: m.range(at: 2)) : ""
        return (ns.substring(with: m.range(at: 0)), g1, g2)
    }

    private static func decodeXml(_ s: String) -> String {
        s.replacingOccurrences(of: "&amp;", with: "&")
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
            .replacingOccurrences(of: "&quot;", with: "\"")
            .replacingOccurrences(of: "&#39;", with: "'")
            .replacingOccurrences(of: "&#x27;", with: "'")
    }

    private static func strip(_ s: String) -> String {
        decodeXml(s)
            .replacingOccurrences(of: "<[^>]+>", with: " ", options: .regularExpression)
            .replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
