import Foundation

struct SearchResult {
    let query: String
    let result: CoreResult
}

final class SearchCore {
    let engine: ElysiumCore
    let crawler: OrganicCrawler
    let blocklist: [String]
    private(set) var last: CoreResult?
    var isPrivateProvider: () -> Bool = { false }

    init() {
        engine = ElysiumCore.fromBundle()
        crawler = OrganicCrawler()
        crawler.loadInto(engine)
        engine.crawlerStatusProvider = { [weak crawler] in
            crawler?.statusSummary() ?? "organic crawler ready"
        }
        engine.learnedHostWeightProvider = { [weak crawler] host in
            crawler?.learnedWeight(forHost: host) ?? 1.0
        }
        engine.onSearchRanked = { [weak crawler] query, cards, isPrivate in
            crawler?.recordRankingOutcome(query: query, topCards: cards, isPrivate: isPrivate)
        }
        if let url = Bundle.main.url(forResource: "blocklist", withExtension: "json", subdirectory: "core")
            ?? Bundle.main.url(forResource: "blocklist", withExtension: "json"),
           let data = try? Data(contentsOf: url),
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            blocklist = json["domains"] as? [String] ?? []
        } else {
            blocklist = []
        }
        // Web-to-Organic metadata correlation + 100%-local predictive text share the crawler's on-disk directory.
        MetadataCorrelationEngine.shared.shardOwner = crawler
        MetadataCorrelationEngine.shared.attachStorage(crawler.shardDirectory)
        MetadataCorrelationEngine.shared.setPredictiveSink { phrases, domain in
            PredictiveTextRuntime.engine.addPhrases(phrases, domain: domain)
        }
        LiveSearch.configureMetadataHarvest(core: engine, crawler: crawler)
        DispatchQueue.global(qos: .utility).async { [weak self] in
            PredictiveTextRuntime.engine.rebuildFromLocalStores(core: self?.engine)
        }
        // Kick off a background organic seed crawl (robots-compliant HTTPS + RFC 1436 TCP/70)
        // completely independent of external search-engine scrapers.
        DispatchQueue.global(qos: .background).async { [weak self] in
            guard let self else { return }
            _ = self.crawler.crawlSeeds(into: self.engine, maxPages: 6, timeoutPerFetch: 3.0)
        }
        crawler.startIdleSpider(into: engine, intervalSeconds: 240) { [weak self] in
            self?.isPrivateProvider() ?? false
        }
    }

    func search(_ query: String, maxResults: Int = 250, isPrivate: Bool = false) -> SearchResult {
        let res = engine.search(query, maxResults: maxResults, externalOnly: true, isPrivate: isPrivate)
        last = res
        return SearchResult(query: query, result: res)
    }

    func crawlAndSearch(_ query: String, maxResults: Int = 250, isPrivate: Bool = false) -> SearchResult {
        _ = crawler.crawlForQuery(query, into: engine, maxHops: 2, maxPages: 24, timeoutPerFetch: 3.5, isPrivate: isPrivate)
        let res = engine.search(query, maxResults: maxResults, externalOnly: true, isPrivate: isPrivate)
        last = res
        return SearchResult(query: query, result: res)
    }

    func recordVisitedPage(url: String, title: String, text: String, links: [String], isPrivate: Bool = false) {
        _ = crawler.recordVisitedPage(url: url, title: title, text: text, links: links, isPrivate: isPrivate, into: engine)
    }

    func autocomplete(_ prefix: String) -> [String] { engine.autocomplete(prefix) }

    func recordFeedback(_ id: String, useful: Bool, isPrivate: Bool = false) {
        guard !isPrivate else { return }
        engine.recordFeedback(id, useful: useful)
        if let doc = engine.allDocs().first(where: { $0.id == id }) {
            let host = ElysiumCore.normalizedHost(doc.url)
            if !host.isEmpty {
                crawler.recordFeedbackWeight(forHost: host, useful: useful, isPrivate: false)
            }
        }
    }

    /// Click-feedback learning into Capstone 56 and Capstone 57 ledger (strictly skipped in Private Mode).
    func recordClick(url: String, isPrivate: Bool) {
        guard !isPrivate else { return }
        guard let canonical = ElysiumCore.unwrapAndSanitizeURL(url) else { return }
        let host = ElysiumCore.normalizedHost(canonical)
        if !host.isEmpty {
            crawler.recordFeedbackWeight(forHost: host, useful: true, isPrivate: false)
        }
        if let doc = engine.allDocs().first(where: { $0.url == canonical || ElysiumCore.normalizedHost($0.url) == host }) {
            engine.recordFeedback(doc.id, useful: true)
        }
    }

    func gopher(_ path: String) -> (menus: [GopherNode], documents: [CoreDoc]) { engine.gopherList(path) }

    func statusJSON() -> String {
        let r = last
        let obj: [String: Any] = [
            "model": "1 + 5 + 55 + 2",
            "organicDocs": engine.organicDocumentCount,
            "crawler": crawler.statusSummary(),
            "proxyRelay": OrganicCrawler.currentProxyRelay.isEmpty ? "direct" : OrganicCrawler.currentProxyRelay,
            "lastQuery": r?.inquiry ?? "",
            "decisionStatus": r?.decisionStatus ?? "idle",
            "meshActiveChannels": r?.meshActiveChannelCount ?? 55,
            "orphanChannels": r?.orphanChannelCount ?? 0,
            "capstone56Delta": r?.capstone56Delta ?? 0,
            "capstone57Applied": r?.capstone57Applied ?? false,
            "fluxConverged": r?.fluxConverged ?? false,
            "traceCount": r?.trace.count ?? 0,
            "heatmapCells": r?.heatmap.count ?? 0,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: .prettyPrinted),
              let text = String(data: data, encoding: .utf8) else { return "{}" }
        return text
    }
}
