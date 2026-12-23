import XCTest
@testable import ElysiumX2

final class OrganicMeshTests: XCTestCase {
    func testAll55ChannelsAndCapstones56_57ExecuteWithZeroOrphans() {
        let docs = [
            CoreDoc(id: "d1", title: "BM25 Inverted Index Ranking", path: "ElysiumX2/IR", url: "https://example.org/bm25", field: "retrieval", source: "elysiumx2-organic", authority: 0.92, citations: ["d2"], text: "BM25 ranks documents in an inverted index using term frequency saturation and inverse document frequency.", crawledAt: Date().timeIntervalSince1970),
            CoreDoc(id: "d2", title: "PageRank Link Authority Graph", path: "ElysiumX2/Graph", url: "https://example.org/pagerank", field: "retrieval", source: "elysiumx2-organic", authority: 0.85, citations: ["d1"], text: "PageRank computes source authority across crawled web link graphs for organic search ranking.", crawledAt: Date().timeIntervalSince1970),
            CoreDoc(id: "d3", title: "Unrelated Cooking Recipe", path: "ElysiumX2/Food", url: "https://example.org/pasta", field: "web", source: "elysiumx2-organic", authority: 0.40, citations: [], text: "Boil salted water and cook pasta for eight minutes.", crawledAt: Date().timeIntervalSince1970 - 86400 * 120)
        ]
        let core = ElysiumCore(docs: docs, facts: [], gopher: GopherNode(name: "Root", path: "", children: [], documents: []))
        let res = core.search("How does BM25 rank documents in an inverted index?")

        XCTAssertEqual(res.trace.count, 63)
        XCTAssertEqual(res.meshActiveChannelCount, 55)
        XCTAssertEqual(res.orphanChannelCount, 0)
        for ch in 1...55 {
            XCTAssertTrue(res.trace.contains(where: { $0.id == String(ch) && $0.ran }), "Channel \(ch) must execute")
        }
        XCTAssertTrue(res.trace.contains(where: { $0.id == "56" && $0.ran }))
        XCTAssertTrue(res.trace.contains(where: { $0.id == "57" && $0.ran }))
        XCTAssertEqual(res.cards.first?.id, "d1")
        XCTAssertGreaterThan(res.cards.first?.channelScore ?? 0, 0)
        XCTAssertGreaterThan(res.cards.first?.compressionFactor ?? 0, 0)
    }

    func testStandaloneOrganicSearchWorksWithZeroScraping() {
        LiveSearch.wipeScrapeSession()
        XCTAssertNil(LiveSearch.last)

        let tmpFile = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("elysium-test-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tmpFile) }

        let crawler = OrganicCrawler(storageURL: tmpFile)
        let core = ElysiumCore(docs: [], facts: [], gopher: GopherNode(name: "Root", path: "", children: [], documents: []))
        for i in 1...60 {
            crawler.recordVisitedPage(
                url: "https://docs.example.org/rfc-\(i)",
                title: "RFC \(i) Organic Mesh Protocol",
                text: "Self-sovereign organic mesh indexing document number \(i) for BM25 retrieval and directory traversal.",
                links: ["https://docs.example.org/rfc-\((i % 60) + 1)"],
                isPrivate: false,
                into: core
            )
        }

        // Verify persistence reloads cleanly
        let reloaded = OrganicCrawler(storageURL: tmpFile)
        XCTAssertEqual(reloaded.documentCount, 60)
        XCTAssertEqual(reloaded.edgeCount, 60)

        // Verify standalone Organic search returns >= 50 paginated results with ZERO scraping
        let res = core.search("organic mesh BM25 retrieval", maxResults: 250)
        XCTAssertGreaterThanOrEqual(res.cards.count, 50)
        XCTAssertNil(LiveSearch.last)
        XCTAssertTrue(res.cards.allSatisfy(\.isOrganic))
    }

    func testGopherRFC1436ParserAndRobotsPolicy() {
        let menu = "iWelcome to Floodgap\t\terror.host\t1\r\n1Gopher Directory\t/dir\tgopher.floodgap.com\t70\r\nhWeb Link\tURL:https://example.org\terror.host\t70\r\n.\r\n"
        let items = OrganicCrawler.parseGopherMenu(menu)
        XCTAssertEqual(items.count, 3)
        XCTAssertEqual(items[1].gopherURL, "gopher://gopher.floodgap.com/1/dir")
        XCTAssertEqual(items[2].gopherURL, "https://example.org")

        let rules = OrganicCrawler.parseRobotsTxt("User-agent: *\nDisallow: /private/\n")
        XCTAssertFalse(rules.allows("/private/secret"))
        XCTAssertTrue(rules.allows("/public/docs"))
    }

    func testWebCompareEphemeralCookieFreeIsolation() {
        let cfg = LiveSearch.ephemeralConfiguration()
        XCTAssertFalse(cfg.httpShouldSetCookies)
        XCTAssertNil(cfg.httpCookieStorage)
        XCTAssertEqual(cfg.httpCookieAcceptPolicy, .never)
        XCTAssertNil(cfg.urlCache)
    }

    func testEverydayQueryExcludesInternalElysiumDocs() {
        let internalDoc = CoreDoc(
            id: "int-1",
            title: "Internal Bundled Seed",
            path: "Search/Ranking/bm25",
            url: "elysium://gopher/Search/Ranking/bm25",
            field: "retrieval",
            source: "bundled",
            authority: 0.99,
            citations: [],
            text: "How to make money using internal bundled seed documents."
        )
        let webDoc = CoreDoc(
            id: "web-1",
            title: "How to Make Money Online — Practical Guide",
            path: "ElysiumX2/Web/example.org",
            url: "https://example.org/how-to-make-money",
            field: "web",
            source: "elysiumx2-organic",
            authority: 0.80,
            citations: [],
            text: "Practical ways to make money through freelancing, consulting, and small business.",
            crawledAt: Date().timeIntervalSince1970
        )
        let core = ElysiumCore(docs: [internalDoc, webDoc], facts: [], gopher: GopherNode(name: "Root", path: "", children: [], documents: []))
        let res = core.search("how to make money", maxResults: 250, externalOnly: true)
        XCTAssertEqual(res.cards.count, 1)
        XCTAssertEqual(res.cards.first?.url, "https://example.org/how-to-make-money")
        XCTAssertTrue(res.cards.allSatisfy { ElysiumCore.isExternalWebURL($0.url) && !$0.url.lowercased().hasPrefix("elysium://") })
    }

    func testShardedGzipRoundTripAndLearnedLedger() {
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("elysium-xctest-shards-\(UUID().uuidString).json")
        let crawler = OrganicCrawler(storageURL: tmp)
        defer {
            try? FileManager.default.removeItem(at: crawler.shardDirectory)
            try? FileManager.default.removeItem(at: tmp)
        }
        let core = ElysiumCore(docs: [], facts: [], gopher: GopherNode(name: "Root", path: "", children: [], documents: []))
        for i in 1...8 {
            crawler.recordVisitedPage(
                url: "https://site\(i).example.org/doc-\(i)?utm_source=x&fbclid=y#frag",
                title: "Organic Document \(i)",
                text: "Detailed organic document \(i) describing budgeting, consulting, and self-sovereign search indexing.",
                links: ["https://site\(i).example.org/ref-\(i)"],
                isPrivate: false,
                into: core
            )
        }
        crawler.recordFeedbackWeight(forHost: "site1.example.org", useful: true, isPrivate: false)
        crawler.recordFeedbackWeight(forHost: "site2.example.org", useful: true, isPrivate: true)
        XCTAssertTrue(FileManager.default.fileExists(atPath: crawler.manifestURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: crawler.ledgerURL.path))
        let reloaded = OrganicCrawler(storageURL: tmp)
        XCTAssertEqual(reloaded.documentCount, 8)
        XCTAssertGreaterThan(reloaded.learnedWeight(forHost: "site1.example.org"), 1.0)
        XCTAssertEqual(reloaded.learnedWeight(forHost: "site2.example.org"), 1.0, accuracy: 1e-6)
    }

    func testCanonicalURLNormalizationAndSanitizer() {
        let clean = OrganicCrawler.canonicalizeURL("HTTPS://Example.ORG:443/article/?utm_campaign=z&b=2&gclid=123&a=1#top")
        XCTAssertEqual(clean, "https://example.org/article?a=1&b=2")
        XCTAssertNil(ElysiumCore.sanitizeExternalURL("javascript:alert(1)"))
        XCTAssertNil(ElysiumCore.sanitizeExternalURL("data:text/html,hi"))
        XCTAssertNil(ElysiumCore.sanitizeExternalURL("file:///etc/passwd"))
        XCTAssertNil(ElysiumCore.sanitizeExternalURL("elysium://wiki"))
        XCTAssertFalse(ElysiumCore.isSafeNavigationURL("javascript:void(0)"))
        XCTAssertFalse(ElysiumCore.isSafeNavigationURL("file:///tmp/a"))
        XCTAssertTrue(ElysiumCore.isSafeNavigationURL("elysium://wiki"))
    }

    func testDomainDiversityCapMax3PerHost() {
        var cards: [SearchCard] = []
        for i in 1...8 {
            cards.append(SearchCard(id: "w\(i)", title: "Wiki \(i)", path: "p", url: "https://en.wikipedia.org/wiki/Item_\(i)", snippet: "s", hybrid: 10.0 - Double(i) * 0.1, shard: "s0"))
        }
        for i in 1...6 {
            cards.append(SearchCard(id: "o\(i)", title: "Other \(i)", path: "p", url: "https://domain\(i).example.com/page", snippet: "s", hybrid: 5.0 - Double(i) * 0.1, shard: "s0"))
        }
        let capped = ElysiumCore.applyDomainDiversityCap(cards, maxPerHostPerPage: 3, pageSize: 50)
        let firstNineWiki = capped.prefix(9).filter { ElysiumCore.normalizedHost($0.url) == "en.wikipedia.org" }.count
        XCTAssertEqual(firstNineWiki, 3)
        XCTAssertEqual(capped.count, 14)
    }

    func testUniversalOmniboxURLMatrix() {
        XCTAssertEqual(ElysiumCore.classifyInput("anysite.com"), .navigate("https://anysite.com", allowSearchFallback: true))
        XCTAssertEqual(ElysiumCore.classifyInput("www.anysite.com"), .navigate("https://www.anysite.com", allowSearchFallback: true))
        XCTAssertEqual(ElysiumCore.classifyInput("https://anysite.com/path?q=1"), .navigate("https://anysite.com/path?q=1", allowSearchFallback: false))
        XCTAssertEqual(ElysiumCore.classifyInput("http://anysite.com"), .navigate("http://anysite.com", allowSearchFallback: false))
        XCTAssertEqual(ElysiumCore.classifyInput("//anysite.com/docs"), .navigate("https://anysite.com/docs", allowSearchFallback: false))
        XCTAssertEqual(ElysiumCore.classifyInput("localhost:3000"), .navigate("http://localhost:3000", allowSearchFallback: false))
        XCTAssertEqual(ElysiumCore.classifyInput("192.168.1.1"), .navigate("http://192.168.1.1", allowSearchFallback: false))
        XCTAssertEqual(ElysiumCore.classifyInput("127.0.0.1:8080"), .navigate("http://127.0.0.1:8080", allowSearchFallback: false))
        XCTAssertEqual(ElysiumCore.classifyInput("[::1]:8080"), .navigate("http://[::1]:8080", allowSearchFallback: false))
        XCTAssertEqual(ElysiumCore.classifyInput("münchen.de"), .navigate("https://xn--mnchen-3ya.de", allowSearchFallback: true))
        XCTAssertEqual(ElysiumCore.classifyInput("demo.technology"), .navigate("https://demo.technology", allowSearchFallback: true))
        XCTAssertEqual(ElysiumCore.classifyInput("v2.1"), .search("v2.1"))
        XCTAssertEqual(ElysiumCore.classifyInput("3.14"), .search("3.14"))
        XCTAssertEqual(ElysiumCore.classifyInput("Mr. Smith"), .search("Mr. Smith"))
        if case .blocked = ElysiumCore.classifyInput("javascript:alert(1)") {} else { XCTFail("javascript: must be blocked") }
        if case .blocked = ElysiumCore.classifyInput("data:text/html,hi") {} else { XCTFail("data: must be blocked") }
        if case .blocked = ElysiumCore.classifyInput("vbscript:msgbox(1)") {} else { XCTFail("vbscript: must be blocked") }
        if case .blocked = ElysiumCore.classifyInput("file:///etc/passwd") {} else { XCTFail("file:// must be blocked") }
    }

    func testAntiMetadataRedirectUnwrappingAndHeaders() {
        let g = ElysiumCore.unwrapAndSanitizeURL("https://www.google.com/url?q=https://example.org/p%3Fved%3D1%26ei%3D2%26srsltid%3D3%26ok%3Dyes&ved=9")
        XCTAssertEqual(g, "https://example.org/p?ok=yes")
        let d = ElysiumCore.unwrapAndSanitizeURL("https://duckduckgo.com/l/?uddg=https%3A%2F%2Fsite.example.com%2Fa%3Fmsclkid%3D1%26yclid%3D2")
        XCTAssertEqual(d, "https://site.example.com/a")
        var req = URLRequest(url: URL(string: "https://example.org")!)
        req.setValue("Chrome", forHTTPHeaderField: "Sec-CH-UA")
        req.setValue("a=b", forHTTPHeaderField: "Cookie")
        OrganicCrawler.applyAntiMetadataHeaders(to: &req)
        XCTAssertNil(req.value(forHTTPHeaderField: "Sec-CH-UA"))
        XCTAssertNil(req.value(forHTTPHeaderField: "Cookie"))
        XCTAssertEqual(req.value(forHTTPHeaderField: "Accept-Language"), "en-US,en;q=0.9")
        XCTAssertEqual(req.value(forHTTPHeaderField: "Cache-Control"), "no-store")
    }

    func testDohRotationAndProxyParser() {
        let dns = DnsEngine()
        let picks = Set((0..<15).map { _ in dns.nextRotatingResolver().name })
        XCTAssertEqual(picks.count, 15)
        XCTAssertNotNil(OrganicCrawler.parseProxyRelay("socks5://127.0.0.1:9050"))
        XCTAssertNil(OrganicCrawler.parseProxyRelay("ftp://127.0.0.1:21"))
    }
}
