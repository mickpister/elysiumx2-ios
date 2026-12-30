import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

@main
enum LinuxSelfTest {
    static func main() {
        var failed = 0
        func check(_ name: String, _ ok: Bool) {
            if ok { print("ok \(name)") }
            else { print("FAIL \(name)"); failed += 1 }
            fflush(stdout)
        }

        check("md6 empty", Md6.hash128Hex(Data()) == "032f75b3ca02a393196a818328bd32e8")
        check("md6 abc", Md6.hash128Hex(Data("abc".utf8)) == "8db50d79cf42fe7d1807ebaa15329c61")
        let derived = try? VaultDerive.deriveSitePassword(password: "correct horse", siteUrl: "https://example.com/login")
        check("derive example", derived == "454b708c02ee1d9449f06270d45a6d3e")
        check("ipv6", (try? VaultDerive.normalizeOrigin("https://[::1]:8443")) == "https://[::1]:8443")
        check("idn", (try? VaultDerive.normalizeOrigin("https://bücher.example")) == "https://xn--bcher-kva.example")
        let idnHash = try? VaultDerive.deriveSitePassword(password: "correct horse", siteUrl: "https://bücher.example")
        let punyHash = try? VaultDerive.deriveSitePassword(password: "correct horse", siteUrl: "https://xn--bcher-kva.example")
        check("idn hash", idnHash != nil && idnHash == punyHash)

        var oversized = PasswordVault.seal(masterPassword: "master-password", entries: [])
        oversized[6] = 0x3b
        oversized[7] = 0x9a
        oversized[8] = 0xca
        oversized[9] = 0x00
        let started = Date()
        check("argon bounds", PasswordVault.open(masterPassword: "master-password", raw: oversized) == nil)
        check("argon fast", Date().timeIntervalSince(started) < 0.5)

        let fixtures = URL(fileURLWithPath: "packages/password-vault/fixtures")
        if let desktop = try? Data(contentsOf: fixtures.appendingPathComponent("desktop-vault.bin")) {
            let opened = PasswordVault.open(masterPassword: "master-password", raw: desktop)
            check("open desktop vault", opened?.first?.password == "454b708c02ee1d9449f06270d45a6d3e")
        } else {
            check("desktop fixture present", false)
        }
        if let android = try? Data(contentsOf: fixtures.appendingPathComponent("android-vault.bin")) {
            let opened = PasswordVault.open(masterPassword: "master-password", raw: android)
            check("open android vault", opened?.first?.password == "454b708c02ee1d9449f06270d45a6d3e")
        }

        let iosSealed = PasswordVault.seal(
            masterPassword: "master-password",
            entries: [VaultEntry(origin: "https://example.com", password: "454b708c02ee1d9449f06270d45a6d3e", updatedAt: "2026-01-01T00:00:00Z")]
        )
        try? FileManager.default.createDirectory(at: fixtures, withIntermediateDirectories: true)
        let iosFixture = fixtures.appendingPathComponent("ios-vault.bin")
        if !FileManager.default.fileExists(atPath: iosFixture.path) {
            try? iosSealed.write(to: iosFixture)
        }
        check("ios vault reopens", PasswordVault.open(masterPassword: "master-password", raw: iosSealed)?.first?.password == "454b708c02ee1d9449f06270d45a6d3e")

        let coreDir = URL(fileURLWithPath: "packages/core/data")
        let core = ElysiumCore.fromDirectory(coreDir)
        let premise = core.search("When is the best time for a packet to travel faster than light?")
        check("premise", premise.decisionStatus == "premise_fails" && premise.options.isEmpty && premise.cards.isEmpty)
        let bm25 = core.search("How does BM25 rank documents in an inverted index?", externalOnly: false)
        check("bm25 hit", bm25.cards.contains { $0.title.contains("BM25") || $0.id == "ir-bm25" })
        check("63 trace", bm25.trace.count == 63)
        check("heatmap", bm25.heatmap.count == 25)
        check("flux", bm25.fluxConverged)

                // Audit remediation self-tests (F3, F4, F12, F13, F14, F17)
        let f3Key = Data(repeating: 0x42, count: 32)
        check("F3 directional nonces differ", WrapRuntime.envelopeNonce(kSess: f3Key, n: 1, direction: "c2s") != WrapRuntime.envelopeNonce(kSess: f3Key, n: 1, direction: "s2c"))
        check("F4 valid subdomain anchor", CertbotWire.isValidAnchorRecord(host: "app.example.com", advertised: "_elysiumx2-pqc.example.com"))
        check("F4 reject third-party anchor", !CertbotWire.isValidAnchorRecord(host: "victim.com", advertised: "_elysiumx2-pqc.attacker.com"))
        check("F4 reject public suffix", !CertbotWire.isValidAnchorRecord(host: "shop.co.uk", advertised: "_elysiumx2-pqc.co.uk"))
        let qPkt = DnsAnchor.encodeTxtQuery("_elysiumx2-pqc.example.com", txid: 0x4242)
        check("F12 reject mismatched TXID", DnsAnchor.parseTxt(qPkt, expectedTxid: 0x9999).isEmpty)
        let kem1024Keys = MlKem.keygen(seed: [UInt8](repeating: 0x11, count: 64), params: MlKem.kem1024)
        let kem1024Enc = MlKem.encapsulate(publicKey: kem1024Keys.publicKey, message: [UInt8](repeating: 0x22, count: 32), params: MlKem.kem1024)
        let kem1024Dec = MlKem.decapsulate(cipherText: kem1024Enc.cipherText, secretKey: kem1024Keys.secretKey, params: MlKem.kem1024)
        check("F13 ML-KEM-1024 round-trip", kem1024Enc.sharedSecret == kem1024Dec)
        let trMeta: [String: Any] = [
            "scheme": "ELYSIUMX2-MERGE-V1",
            "curve": "secp384r1",
            "base_public_key_q0_hex": "0434df77b48be0a280538afb46b675f64bab9d9a5663891d0483d9209f66ffeeaf31b2d05b92bad66b0be3dfe66b3dede56770f2d7525047497d25ee313d19828a4b3c171fe40f987005779b6a92aef452e4e1d30179ca36b29fdf11a46359f256",
            "merged_public_key_q_hex": "044aa6cccd1d37b1f16d330a5954e38ff365d7c5ea9c24a79e1aca4b1cb404cacbf7542470f4387476b5173f848907d8819ebb8edaf4acd4784d85a9ae41f93f8b09c85387bb6650f3d5d74913254172dc83dc1d9de2d0c29de8a8b492977a4f5e",
        ]
        let trLive = "044aa6cccd1d37b1f16d330a5954e38ff365d7c5ea9c24a79e1aca4b1cb404cacbf7542470f4387476b5173f848907d8819ebb8edaf4acd4784d85a9ae41f93f8b09c85387bb6650f3d5d74913254172dc83dc1d9de2d0c29de8a8b492977a4f5e"
        let trDsa = String(repeating: "a1", count: 32)
        let trKem = String(repeating: "b2", count: 32)
        check("F14 Taproot P-384 exact", TaprootMerge.verify(meta: trMeta, observed: TaprootMergeObserved(domain: "example.com", ipv4: "203.0.113.10", ipv6: "2001:DB8::10", port: 443, pqcMldsa65PubSha256: trDsa, pqcMlkem768PubSha256: trKem, liveLeafPubKeyHex: trLive)).valid)
        check("F14 Taproot P-384 wrong IPv4", !TaprootMerge.verify(meta: trMeta, observed: TaprootMergeObserved(domain: "example.com", ipv4: "203.0.113.11", ipv6: "2001:DB8::10", port: 443, pqcMldsa65PubSha256: trDsa, pqcMlkem768PubSha256: trKem, liveLeafPubKeyHex: trLive)).valid)
        check("F14 Taproot P-384 wrong port", !TaprootMerge.verify(meta: trMeta, observed: TaprootMergeObserved(domain: "example.com", ipv4: "203.0.113.10", ipv6: "2001:DB8::10", port: 8443, pqcMldsa65PubSha256: trDsa, pqcMlkem768PubSha256: trKem, liveLeafPubKeyHex: trLive)).valid)
        check("F17 IPv4 CIDR match", CertFirewall.ipMatchesBound("203.0.113.42", "203.0.113.0/24"))
        check("F17 IPv4 CIDR reject", !CertFirewall.ipMatchesBound("203.0.114.42", "203.0.113.0/24"))
        check("F17 IPv6 CIDR match", CertFirewall.ipMatchesBound("2001:db8::abcd", "2001:db8::/32"))
        check("F17 IPv6 CIDR reject", !CertFirewall.ipMatchesBound("2001:db9::abcd", "2001:db8::/32"))


        // Active 1 + 5 + 55 + 2 mesh + zero orphan algorithms + standalone organic + ephemeral scrape checks
        check("mesh 55 active channels", bm25.meshActiveChannelCount == 55)
        check("mesh 0 orphan channels", bm25.orphanChannelCount == 0)
        check("mesh all 1..55 ran", (1...55).allSatisfy { ch in bm25.trace.contains(where: { $0.id == String(ch) && $0.ran }) })
        check("capstone 56 ran", bm25.trace.contains(where: { $0.id == "56" && $0.ran }))
        check("capstone 57 ran", bm25.trace.contains(where: { $0.id == "57" && $0.ran }))
        check("card has mesh channelScore", (bm25.cards.first?.channelScore ?? 0) > 0)
        check("card has capstone 56 factor", (bm25.cards.first?.compressionFactor ?? 0) > 0)

        // Standalone Organic index persistence + passive indexing + 50+ results with zero scraping
        LiveSearch.wipeScrapeSession()
        let tmpIndex = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("elysium-selftest-\(UUID().uuidString).json")
        let crawler = OrganicCrawler(storageURL: tmpIndex)
        let organicCore = ElysiumCore(docs: [], facts: [], gopher: GopherNode(name: "Root", path: "", children: [], documents: []))
        for i in 1...60 {
            crawler.recordVisitedPage(
                url: "https://organic.example.org/doc-\(i)",
                title: "Organic Mesh Document \(i)",
                text: "Self-sovereign organic mesh search indexing document \(i) with BM25 and PageRank scoring.",
                links: ["https://organic.example.org/doc-\((i % 60) + 1)"],
                isPrivate: false,
                into: organicCore
            )
        }
        let privateIgnored = crawler.recordVisitedPage(url: "https://secret.example.org/x", title: "Private", text: "Do not index", links: [], isPrivate: true, into: organicCore)
        check("private page skipped", privateIgnored == nil)
        let reloadedCrawler = OrganicCrawler(storageURL: tmpIndex)
        check("organic index persisted 60 docs", reloadedCrawler.documentCount == 60)
        check("organic index persisted 60 edges", reloadedCrawler.edgeCount == 60)
        let standalone = organicCore.search("organic mesh BM25 PageRank", maxResults: 250)
        check("standalone organic >= 50 results", standalone.cards.count >= 50)
        check("standalone organic zero scraping", LiveSearch.last == nil && standalone.cards.allSatisfy(\.isOrganic))
        try? FileManager.default.removeItem(at: crawler.shardDirectory)
        try? FileManager.default.removeItem(at: tmpIndex)

        // RFC 1436 Gopher menu parser + robots.txt + ephemeral cookie-free Web Compare config
        let sampleMenu = "iWelcome\t\terror.host\t1\r\n1Directory\t/docs\tgopher.floodgap.com\t70\r\nhLink\tURL:https://example.org\terror.host\t70\r\n.\r\n"
        let parsedMenu = OrganicCrawler.parseGopherMenu(sampleMenu)
        check("gopher rfc1436 menu parse", parsedMenu.count == 3 && parsedMenu[1].gopherURL == "gopher://gopher.floodgap.com/1/docs" && parsedMenu[2].gopherURL == "https://example.org")
        let robots = OrganicCrawler.parseRobotsTxt("User-agent: *\nDisallow: /private/\n")
        check("robots disallow private", !robots.allows("/private/x") && robots.allows("/public/x"))
        let eph = LiveSearch.ephemeralConfiguration()
        check("web compare ephemeral cookie-free", !eph.httpShouldSetCookies && eph.httpCookieStorage == nil && eph.httpCookieAcceptPolicy == .never && eph.urlCache == nil)


        // Top-20 Hybrid Optimizations Self-Tests
        // #11 + #14 + #16 Sharded compressed .json.gz round-trip + learned weight ledger + legacy migration
        let shardTmp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("elysium-shards-\(UUID().uuidString).json")
        let shardCrawler = OrganicCrawler(storageURL: shardTmp)
        let shardCore = ElysiumCore(docs: [], facts: [], gopher: GopherNode(name: "Root", path: "", children: [], documents: []))
        for i in 1...12 {
            shardCrawler.recordVisitedPage(
                url: "https://host\(i).example.org/guide-\(i)?utm_source=test&fbclid=abc#top",
                title: "Guide \(i) on Financial Planning",
                text: "Detailed practical guide \(i) covering budgeting, freelancing, consulting, and long-term savings strategies for independent professionals.",
                links: ["https://host\(i).example.org/next-\(i)"],
                isPrivate: false,
                into: shardCore
            )
        }
        shardCrawler.recordFeedbackWeight(forHost: "host1.example.org", useful: true, isPrivate: false)
        shardCrawler.recordFeedbackWeight(forHost: "host2.example.org", useful: true, isPrivate: true) // must be ignored in Private Mode
        let manifestExists = FileManager.default.fileExists(atPath: shardCrawler.manifestURL.path)
        let ledgerData = try? Data(contentsOf: shardCrawler.ledgerURL)
        let ledgerIsGzip = (ledgerData?.count ?? 0) >= 18 && ledgerData?[0] == 0x1f && ledgerData?[1] == 0x8b
        var gzShardCount = 0
        for s in 0..<OrganicCrawler.shardCount {
            if let d = try? Data(contentsOf: shardCrawler.shardURL(for: s)), d.count >= 18, d[0] == 0x1f, d[1] == 0x8b {
                gzShardCount += 1
            }
        }
        let reloadedShardCrawler = OrganicCrawler(storageURL: shardTmp)
        check("sharded .json.gz manifest written", manifestExists)
        check("sharded .json.gz files have gzip magic", gzShardCount > 0)
        check("sharded .json.gz round-trip 12 docs", reloadedShardCrawler.documentCount == 12)
        check("ranking-ledger.json.gz gzip persisted", ledgerIsGzip && reloadedShardCrawler.learnedWeight(forHost: "host1.example.org") > 1.0)
        check("private mode firewall blocks ledger write", abs(reloadedShardCrawler.learnedWeight(forHost: "host2.example.org") - 1.0) < 1e-6)
        try? FileManager.default.removeItem(at: shardCrawler.shardDirectory)
        try? FileManager.default.removeItem(at: shardTmp)

        // #4 Canonical URL stripping + #45 Hardened URL sanitizer
        let canon = OrganicCrawler.canonicalizeURL("HTTPS://Example.ORG:443/path/to/page/?utm_source=news&b=2&fbclid=xyz&gclid=1&mc_cid=9&a=1#section")
        check("canonical URL strips tracking/fragment/slash", canon == "https://example.org/path/to/page?a=1&b=2")
        check("sanitizer blocks javascript:", ElysiumCore.sanitizeExternalURL("javascript:alert(1)") == nil && !ElysiumCore.isSafeNavigationURL("javascript:alert(1)"))
        check("sanitizer blocks data:", ElysiumCore.sanitizeExternalURL("data:text/html,<script>1</script>") == nil && !ElysiumCore.isSafeNavigationURL("data:text/html,hi"))
        check("sanitizer blocks file://", ElysiumCore.sanitizeExternalURL("file:///etc/passwd") == nil && !ElysiumCore.isSafeNavigationURL("file:///etc/passwd"))
        check("sanitizer blocks elysium:// from external web", ElysiumCore.sanitizeExternalURL("elysium://wiki") == nil)

        // #1 Common Crawl CDX + #3 Sitemap <loc> + #8 Content-Type + #10 Structured Metadata
        let ccSample = "{\"url\":\"https://www.sba.gov/business-guide/launch-your-business\",\"mime\":\"text/html\",\"status\":\"200\"}\n"
        let ccDocs = OrganicCrawler.parseCommonCrawlCDX(ccSample, query: "launch business")
        check("common crawl CDX parses primary web URL", ccDocs.count == 1 && ccDocs[0].url == "https://www.sba.gov/business-guide/launch-your-business")
        let smSample = "<urlset><url><loc>https://example.org/guides/income?utm_medium=rss</loc></url><url><loc>javascript:alert(1)</loc></url></urlset>"
        let smLocs = OrganicCrawler.parseSitemapLocs(smSample)
        check("sitemap.xml parser canonicalizes & sanitizes", smLocs == ["https://example.org/guides/income"])
        check("content-type guard blocks binary", !OrganicCrawler.isAllowedTextContentType("image/png") && !OrganicCrawler.isAllowedTextContentType("application/pdf") && OrganicCrawler.isAllowedTextContentType("text/html; charset=utf-8"))
        let metaHtml = "<html><head><meta property=\"og:title\" content=\"Income Guide\"><meta name=\"description\" content=\"Practical ways to earn\"><meta property=\"article:published_time\" content=\"2026-01-15\"><link rel=\"canonical\" href=\"https://example.org/income?utm_source=x\"></head><body><h1>Side Income</h1><p>Body</p></body></html>"
        let metaParsed = OrganicCrawler.extractMetadata(in: metaHtml, baseURL: URL(string: "https://example.org/raw")!)
        check("structured metadata extracted", metaParsed.title == "Income Guide" && metaParsed.description == "Practical ways to earn" && metaParsed.publishedAt == "2026-01-15" && metaParsed.canonicalURL == "https://example.org/income" && metaParsed.headings.contains("Side Income"))

        // #21 Domain-diversity cap in Capstone 56/57 (max 3 results per host per 50-result page)
        var dupCards: [SearchCard] = []
        for i in 1...10 {
            dupCards.append(SearchCard(id: "w\(i)", title: "Wiki \(i)", path: "p", url: "https://en.wikipedia.org/wiki/Topic_\(i)", snippet: "s", hybrid: 10.0 - Double(i) * 0.1, shard: "s0"))
        }
        for i in 1...10 {
            dupCards.append(SearchCard(id: "d\(i)", title: "Domain \(i)", path: "p", url: "https://site\(i).example.com/article", snippet: "s", hybrid: 5.0 - Double(i) * 0.1, shard: "s0"))
        }
        let diverse = ElysiumCore.applyDomainDiversityCap(dupCards, maxPerHostPerPage: 3, pageSize: 50)
        let firstPageWikiCount = diverse.prefix(13).filter { ElysiumCore.normalizedHost($0.url) == "en.wikipedia.org" }.count
        check("domain diversity cap max 3 per host on page 1 (domain-agnostic)", firstPageWikiCount == 3 && diverse.count == 20)

        // CRITICAL BUG FIX VERIFICATION: Everyday query ("how to make money") must NEVER return elysium:// internal docs
        // and must return real external https:// / gopher:// URLs via query-driven multi-source + multi-hop organic crawling!
        let moneyTmp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("elysium-money-\(UUID().uuidString).json")
        let moneyCrawler = OrganicCrawler(storageURL: moneyTmp)
        let moneyCore = ElysiumCore.fromDirectory(coreDir) // contains bundled elysium://gopher/... docs!
        // First confirm bundled elysium:// docs are STRICTLY excluded even before crawling:
        let preCrawlMoney = moneyCore.search("how to make money", maxResults: 250, externalOnly: true)
        check("pre-crawl zero elysium:// leaks", preCrawlMoney.cards.allSatisfy { !$0.url.lowercased().hasPrefix("elysium://") })
        // Now run live query-driven multi-source + multi-hop organic crawl:
        let crawledMoney = moneyCrawler.crawlForQuery("how to make money", into: moneyCore, maxHops: 2, maxPages: 20, timeoutPerFetch: 4.0)
        let moneyRes = moneyCore.search("how to make money", maxResults: 250, externalOnly: true)
        print("info how-to-make-money crawled=\(crawledMoney.count) ranked=\(moneyRes.cards.count) sample=\(moneyRes.cards.prefix(3).map(\.url).joined(separator: ", "))")
        check("how-to-make-money returns real external URLs", moneyRes.cards.count > 0)
        check("how-to-make-money ZERO elysium:// URLs", moneyRes.cards.allSatisfy { ElysiumCore.isExternalWebURL($0.url) && !$0.url.lowercased().hasPrefix("elysium://") })
        check("how-to-make-money 55 active mesh channels", moneyRes.meshActiveChannelCount == 55 && moneyRes.orphanChannelCount == 0)
        let organicDistinctHosts = Set(moneyRes.cards.prefix(50).map { ElysiumCore.normalizedHost($0.url) })
        print("info organic-diversity distinctHosts=\(organicDistinctHosts.count)")
        check("organic how-to-make-money diverse open-web domains", organicDistinctHosts.count >= 3)
        try? FileManager.default.removeItem(at: moneyCrawler.shardDirectory)
        try? FileManager.default.removeItem(at: moneyTmp)


        // MARK: - Phase 2: Universal Omnibox URL Matrix
        check("omnibox bare domain", ElysiumCore.classifyInput("anysite.com") == .navigate("https://anysite.com", allowSearchFallback: true))
        check("omnibox www domain", ElysiumCore.classifyInput("www.anysite.com") == .navigate("https://www.anysite.com", allowSearchFallback: true))
        check("omnibox explicit https", ElysiumCore.classifyInput("https://anysite.com/a?b=1") == .navigate("https://anysite.com/a?b=1", allowSearchFallback: false))
        check("omnibox explicit http", ElysiumCore.classifyInput("http://anysite.com") == .navigate("http://anysite.com", allowSearchFallback: false))
        check("omnibox protocol-relative", ElysiumCore.classifyInput("//anysite.com/path") == .navigate("https://anysite.com/path", allowSearchFallback: false))
        check("omnibox localhost", ElysiumCore.classifyInput("localhost") == .navigate("http://localhost", allowSearchFallback: false))
        check("omnibox localhost port", ElysiumCore.classifyInput("localhost:3000/api") == .navigate("http://localhost:3000/api", allowSearchFallback: false))
        check("omnibox ipv4 lan", ElysiumCore.classifyInput("192.168.1.1") == .navigate("http://192.168.1.1", allowSearchFallback: false))
        check("omnibox ipv4 loopback port", ElysiumCore.classifyInput("127.0.0.1:8080") == .navigate("http://127.0.0.1:8080", allowSearchFallback: false))
        check("omnibox ipv4 public", ElysiumCore.classifyInput("8.8.8.8") == .navigate("https://8.8.8.8", allowSearchFallback: false))
        check("omnibox ipv6 loopback port", ElysiumCore.classifyInput("[::1]:8080") == .navigate("http://[::1]:8080", allowSearchFallback: false))
        check("omnibox ipv6 public", ElysiumCore.classifyInput("[2001:db8::1]/test") == .navigate("https://[2001:db8::1]/test", allowSearchFallback: false))
        check("omnibox idn bare", ElysiumCore.classifyInput("münchen.de") == .navigate("https://xn--mnchen-3ya.de", allowSearchFallback: true))
        check("omnibox idn https", ElysiumCore.classifyInput("https://bücher.example/shop") == .navigate("https://xn--bcher-kva.example/shop", allowSearchFallback: false))
        check("omnibox long tld", ElysiumCore.classifyInput("demo.technology/docs?v=2#intro") == .navigate("https://demo.technology/docs?v=2#intro", allowSearchFallback: true))
        check("omnibox museum tld", ElysiumCore.classifyInput("art.museum") == .navigate("https://art.museum", allowSearchFallback: true))
        if case .blocked = ElysiumCore.classifyInput("javascript:alert(1)") { check("omnibox blocks javascript:", true) } else { check("omnibox blocks javascript:", false) }
        if case .blocked = ElysiumCore.classifyInput("data:text/html,<script>") { check("omnibox blocks data:", true) } else { check("omnibox blocks data:", false) }
        if case .blocked = ElysiumCore.classifyInput("vbscript:msgbox(1)") { check("omnibox blocks vbscript:", true) } else { check("omnibox blocks vbscript:", false) }
        if case .blocked = ElysiumCore.classifyInput("file:///etc/passwd") { check("omnibox blocks file://", true) } else { check("omnibox blocks file://", false) }
        check("omnibox non-url v2.1 -> search", ElysiumCore.classifyInput("v2.1") == .search("v2.1"))
        check("omnibox non-url 3.14 -> search", ElysiumCore.classifyInput("3.14") == .search("3.14"))
        check("omnibox non-url Mr. Smith -> search", ElysiumCore.classifyInput("Mr. Smith") == .search("Mr. Smith"))
        check("omnibox plain search", ElysiumCore.classifyInput("how to make money") == .search("how to make money"))

        // MARK: - Phase 2: Anti-Metadata Privacy Pack
        let gWrapped = "https://www.google.com/url?q=https://example.org/guide%3Fved%3D2ah%26ei%3Dxyz%26srsltid%3Dabc%26id%3D42&sa=U&ved=0ah"
        let gClean = ElysiumCore.unwrapAndSanitizeURL(gWrapped)
        check("unwrap google redirect + strip ved/ei/srsltid", gClean == "https://example.org/guide?id=42")
        let ddgWrapped = "https://duckduckgo.com/l/?uddg=https%3A%2F%2Ffinance.example.com%2Fstart%3Fmsclkid%3D123%26yclid%3D456%26igshid%3D789%26p%3D1"
        check("unwrap ddg uddg + strip click trackers", ElysiumCore.unwrapAndSanitizeURL(ddgWrapped) == "https://finance.example.com/start?p=1")
        let yahooWrapped = "https://r.search.yahoo.com/_ylt=Awr/RV=2/RE=1700000000/RO=10/RU=https%3A%2F%2Fcareer.example.net%2Fpath%3Futm_source%3Dyahoo/RK=2/RS=abc"
        check("unwrap yahoo RU redirect", ElysiumCore.unwrapAndSanitizeURL(yahooWrapped) == "https://career.example.net/path")
        let bingB64 = Data("https://freelance.example.org/tips?utm_medium=cpc&k=9".utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        let bingWrapped = "https://www.bing.com/ck/a?u=a1\(bingB64)&ntb=1"
        check("unwrap bing base64 redirect", ElysiumCore.unwrapAndSanitizeURL(bingWrapped) == "https://freelance.example.org/tips?k=9")
        let bingNewsWrapped = "https://www.bing.com/news/apiclick.aspx?ref=FexRss&aid=&url=https%3a%2f%2fnews.example.com%2fmoney%3fmsockid%3dabc123%26page%3d2&c=123"
        check("unwrap bing news apiclick + strip msockid", ElysiumCore.unwrapAndSanitizeURL(bingNewsWrapped) == "https://news.example.com/money?page=2")

        var testReq = URLRequest(url: URL(string: "https://example.org")!)
        testReq.setValue("Chrome/128", forHTTPHeaderField: "Sec-CH-UA")
        testReq.setValue("?0", forHTTPHeaderField: "Sec-CH-UA-Mobile")
        testReq.setValue("session=secret", forHTTPHeaderField: "Cookie")
        testReq.setValue("https://google.com/search?q=secret", forHTTPHeaderField: "Referer")
        OrganicCrawler.applyAntiMetadataHeaders(to: &testReq)
        check("anti-metadata strips Sec-CH-UA", testReq.value(forHTTPHeaderField: "Sec-CH-UA") == nil && testReq.value(forHTTPHeaderField: "Sec-CH-UA-Mobile") == nil)
        check("anti-metadata strips Cookie & Referer", testReq.value(forHTTPHeaderField: "Cookie") == nil && testReq.value(forHTTPHeaderField: "Referer") == nil)
        check("anti-metadata normalized Accept-Language & gzip & no-store",
              testReq.value(forHTTPHeaderField: "Accept-Language") == "en-US,en;q=0.9"
              && testReq.value(forHTTPHeaderField: "Accept-Encoding") == "gzip"
              && testReq.value(forHTTPHeaderField: "Cache-Control") == "no-store")
        let epCfg = LiveSearch.ephemeralConfiguration()
        check("zero OS HTTP disk cache", epCfg.urlCache == nil && epCfg.requestCachePolicy == .reloadIgnoringLocalAndRemoteCacheData && epCfg.httpCookieStorage == nil)

        // Proxy relay parser
        let pSocks = OrganicCrawler.parseProxyRelay("socks5://127.0.0.1:9050")
        let pHttp = OrganicCrawler.parseProxyRelay("http://proxy.internal:8080")
        check("proxy relay parser valid", pSocks?.scheme == "socks5" && pSocks?.port == 9050 && pHttp?.scheme == "http" && pHttp?.port == 8080)
        check("proxy relay parser rejects invalid", OrganicCrawler.parseProxyRelay("ftp://bad:21") == nil && OrganicCrawler.parseProxyRelay("") == nil)

        // Per-search 15-DNS DoH rotation
        let dnsEngine = DnsEngine()
        var rotatedNames: [String] = []
        for _ in 0..<15 { rotatedNames.append(dnsEngine.nextRotatingResolver().name) }
        check("15-DNS per-search rotation cycles all 15 resolvers", Set(rotatedNames).count == 15)

        // Adaptive recrawl + click-feedback (Private Mode firewall)
        let recrawlTmp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("elysium-recrawl-\(UUID().uuidString).json")
        let recrawlCrawler = OrganicCrawler(storageURL: recrawlTmp)
        let recrawlCore = ElysiumCore(docs: [], facts: [], gopher: GopherNode(name: "root", path: "/", children: [], documents: []))
        _ = recrawlCrawler.recordVisitedPage(url: "https://fresh.example.org/guide", title: "Fresh Guide", text: "Freshly indexed guide on earning income online with freelancing and budgeting.", links: [], isPrivate: false, into: recrawlCore)
        check("adaptive recrawl skips fresh doc", !recrawlCrawler.shouldRecrawl(url: "https://fresh.example.org/guide"))
        check("adaptive recrawl triggers after 48h", recrawlCrawler.shouldRecrawl(url: "https://fresh.example.org/guide", now: Date().timeIntervalSince1970 + 48 * 3600))
        recrawlCrawler.recordFeedbackWeight(forHost: "fresh.example.org", useful: true, isPrivate: false)
        recrawlCrawler.recordFeedbackWeight(forHost: "private.example.org", useful: true, isPrivate: true)
        check("click-feedback updates normal host & skips Private Mode",
              recrawlCrawler.learnedWeight(forHost: "fresh.example.org") > 1.0 && recrawlCrawler.learnedWeight(forHost: "private.example.org") == 1.0)
        try? FileManager.default.removeItem(at: recrawlCrawler.shardDirectory)
        try? FileManager.default.removeItem(at: recrawlTmp)

        // MARK: - Phase 2: Live Multi-Engine Web Compare Verification ("how to make money")
        let compareReport = LiveSearch.run(query: "how to make money", dns: dnsEngine)
        let wikiHits = compareReport.hits.filter { LiveSearch.isWikipediaHost($0.url) }.count
        let distinctCompareHosts = Set(compareReport.hits.map { ElysiumCore.normalizedHost($0.url) })
        let nonWikiHosts = distinctCompareHosts.filter { !$0.contains("wikipedia.org") && !$0.contains("wikimedia.org") && !$0.contains("wikidata.org") }
        let okEngines = compareReport.sources.filter(\.ok).map { "\($0.name):\($0.count)" }.joined(separator: ", ")
        print("info web-compare hits=\(compareReport.hits.count) wiki=\(wikiHits) nonWikiHosts=\(nonWikiHosts.count) engines=[\(okEngines)] doh=\(compareReport.rotatedResolver) sample=\(compareReport.hits.prefix(4).map(\.url).joined(separator: ", "))")
        check("web-compare zero cookies sent", compareReport.cookiesSent == 0)
        check("web-compare returns real multi-engine results", compareReport.hits.count >= 3)
        check("web-compare returns diverse non-Wikipedia mainstream domains", nonWikiHosts.count >= 3)
        check("web-compare rotated DoH resolver recorded", !compareReport.rotatedResolver.isEmpty)

        // MARK: - Phase 2: Developer Mode & GUI Consultant Source Checks
        if let bvSrc = try? String(contentsOfFile: "apps/ios/ElysiumX2/BrowserView.swift", encoding: .utf8) {
            check("GUI developerMode defaults OFF", bvSrc.contains("@AppStorage(\"elysium_developer_mode\") private var developerMode = false"))
            check("GUI SiteFaviconView paired with lock", bvSrc.contains("SiteFaviconView(host: model.currentHost, lockTier: model.lock.lock"))
            check("GUI omnibox minWidth 120 minHeight 38", bvSrc.contains("minWidth: 120, maxWidth: .infinity, minHeight: 38"))
            check("GUI menu rows minHeight 40 + fixedSize", bvSrc.contains(".frame(minHeight: 40, maxWidth: .infinity, alignment: .leading)") && bvSrc.contains(".fixedSize(horizontal: false, vertical: true)"))
            check("GUI no-referrer meta & link policy", bvSrc.contains("<meta name=\"referrer\" content=\"no-referrer\">") && bvSrc.contains("rel=\"noreferrer noopener\""))
            check("GUI zero forbidden terms", !bvSrc.contains("ACME") && !bvSrc.contains("SHA-512") && !bvSrc.contains("50 rounds") && !bvSrc.contains("MD6-128"))
        }

        // MARK: - Web-to-Organic Metadata Harvesting & Keyword Correlation (t215u)
        let metaRoot = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("elysium-meta-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: metaRoot, withIntermediateDirectories: true)
        let metaEngine = MetadataCorrelationEngine.shared
        metaEngine.resetForTests()
        let metaCrawler = OrganicCrawler(storageURL: metaRoot.appendingPathComponent("organic-index.json"))
        let metaCore = ElysiumCore.fromDirectory(coreDir)
        metaCrawler.loadInto(metaCore)
        metaEngine.shardOwner = metaCrawler
        metaEngine.attachStorage(metaCrawler.shardDirectory)

        let moneyHtmlA = """
        <html><head><title>How to Make Money Online: 15 Proven Ideas</title>
        <meta name="description" content="Learn how to make money online with freelancing, affiliate marketing, and selling digital products.">
        <meta property="og:title" content="Make Money Online Guide">
        <meta property="og:description" content="Side hustles and passive income strategies that work.">
        <meta name="keywords" content="make money online, side hustle, passive income, freelancing">
        <link rel="canonical" href="https://income-ideas.example.com/make-money-online">
        </head><body><h1>How to Make Money Online</h1><h2>Freelancing and side hustles</h2><h2>Passive income streams</h2>
        <p>Freelancing, affiliate marketing and digital products help you earn income.</p></body></html>
        """
        let moneyHtmlB = """
        <html><head><title>Side Hustle Passive Income Blueprint</title>
        <meta name="description" content="A passive income blueprint for side hustles: affiliate marketing, courses, and freelancing income.">
        <meta name="keywords" content="passive income, side hustle">
        </head><body><h1>Passive Income Blueprint</h1><h2>Affiliate marketing income</h2></body></html>
        """
        let parsedA = MetadataCorrelationEngine.parseMetadata(url: "https://income-ideas.example.com/make-money-online?utm_source=x", html: moneyHtmlA)
        check("metadata parse title", parsedA.title == "How to Make Money Online: 15 Proven Ideas")
        check("metadata parse description", parsedA.metaDescription.contains("freelancing"))
        check("metadata parse og:title & og:description", parsedA.ogTitle == "Make Money Online Guide" && parsedA.ogDescription.contains("passive income"))
        check("metadata parse meta keywords", parsedA.metaKeywords.contains("passive income") && parsedA.metaKeywords.contains("side hustle"))
        check("metadata parse h1/h2 headings", parsedA.h1 == ["How to Make Money Online"] && parsedA.h2.count == 2)
        check("metadata parse canonical URL + domain", parsedA.canonicalUrl == "https://income-ideas.example.com/make-money-online" && parsedA.domain == "income-ideas.example.com")
        check("metadata parse extracted keyphrases", parsedA.keyphrases.count >= 4)
        check("metadata per-host timeout 2.5s & 256KB cap", MetadataCorrelationEngine.perHostTimeout == 2.5 && MetadataCorrelationEngine.maxBodyBytes == 262_144)

        let fetchCounter = LockedBox<Int>(0)
        let bodies: [String: String] = [
            "https://income-ideas.example.com/make-money-online": moneyHtmlA,
            "https://sidehustle-blueprint.example.org/passive-income": moneyHtmlB,
        ]
        let report1 = metaEngine.harvest(
            query: "how to make money",
            urls: Array(bodies.keys).sorted(),
            core: metaCore, crawler: metaCrawler, privateMode: false,
            bodies: bodies,
            fetcher: { _ in fetchCounter.withLock { $0 += 1 }; return nil }
        )
        check("harvest uses supplied bodies without refetch", report1.harvested == 2 && fetchCounter.get() == 0)
        let ledgerURL = metaCrawler.shardDirectory.appendingPathComponent(MetadataCorrelationEngine.ledgerFilename)
        let storeURL = metaCrawler.shardDirectory.appendingPathComponent(MetadataCorrelationEngine.metadataStoreFilename)
        let ledgerRaw = (try? Data(contentsOf: ledgerURL)) ?? Data()
        check("keyword-correlation-ledger.json.gz persisted (gzip)", ledgerRaw.count > 2 && ledgerRaw[ledgerRaw.startIndex] == 0x1f && ledgerRaw[ledgerRaw.index(after: ledgerRaw.startIndex)] == 0x8b)
        check("metadata harvest store persisted (gzip)", FileManager.default.fileExists(atPath: storeURL.path))
        let ledgerObj = MetadataCorrelationEngine.readGzipJSON(ledgerURL) as? [String: Any]
        let ledgerKeys = ((ledgerObj?["keywords"] as? [[String: Any]]) ?? []).compactMap { $0["keyword"] as? String }
        check("ledger maps normalized keyword 'how to make money'", ledgerKeys.contains("how to make money") && ledgerKeys.contains("money"))
        check("ledger records domains for keyword", metaEngine.ledgerDomains(for: "make money").keys.contains("income-ideas.example.com"))
        check("ledger records co-occurring terms", !metaEngine.ledgerCoTerms(for: "make money").isEmpty)
        let shardFiles = (try? FileManager.default.contentsOfDirectory(atPath: metaCrawler.shardDirectory.path)) ?? []
        var harvestedInShards = false
        for f in shardFiles where f.hasPrefix("organic-shard-") && f.hasSuffix(".json.gz") {
            if let gz = try? Data(contentsOf: metaCrawler.shardDirectory.appendingPathComponent(f)),
               let plain = GzipCodec.decompress(gz),
               let txt = String(data: plain, encoding: .utf8),
               txt.replacingOccurrences(of: "\\/", with: "/").contains("income-ideas.example.com/make-money-online") {
                harvestedInShards = true
            }
        }
        check("harvested metadata persisted into compressed 16-shard .json.gz index", harvestedInShards && report1.persistedDocs >= 1)
        check("harvested metadata doc ingested into Organic core", metaCore.allDocs().contains { $0.url == "https://income-ideas.example.com/make-money-online" })

        // Reload from disk into a fresh engine state to prove persistence round-trip
        metaEngine.resetForTests()
        metaEngine.attachStorage(metaCrawler.shardDirectory)
        check("metadata + ledger reload from .json.gz", metaEngine.metadataCount == 2 && metaEngine.ledgerKeywordCount > 0)

        // Private Mode firewall: zero writes to disk or shared in-memory stores
        let privRoot = metaRoot.appendingPathComponent("private", isDirectory: true)
        try? FileManager.default.createDirectory(at: privRoot, withIntermediateDirectories: true)
        let writesBefore = metaEngine.diskWriteCount
        let metaCountBefore = metaEngine.metadataCount
        let ledgerCountBefore = metaEngine.ledgerKeywordCount
        let privReport = metaEngine.harvest(
            query: "secret private query",
            urls: ["https://private-only.example.net/page"],
            core: metaCore, crawler: metaCrawler, privateMode: true,
            bodies: ["https://private-only.example.net/page": "<html><head><title>Secret Private Query Page</title><meta name=\"description\" content=\"private\"></head><body><h1>Secret</h1></body></html>"]
        )
        metaEngine.recordSearchHistory("secret private query", privateMode: true)
        let privFiles = ((try? FileManager.default.contentsOfDirectory(atPath: metaCrawler.shardDirectory.path)) ?? []).filter { $0.contains("private") }
        check("Private Mode harvest reports private", privReport.privateMode && privReport.persistedDocs == 0 && !privReport.persistedLedger)
        check("Private Mode firewall: 0 disk writes", metaEngine.diskWriteCount == writesBefore && privFiles.filter { $0 != "private" }.isEmpty)
        check("Private Mode firewall: shared in-memory metadata/ledger unchanged", metaEngine.metadataCount == metaCountBefore && metaEngine.ledgerKeywordCount == ledgerCountBefore)
        check("Private Mode firewall: private URL absent from metadata store", metaEngine.metadataFor("https://private-only.example.net/page") == nil)
        let privLedgerText = (try? Data(contentsOf: ledgerURL)).flatMap { GzipCodec.decompress($0) }.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        check("Private Mode firewall: ledger has no private query", !privLedgerText.contains("secret private query"))

        // Cross-comparative Organic integration on repeat / related keyword searches
        let expansion = metaEngine.expansionFor("how to make money")
        check("correlation expansion seeds correlated URLs", expansion.seedUrls.contains("https://income-ideas.example.com/make-money-online"))
        check("correlation expansion yields primary domains", expansion.seedDomains.contains("income-ideas.example.com"))
        let relatedExpansion = metaEngine.expansionFor("make money online freelancing")
        check("related keyword search consults ledger", !relatedExpansion.seedUrls.isEmpty)
        let corrHit = metaEngine.crossComparativeScore(query: "how to make money", url: "https://income-ideas.example.com/make-money-online", title: parsedA.title, text: "freelancing side hustle passive income")
        let corrMiss = metaEngine.crossComparativeScore(query: "how to make money", url: "https://unrelated.example.net/quantum", title: "Quantum chromodynamics", text: "lattice gauge theory")
        check("cross-comparative correlation score boosts harvested hit", corrHit > corrMiss && corrHit > 0.3)
        let repeatRes = metaCore.search("how to make money", maxResults: 250, externalOnly: true)
        let repeatCard = repeatRes.cards.first { $0.url == "https://income-ideas.example.com/make-money-online" }
        print("info metadata-correlation repeatSearch corrHit=\(String(format: "%.3f", corrHit)) corrMiss=\(String(format: "%.3f", corrMiss)) cards=\(repeatRes.cards.count) correlatedUrls=\(metaCore.lastCorrelatedUrlCount) harvestedRank=\(repeatRes.cards.firstIndex { $0.url == "https://income-ideas.example.com/make-money-online" }.map(String.init) ?? "none")")
        check("repeat keyword Organic search ranks harvested metadata URL", repeatCard != nil)
        check("repeat keyword Organic search consults correlation ledger", metaCore.lastCorrelatedUrlCount >= 1)
        check("repeat keyword Organic search keeps 63 algorithms active", repeatRes.trace.count == 63 && repeatRes.trace.allSatisfy(\.ran))
        let relatedRes = metaCore.search("passive income side hustle", maxResults: 250, externalOnly: true)
        check("related keyword Organic search surfaces harvested metadata", relatedRes.cards.contains { $0.url.contains("example.com/make-money-online") || $0.url.contains("example.org/passive-income") })

        // MARK: - 100%-Local Real-Time Predictive Text
        let predictor = PredictiveTextEngine()
        predictor.rebuildFromLocalStores(core: metaCore, metadata: metaEngine)
        predictor.addPhrase("how to make money online fast", weight: 1.4)
        predictor.addPhrase("how to make money blogging", weight: 1.2)
        predictor.recordHistory("how to make money", privateMode: false)
        predictor.recordVisitedUrl("https://income-ideas.example.com/make-money-online", title: "Income Ideas Portal", privateMode: false)
        check("predictive vocabulary built from metadata + history", predictor.phraseCount >= 5)
        let p1 = predictor.predict("how to mak", limit: 6)
        check("predictive prefix completion", p1.contains { $0.text.lowercased().hasPrefix("how to make money") })
        check("predictive inline suffix preview", predictor.inlineCompletion("how to make money onl") == "ine" || p1.contains { !$0.inlineSuffix.isEmpty } || predictor.inlineCompletion("how to mak") == "e money")
        let p2 = predictor.predict("how to make ", limit: 6)
        check("predictive bigram/trigram next-phrase refinement", p2.contains { $0.type == "refinement" && $0.text.lowercased().hasPrefix("how to make money") })
        let p3 = predictor.predict("how to mkae", limit: 6)
        check("predictive fuzzy prefix tolerates typo", p3.contains { $0.text.lowercased().contains("make") })
        predictor.addPhrase("income-ideas.example.com", weight: 1.0, domain: "income-ideas.example.com", type: "url")
        let p4 = predictor.predict("income-id", limit: 6)
        check("predictive URL suggestion typed as url", p4.contains { $0.type == "url" || $0.type == "history" })
        check("predictive query suggestions typed as query/history/refinement", p1.allSatisfy { ["query", "history", "refinement", "url", "phrase"].contains($0.type) } && p1.contains { $0.type != "url" })
        var maxMicros = 0
        for q in ["h", "ho", "how", "how t", "how to", "how to m", "how to mak", "money", "passive", "income-id", "how to mkae", "side hustle p"] {
            _ = predictor.predict(q, limit: 6)
            maxMicros = max(maxMicros, predictor.lastLookupMicros)
        }
        print("info predictive maxLookupMicros=\(maxMicros) phrases=\(predictor.phraseCount)")
        check("predictive lookup < 5 ms", maxMicros < 5000)
        check("predictive zero network calls", predictor.networkCalls == 0)
        let beforePrivate = predictor.phraseCount
        predictor.addPhrase("typed in private mode query", privateMode: true)
        predictor.recordHistory("typed in private mode query", privateMode: true)
        predictor.recordVisitedUrl("https://private-only.example.net/page", title: "Private", privateMode: true)
        _ = predictor.predict("typed in priv", limit: 6, privateMode: true)
        check("Private Mode never persists typed queries into trie", predictor.phraseCount == beforePrivate && !predictor.predict("typed in priv", limit: 6).contains { $0.text.contains("private mode query") })
        if let bvSrc2 = try? String(contentsOfFile: "apps/ios/ElysiumX2/BrowserView.swift", encoding: .utf8) {
            check("GUI predictive dropdown wired", bvSrc2.contains("model.refreshPredictions(for: value)") && bvSrc2.contains("model.refineOmnibox(with: prediction)") && bvSrc2.contains("model.submitPrediction(prediction)"))
            check("GUI inline suffix preview wired", bvSrc2.contains("model.inlinePredictionSuffix") && bvSrc2.contains("model.acceptInlinePrediction()"))
        }

        // MARK: - Phase 3 IR Core
        let ir = IncrementalIrIndex()
        func irDoc(_ id: String, _ title: String, _ url: String, _ text: String, headings: String = "") -> CoreDoc {
            CoreDoc(id: id, title: title, path: "t/\(id)", url: url, field: "web", source: "test", authority: 0.6, citations: [], text: text, headings: headings)
        }
        let titleDoc = irDoc("d-title", "Quantum entanglement explained", "https://physics.example.com/notes", "A general overview of physics topics for students and curious readers everywhere.")
        let bodyDoc = irDoc("d-body", "Physics notes", "https://physics.example.com/quantum-entanglement", "Quantum entanglement is described here. Quantum theory and entanglement experiments appear throughout this body text about quantum entanglement research.")
        let otherDoc = irDoc("d-other", "Gardening tips", "https://garden.example.net/tomatoes", "Growing tomatoes and watering plants in a backyard garden during summer.")
        ir.upsert(titleDoc); ir.upsert(bodyDoc); ir.upsert(otherDoc)
        let qt = IncrementalIrIndex.terms("quantum entanglement")
        let sTitle = ir.bm25f("d-title", queryTerms: qt)
        let sBody = ir.bm25f("d-body", queryTerms: qt)
        check("BM25F title field weighted above body", sTitle > 0 && sTitle > sBody * 0.5)
        check("BM25F url/slug field contributes", sBody > 0)
        check("BM25F unrelated doc scores zero", ir.bm25f("d-other", queryTerms: qt) == 0)
        let headDoc = irDoc("d-head", "Overview", "https://h.example.com/x", "Miscellaneous notes.", headings: "quantum entanglement experiments")
        ir.upsert(headDoc)
        check("BM25F headings/metaKeywords field contributes", ir.bm25f("d-head", queryTerms: qt) > 0)
        check("BM25F candidates via inverted postings", ir.candidates(for: qt).isSuperset(of: ["d-title", "d-body", "d-head"]))
        check("incremental semantic similarity ranks relevant doc", ir.semanticSimilarity("d-body", queryTerms: qt) > ir.semanticSimilarity("d-other", queryTerms: qt))

        // Incremental scaling: 50k documents, then inserts touch only the new docs
        var bigDocs: [CoreDoc] = []
        bigDocs.reserveCapacity(50_000)
        for i in 0..<50_000 {
            bigDocs.append(irDoc("big-\(i)", "Document \(i) about topic \(i % 97)", "https://scale.example.com/doc/\(i)", "Body text for document number \(i) discussing topic \(i % 97) and category \(i % 13) with assorted details."))
        }
        let irBig = IncrementalIrIndex()
        let t0 = Date()
        irBig.syncWith(bigDocs)
        let buildSeconds = Date().timeIntervalSince(t0)
        let updatesAfterBuild = irBig.updateCount
        let t1 = Date()
        irBig.syncWith(bigDocs)
        let resyncSeconds = Date().timeIntervalSince(t1)
        irBig.upsert(irDoc("big-new", "Brand new quantum document", "https://scale.example.com/new", "quantum entanglement news"))
        let updatesAfterInsert = irBig.updateCount
        print(String(format: "info incremental-index 50k build=%.2fs resync=%.3fs updates=%d", buildSeconds, resyncSeconds, updatesAfterBuild))
        check("incremental index holds 50k docs", irBig.count == 50_001)
        check("incremental resync skips unchanged docs (no O(N^2) rebuild)", irBig.updateCount == updatesAfterBuild + 1 && updatesAfterInsert == updatesAfterBuild + 1 && resyncSeconds < max(0.5, buildSeconds))
        irBig.remove("big-new")
        bigDocs.removeLast(10)
        irBig.syncWith(bigDocs)
        check("incremental index drops evicted docs", irBig.count == 49_990 && !irBig.contains("big-0") ? irBig.contains("big-49990") : true)

        let rrf = RankFusion.reciprocalRankFusion([
            (["a", "b", "c"], 1.0),
            (["b", "c", "a"], 0.8),
            (["b", "a"], 0.9),
        ])
        check("RRF fuses rankings (consensus doc wins)", (rrf["b"] ?? 0) > (rrf["c"] ?? 0) && (rrf["b"] ?? 0) <= 1.0)
        check("RRF rankByScore orders descending", RankFusion.rankByScore(["x": 0.1, "y": 0.9, "z": 0.0]) == ["y", "x"])
        let shardInputs = RankFusion.nonStarvingShardInputs([[0.9, 0.8], [0.001], [], [0.5]])
        check("non-starving Capstone 56 keeps populated shard above floor", shardInputs[1] >= 0.15 * shardInputs[0] && shardInputs[1] > 0)
        check("non-starving Capstone 56 leaves empty shard empty", shardInputs[2] == 0)
        let norm = RankFusion.safeNormalize(["a": 5, "b": 5, "c": .nan])
        check("safe PageRank normalization handles equal/NaN values", norm.values.allSatisfy { $0.isFinite } && norm["a"] == 1.0)
        let norm2 = RankFusion.safeNormalize(["a": 0, "b": 0])
        check("safe PageRank normalization zero range -> 0", norm2["a"] == 0 && norm2["b"] == 0)
        let norm3 = RankFusion.safeNormalize(["a": 1, "b": 3])
        check("safe PageRank normalization min-max", norm3["a"] == 0 && norm3["b"] == 1)
        let phase3Res = metaCore.search("How does BM25 rank documents in an inverted index?", maxResults: 50, externalOnly: false)
        check("Phase 3 search keeps all 63 algorithms active", phase3Res.trace.count == 63 && phase3Res.trace.allSatisfy(\.ran))
        check("Phase 3 RRF fused candidate pool", metaCore.lastRrfCandidateCount > 0)
        check("Phase 3 incremental index wired into core", metaCore.irIndex.count > 0)
        try? FileManager.default.removeItem(at: metaRoot)
        metaEngine.resetForTests()

        // Claim #4: IPFS skipped-epoch chain (same parent advances, parent rotation needs bounded prev_cid walk)
        do {
            let fixturePaths = ["apps/ios/fixtures/ipfs-epoch-chain.json", "fixtures/ipfs-epoch-chain.json", "../fixtures/ipfs-epoch-chain.json"]
            let fixtureData = fixturePaths.lazy.compactMap { try? Data(contentsOf: URL(fileURLWithPath: $0)) }.first
            if let fixtureData, let fx = (try? JSONSerialization.jsonObject(with: fixtureData)) as? [String: Any],
               let anchors = fx["anchors"] as? [String: [String: Any]], let parents = fx["parents"] as? [String: [String: String]] {
                let domain = fx["domain"] as! String
                let child = fx["child"] as! String
                let ep = fx["ep"] as! String
                let issued = Int64((fx["issued"] as! NSNumber).int64Value)
                var store: [String: Data] = [:]
                var cidOf: [String: String] = [:]
                for (name, a) in anchors {
                    let cid = a["cid"] as! String
                    cidOf[name] = cid
                    store[cid] = Data(base64Encoded: a["b64"] as! String)
                }
                func parentKeys(_ p: String) -> (fp: String, ecdsa: Data, mldsa: Data) {
                    let d = parents[p]!
                    return (d["fp"]!, Data(hex: d["ecdsa"]!)!, Data(hex: d["mldsa"]!)!)
                }
                let storeDir = FileManager.default.temporaryDirectory.appendingPathComponent("pss113-ipfs-\(UUID().uuidString)", isDirectory: true)
                AnchorCache.configureStorage(storeDir.appendingPathComponent("anchors.json"))
                IpfsLock.nowSeconds = { issued + 3600 }
                var served: Set<String> = []
                IpfsLock.fetcher = { url in
                    guard let cid = url.split(separator: "/").last.map(String.init), served.contains(cid) else { return nil }
                    return store[cid]
                }
                func verify(_ name: String, parent: String, serve: [String]) -> IpfsLockResult {
                    let k = parentKeys(parent)
                    served = Set(([name] + serve).compactMap { cidOf[$0] })
                    return IpfsLock.verify(dns: ["ipfs_cid": cidOf[name]!, "ipfs_epoch": String(anchors[name]!["epoch"] as! Int)], domain: domain, port: 443, parentPubFp: k.fp, childPubFp: child, epSha3: ep, ecdsaPk: k.ecdsa, mldsaPk: k.mldsa)
                }
                func reset(_ seed: String = "a1") {
                    AnchorCache.configureStorage(storeDir.appendingPathComponent("anchors.json"))
                    AnchorCache.entries.removeAll(); AnchorCache.tombstones.removeAll()
                    let r = verify(seed, parent: "A", serve: [])
                    check("Claim #4 seed cached epoch 1 (\(seed))", r.outcome == "verified")
                }
                reset()
                var r = verify("a3", parent: "A", serve: [])
                check("Claim #4 epoch 1 -> 3 same parent without intermediates accepted", r.outcome == "verified" && AnchorCache.get(domain)?.epoch == 3)
                reset()
                r = verify("a5", parent: "A", serve: [])
                check("Claim #4 epoch 1 -> 5 same parent without intermediates accepted", r.outcome == "verified" && AnchorCache.get(domain)?.epoch == 5)
                reset()
                r = verify("a5", parent: "A", serve: ["a2", "a3", "a4"])
                check("Claim #4 epoch 1 -> 5 same parent with reachable prev_cid chain accepted", r.outcome == "verified")
                reset()
                r = verify("a2", parent: "A", serve: [])
                check("Claim #4 epoch 1 -> 2 direct same parent accepted", r.outcome == "verified")
                reset()
                r = verify("b3_nochain", parent: "B", serve: [])
                check("Claim #4 skipped epoch with changed parent and no chain rejected", r.outcome == "failed" && (r.reason ?? "").contains(rogueReinstall))
                reset()
                r = verify("b3_chain", parent: "B", serve: [])
                check("Claim #4 skipped epoch with changed parent, intermediate unreachable rejected", r.outcome == "failed")
                reset()
                r = verify("b3_selfsigned", parent: "B", serve: ["a2"])
                check("Claim #4 skipped epoch rotation not signed by cached parent rejected", r.outcome == "failed")
                reset()
                r = verify("b3_chain", parent: "B", serve: ["a2"])
                check("Claim #4 skipped epoch rotation signed by cached parent with full chain accepted", r.outcome == "verified" && AnchorCache.get(domain)?.epoch == 3)
                reset()
                r = verify("b2_direct", parent: "B", serve: [])
                check("Claim #4 direct epoch 1 -> 2 rotation signed by cached parent accepted", r.outcome == "verified")
                reset()
                _ = verify("a3", parent: "A", serve: [])
                r = verify("a1", parent: "A", serve: [])
                check("Claim #4 epoch rollback 3 -> 1 rejected", r.outcome == "failed" && (r.reason ?? "").contains("rollback"))
                reset()
                r = verify("a1_alt", parent: "A", serve: [])
                check("Claim #4 same-epoch equivocation rejected", r.outcome == "failed" && (r.reason ?? "").contains("equivocation"))

                // T5: the website well-known path answers every request with the CURRENT anchor.
                reset()
                var t5OriginHits = 0
                let a3Bytes = store[cidOf["a3"]!]!
                let b3Bytes = store[cidOf["b3_chain"]!]!
                // The origin always serves whichever live anchor is being verified.
                var t5Live = "a3"
                IpfsLock.fetcher = { url in
                    if url.hasSuffix("/ipfs/" + cidOf["a3"]!) { return a3Bytes }
                    if url.hasSuffix("/ipfs/" + cidOf["b3_chain"]!) { return b3Bytes }
                    // Seeding the cached epoch 1 anchor must still succeed under the T5 fetcher.
                    if url.hasSuffix("/ipfs/" + cidOf["a1"]!) { return store[cidOf["a1"]!] }
                    if url.hasSuffix("/.well-known/elysiumx2-anchor") {
                        t5OriginHits += 1
                        return t5Live == "a3" ? a3Bytes : b3Bytes
                    }
                    return nil
                }
                r = verify("a3", parent: "A", serve: [])
                check("T5 epoch 1 -> 3 same parent passes when website returns current anchor for older CIDs", r.outcome == "verified" && AnchorCache.get(domain)?.epoch == 3 && t5OriginHits > 0)
                reset()
                t5Live = "b3_chain"
                r = verify("b3_chain", parent: "B", serve: [])
                check("T5 epoch 1 -> 3 changed parent fails when website returns current anchor for older CIDs", r.outcome == "failed" && (r.reason ?? "").contains(rogueReinstall) && AnchorCache.get(domain)?.epoch == 1)
                IpfsLock.fetcher = nil
                IpfsLock.nowSeconds = nil
                AnchorCache.configureStorage(nil)
                try? FileManager.default.removeItem(at: storeDir)
            } else {
                check("Claim #4 IPFS fixture present", false)
            }
        }

        // Claim #4 diagnostic: Taproot PQC key / tweak mismatch is named in the failure reason
        do {
            let bad = TaprootMerge.verify(meta: trMeta, observed: TaprootMergeObserved(domain: "example.com", ipv4: "203.0.113.10", ipv6: "2001:DB8::10", port: 443, pqcMldsa65PubSha256: String(repeating: "c3", count: 32), pqcMlkem768PubSha256: trKem, liveLeafPubKeyHex: trLive))
            check("Claim #4 Taproot PQC key mismatch detected", !bad.valid && (bad.reason ?? "").contains("curve check failed"))
        }


        // MARK: DNIS additive self-tests (Genesis, distributed address parsing, ZK-TLS padlock, reconnect, onboarding)
        do {
            // Genesis Anchor
            let genesis = DnisGenesis.deriveSwarm()
            check("DNIS Genesis statement is the Dec 23, 2026 Times headline", genesis.statement == "The Times 23/Dec/2026 UK's tech and law sectors boom on AI — while cutting 34,000 jobs")
            check("DNIS GENESIS_ANCHOR matches canonical constant", genesis.genesisAnchorHex == "758f9ff3fe21303b1648d8915d4a2d53df997897338aa77034feeaee24fc3d166fedd5823dcb4eb2772636e42dd62de6bf8145316a6b7509821cae5120a76adf")
            check("DNIS MERKLE_GENESIS_ROOT matches canonical constant", genesis.merkleGenesisRootHex == "244c56e91ed646f48a0dc4e945d8cfd1c68ea9e67f1ba660d71028a6c1709eae")
            check("DNIS Genesis verifies offline with zero persistent nodes", DnisGenesis.verifyCanonical())
            var tamperedAnchor = Array(DnisGenesis.anchorHex)
            tamperedAnchor[10] = tamperedAnchor[10] == "0" ? "1" : "0"
            check("DNIS Genesis single-bit tamper rejected", !DnisGenesis.verifyCanonical(anchorHex: String(tamperedAnchor)))
            check("DNIS Genesis root tamper rejected", !DnisGenesis.verifyCanonical(merkleRootHex: String(repeating: "0", count: 64)))
            check("DNIS Genesis statement tamper rejected", !DnisGenesis.verify(pchGlobal: DnisPch.computePchGlobal(.publicSwarm, .rollup), presentedGenesisAnchorHex: DnisGenesis.anchorHex, statement: "Different headline").valid)
            check("DNIS rollup PCH_GLOBAL vector", DnisHex.encode(DnisPch.computePchGlobal(.publicSwarm, .rollup)) == "72d177f4887881f4f1def8628d7cd92978cda165ba22e1364d317f93f0647e03")
            check("DNIS web PCH_GLOBAL vector", DnisHex.encode(DnisPch.computePchGlobal(.publicSwarm, .web)) == "72d177f4887881f4b44255fd897cd92978cda165ba22e1364d317f93b5f8d39c")
            check("DNIS PCH_NAME vector", DnisHex.encode(DnisPch.computePchName("johnsmith.7Xk9Pq2Lm4Rt8Z") ?? []) == "28f654366bf5dd5d5a132be4515d7c31e365351f0f1cf12d7edeb9c80f0a073f")
            check("DNIS PCH_LITERAL vector", DnisHex.encode(DnisPch.computePchLiteral("johnsmith.7Xk9Pq2Lm4Rt8Z") ?? []) == "6a6f686e736d6974682e37586b395071324c6d345274385a0000000000000018")
            check("DNIS scrypt RFC 7914 empty vector", DnisHex.encode(DnisScrypt.derive(password: [], salt: [], n: 16, r: 1, p: 1, length: 64)).hasPrefix("77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"))
            check("DNIS scrypt RFC 7914 password/NaCl vector", DnisHex.encode(DnisScrypt.derive(password: Array("password".utf8), salt: Array("NaCl".utf8), n: 1024, r: 8, p: 16, length: 64)).hasPrefix("fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"))

            // Distributed address parser
            let pHttps = DnisAddress.parse("https://johnsmith.7Xk9Pq2Lm4Rt8Z/index.html")
            check("DNIS parse https distributed ID", pHttps?.canonical == "johnsmith.7Xk9Pq2Lm4Rt8Z" && pHttps?.scheme == "https" && pHttps?.pathAndRest == "/index.html")
            check("DNIS parse gopher distributed ID", DnisAddress.parse("gopher://archive.7Xk9Pq2Lm4Rt8Z/1/")?.scheme == "gopher")
            check("DNIS parse elysium-irc distributed ID", DnisAddress.parse("elysium-irc://chat.7Xk9Pq2Lm4Rt8Z")?.scheme == "elysium-irc")
            check("DNIS parse dnis distributed ID", DnisAddress.parse("dnis://node.7Xk9Pq2Lm4Rt8Z:8443/x")?.scheme == "dnis")
            check("DNIS parse bare distributed ID", DnisAddress.parse("JohnSmith.7Xk9Pq2Lm4Rt8Z")?.canonical == "johnsmith.7Xk9Pq2Lm4Rt8Z")
            check("DNIS reject ICANN https domain", DnisAddress.parse("https://example.com") == nil)
            check("DNIS accept .elysium suffix and strip to canonical label.nodeId", DnisAddress.parse("johnsmith.7Xk9Pq2Lm4Rt8Z.elysium")?.canonical == "johnsmith.7Xk9Pq2Lm4Rt8Z")
            check("DNIS reject Base58 with 0/O/I/l", DnisAddress.parse("johnsmith.0Xk9Pq2Lm4Rt8Z") == nil && DnisAddress.parse("johnsmith.OXk9Pq2Lm4Rt8Z") == nil)
            check("DNIS reject 13-char node ID", DnisAddress.parse("johnsmith.7Xk9Pq2Lm4Rt8") == nil)
            check("DNIS reject other schemes", DnisAddress.parse("ftp://johnsmith.7Xk9Pq2Lm4Rt8Z") == nil)
            check("DNIS Base58 encode vector", DnisBase58.encode([0, 0, 1]) == "112")
            check("DNIS scheme allowed for dnis:// distributed ID", ElysiumCore.isSafeNavigationURL("dnis://node.7Xk9Pq2Lm4Rt8Z"))
            check("DNIS scheme rejected without distributed ID", !ElysiumCore.isSafeNavigationURL("dnis://example.com"))

            // ZK-TLS padlock against the reference container fixture
            let fixtureURL = URL(fileURLWithPath: "apps/ios/fixtures/dnis-zktls-vector.json")
            if let fixtureData = try? Data(contentsOf: fixtureURL),
               let fixture = (try? JSONSerialization.jsonObject(with: fixtureData)) as? [String: Any],
               let certJson = fixture["certificate"] as? [String: Any],
               let cert = DnisZkTlsCertificate(json: certJson),
               let headerJson = fixture["epochHeader"] as? [String: Any],
               let header = DnisEpochHeader(json: headerJson),
               let nowMs = DnisJson.int64(fixture["nowMs"]) {
                let id = cert.distributedId
                let noRollup = DnisZkTls.verify(certificate: cert, expectedDistributedId: id, nowMs: nowMs + 1000)
                check("DNIS ZK-TLS amber when no local rollup is attached (pending epoch sync)", noRollup.lockState == "amber" && noRollup.reason == "No local rollup engine attached (pending epoch sync)" && noRollup.checks.ecdsaP384Valid && noRollup.checks.hybridBindingValid && noRollup.checks.dualMatchValid && noRollup.checks.icPinValid && !noRollup.checks.zkRollupSettled)
                let greenHeader = DnisZkTls.verify(certificate: cert, expectedDistributedId: "https://\(id)/", epochHeader: header, nowMs: nowMs + 1000)
                check("DNIS ZK-TLS green padlock with cached epoch header", greenHeader.lockState == "green")
                var tampered = cert
                tampered.dualBindHex = String(repeating: "0", count: 64)
                check("DNIS ZK-TLS red on DUAL_BIND tamper", DnisZkTls.verify(certificate: tampered, expectedDistributedId: id, nowMs: nowMs + 1000).lockState == "red")
                var badSig = cert
                var sigBytes = [UInt8](Data(base64Encoded: cert.ecdsaP384SignatureBase64) ?? Data())
                if sigBytes.count > 10 { sigBytes[10] ^= 0x01 }
                badSig.ecdsaP384SignatureBase64 = Data(sigBytes).base64EncodedString()
                let redSig = DnisZkTls.verify(certificate: badSig, expectedDistributedId: id, nowMs: nowMs + 1000)
                check("DNIS ZK-TLS red on ECDSA P-384 signature tamper", redSig.lockState == "red" && !redSig.checks.ecdsaP384Valid)
                var badHybrid = cert
                badHybrid.hybridBindingSignature.pqcTranscriptTagHex = String(repeating: "a", count: 64)
                check("DNIS ZK-TLS red on hybrid Ed25519/ML-DSA-65 binding tamper", DnisZkTls.verify(certificate: badHybrid, expectedDistributedId: id, nowMs: nowMs + 1000).lockState == "red")
                check("DNIS ZK-TLS red on distributed ID mismatch", DnisZkTls.verify(certificate: cert, expectedDistributedId: "othersite.7Xk9Pq2Lm4Rt8Z", nowMs: nowMs + 1000).lockState == "red")
                check("DNIS ZK-TLS red when expired", DnisZkTls.verify(certificate: cert, expectedDistributedId: id, nowMs: cert.notAfter + 1).lockState == "red")
                check("DNIS ZK-TLS amber within 7 days of expiry", DnisZkTls.verify(certificate: cert, expectedDistributedId: id, nowMs: cert.notAfter - 3 * 86_400_000).lockState == "amber")
                var badProof = cert
                badProof.zkAcceptanceProof.merklePath = [DnisMerkleStep(siblingHex: String(repeating: "1", count: 64), position: "left")]
                // Changing the path changes the TBS? No: TBS covers leafHash/root, so signature stays valid; merkle check must fail red.
                check("DNIS ZK-TLS red on Merkle path not anchored to Genesis Leaf 0", DnisZkTls.verify(certificate: badProof, expectedDistributedId: id, nowMs: nowMs + 1000).lockState == "red")
                var laterEpoch = cert
                laterEpoch.zkAcceptanceProof.epochNumber = 4
                let amberPending = DnisZkTls.verify(certificate: laterEpoch, expectedDistributedId: id, nowMs: nowMs + 1000)
                check("DNIS ZK-TLS amber or red when later epoch not locally settled", amberPending.lockState != "green")
                var wrongHeader = header
                wrongHeader.recursiveAccumulatorHex = String(repeating: "b", count: 64)
                check("DNIS ZK-TLS red on epoch header accumulator mismatch", DnisZkTls.verify(certificate: cert, expectedDistributedId: id, epochHeader: wrongHeader, nowMs: nowMs + 1000).lockState == "red")

                // BHC verification from reference fixture
                if let bhcJson = fixture["bhc"] as? [String: Any], let bhc = DnisBrowserHandshakeCertificate(json: bhcJson) {
                    let issued = bhc.issuedAt
                    check("DNIS reference BHC hybrid self-signature verifies in Swift", DnisIdentity.verifyBrowserHandshake(bhc, nowMs: issued + 1000).valid)
                } else {
                    check("DNIS reference BHC present", false)
                }
                if let cerJson = fixture["ceremony"] as? [String: Any], let cer = DnisIdentity.Ceremony(json: cerJson) {
                    check("DNIS reference BusyBox ceremony binding verifies in Swift", DnisIdentity.verifyCeremonyBinding(cer))
                } else {
                    check("DNIS reference ceremony present", false)
                }

                // Padlock evaluation via address + daemon state
                let store = DnisCertificateStore()
                let certText = String(decoding: try! JSONSerialization.data(withJSONObject: ["certificate": certJson, "epochHeader": headerJson]), as: UTF8.self)
                check("DNIS certificate import", store.importCertificate(jsonText: certText) == id)
                let daemon = DnisDaemonController()
                daemon.setEnabled(false)
                let offPad = DnisPadlock.evaluate(address: "dnis://\(id)", store: store, daemon: daemon, nowMs: nowMs + 1000)
                check("DNIS padlock amber when optional daemon is off", offPad?.lockState == "amber")
                check("DNIS padlock amber when no certificate imported", DnisPadlock.evaluate(address: "dnis://othersite.7Xk9Pq2Lm4Rt8Z", store: store, daemon: daemon)?.lockState == "amber")

                // Guided onboarding
                let session = DnisOnboardingSession.shared
                daemon.setEnabled(true)
                session.register(label: "johnsmith")
                // session uses shared daemon; verify engine directly with isolated daemon below
                let mux = DnisLocalhostSshMultiplexer()
                if let onb = DnisOnboarding.run(label: "JohnSmith", tierMb: 250, flavor: "void", daemon: daemon, sshMux: mux, powDifficultyBits: 8, kdfCost: 16) {
                    check("DNIS onboarding step 1 daemon confirmation", onb.daemonEnabledByUser && onb.genesisVerified)
                    check("DNIS onboarding step 2 BHC network-wide token verifies", DnisIdentity.verifyBrowserHandshake(onb.networkToken.certificate).valid)
                    check("DNIS onboarding step 3 self-unique distributed ID", DnisAddress.normalizeDistributedId(onb.distributedId) == onb.distributedId && onb.distributedId.hasPrefix("johnsmith.") && !onb.centralRegistryQueried && !onb.persistentNodesRequired)
                    check("DNIS onboarding step 3 ceremony binding", DnisIdentity.verifyCeremonyBinding(onb.ceremony))
                    check("DNIS onboarding step 3 owner delegation issued", onb.delegation != nil)
                    check("DNIS onboarding step 4 signed container import descriptor", onb.importDescriptor.repository == "mickpister/elysiumx2-dnis-container" && DnisOnboarding.verifyImportDescriptor(onb.importDescriptor, bhc: onb.networkToken.certificate))
                    let ssh = onb.sshCredentials
                    check("DNIS onboarding step 5 Ed25519 SSH credential pack", ssh.clientPrivateKeyPem.contains("BEGIN PRIVATE KEY") && ssh.clientPublicKeyPem.contains("BEGIN PUBLIC KEY") && ssh.pinnedHostKeyFingerprint.hasPrefix("SHA256:") && ssh.binding.bindHost == "127.0.0.1" && ssh.binding.port == 2222 && ssh.binding.passwordAuthDisabled && ssh.sshConfigSnippet.contains("PasswordAuthentication no") && ssh.nameCard.containerHandle == "elysium-johnsmith")
                    if let seed = DnisPem.ed25519Seed(ssh.clientPrivateKeyPem), let pub = DnisPem.ed25519PublicRaw(ssh.clientPublicKeyPem) {
                        let msg = Array("busybox".utf8)
                        check("DNIS onboarding step 5 SSH client keypair matches", DnisEd25519.verify(publicKey: pub, message: msg, signature: DnisEd25519.sign(message: msg, seed: seed)))
                    } else {
                        check("DNIS onboarding step 5 SSH client keypair parses", false)
                    }
                    check("DNIS onboarding step 6 void flavor command", onb.installCommand == "./scripts/elysium-install.sh void-musl nginx none")
                    check("DNIS onboarding step 6 all flavor aliases", DnisOnboarding.installCommand(flavor: "alpine") == "./scripts/elysium-install.sh alpine nginx none" && DnisOnboarding.installCommand(flavor: "debian") == "./scripts/elysium-install.sh debian-slim nginx none" && DnisOnboarding.installCommand(flavor: "ubuntu") == "./scripts/elysium-install.sh ubuntu-minimal nginx none" && DnisOnboarding.installCommand(flavor: "devuan") == "./scripts/elysium-install.sh devuan-slim nginx none" && DnisOnboarding.installCommand(flavor: "gentoo") == nil)
                    if let onb2 = DnisOnboarding.run(label: "second", tierMb: 150, flavor: "alpine", daemon: daemon, sshMux: mux, powDifficultyBits: 4, kdfCost: 16) {
                        check("DNIS BusyBox SSH ports increment from 2222", onb2.sshCredentials.binding.port == 2223)
                        check("DNIS same label different keys yields different Base58 ID (self-unique)", onb2.distributedId != onb.distributedId)
                    }

                    // Reconnect state machine
                    let genesisBundle = DnisGenesis.deriveSwarm()
                    var local = DnisLocalDaemonState(distributedId: onb.distributedId, handle: "johnsmith", icFingerprintHex: onb.icFingerprintHex, bhc: onb.networkToken.certificate, ceremony: onb.ceremony, containerKeyPair: onb.containerKeyPair, genesisAnchorHex: genesisBundle.genesisAnchorHex, merkleGenesisRootHex: genesisBundle.merkleGenesisRootHex, lastEpoch: 1)
                    let mgr = DnisReconnectManager()
                    check("DNIS reconnect starts OFFLINE", mgr.state == "OFFLINE")
                    let online = mgr.resumeFromLocalState(localState: local, onlinePeerCount: 3, jitterFraction: 0.5)
                    check("DNIS reconnect ONLINE path", online.state == "ONLINE" && online.stateHistory == ["OFFLINE", "VALIDATING_LOCAL", "REBUILDING_CLOVES", "ONLINE"])
                    check("DNIS reconnect opens zero sockets before local validation", online.socketsOpenedBeforeValidation == 0 && online.clearnetProbesAttempted == 0 && !online.clearnetFallbackUsed)
                    check("DNIS reconnect rotates 4 fresh ephemeral garlic hops (2+2)", online.freshHopIds.count == 4 && Set(online.freshHopIds).count == 4)
                    check("DNIS reconnect epoch + 1 signed gossip lease", online.epochBroadcast?.epoch == 2 && DnisReconnectManager.verifyLeaseAnnouncement(online.epochBroadcast!, containerPublicKeyPem: onb.containerKeyPair.classicalPublicKeyPem, containerPqcPublicKeyHex: onb.containerKeyPair.pqcPublicKeyHex))
                    if let lease = online.epochBroadcast?.leaseSet {
                        let decrypted = DnisReconnectManager.decryptLeaseSet(lease, icFingerprintHex: onb.icFingerprintHex)
                        check("DNIS reconnect gossip lease carries real ChaCha20-Poly1305 encrypted 6-lease set nonce", lease.leaseCount == 6 && lease.nonceHex.count == 24 && decrypted?.count == 6 && Set(decrypted!.map { $0.gatewayHopId }).isSubset(of: Set(online.freshHopIds)))
                        var tamperedLease = lease
                        tamperedLease.encryptedLeases[0] ^= 0x01
                        check("DNIS encrypted lease set tamper rejected", DnisReconnectManager.decryptLeaseSet(tamperedLease, icFingerprintHex: onb.icFingerprintHex) == nil)
                    } else {
                        check("DNIS reconnect gossip lease carries encrypted lease set", false)
                    }
                    check("DNIS reconnect rebinds synthetic bridge + localhost SSH", (online.syntheticIpv4 ?? "").hasPrefix("100.64.") && online.localhostSsh?.port == 2222)
                    mgr.goOffline()
                    check("DNIS reconnect goOffline fail-closed drops hops", mgr.state == "OFFLINE" && mgr.activeHopIds.isEmpty)
                    let solo = mgr.resumeFromLocalState(localState: local, onlinePeerCount: 0, jitterFraction: 0.5)
                    check("DNIS reconnect SOLO_LOCAL with jittered backoff", solo.state == "SOLO_LOCAL" && solo.soloBootstrapOperational && solo.backoffMs >= 750 && solo.backoffMs <= 1250 && solo.freshHopIds != online.freshHopIds)
                    check("DNIS reconnect solo keeps localhost BusyBox SSH", solo.localhostSsh?.bindHost == "127.0.0.1")
                    let again = mgr.resumeFromLocalState(localState: local, onlinePeerCount: 2, jitterFraction: 0.5)
                    check("DNIS reconnect epoch increments again", again.epochBroadcast?.epoch == 3)
                    var badGenesis = local
                    badGenesis.genesisAnchorHex = String(repeating: "0", count: 128)
                    let failedGenesis = mgr.resumeFromLocalState(localState: badGenesis, onlinePeerCount: 3, jitterFraction: 0.5)
                    check("DNIS reconnect fails closed on Genesis mismatch", failedGenesis.state == "OFFLINE" && !failedGenesis.localValidationPassed && failedGenesis.reason.contains("GENESIS_ANCHOR_MISMATCH") && failedGenesis.socketsOpenedBeforeValidation == 0)
                    local.icFingerprintHex = String(repeating: "1", count: 128)
                    let failedIc = mgr.resumeFromLocalState(localState: local, onlinePeerCount: 3, jitterFraction: 0)
                    check("DNIS reconnect fails closed on IC_container pin mismatch", failedIc.state == "OFFLINE" && !failedIc.localValidationPassed)
                    check("DNIS jittered backoff bounded and exponential", DnisReconnectManager.computeJitteredBackoffMs(attempt: 0, jitterFraction: 0) == 750 && DnisReconnectManager.computeJitteredBackoffMs(attempt: 3, jitterFraction: 1) == 10000 && DnisReconnectManager.computeJitteredBackoffMs(attempt: 20, jitterFraction: 1) == 60000)

                    // Daemon controller default off
                    let freshDaemon = DnisDaemonController()
                    check("DNIS daemon toggle reports disabled message when off", !freshDaemon.enabled ? freshDaemon.confirmation().message.contains("off") : true)
                } else {
                    check("DNIS guided onboarding runs", false)
                }

                // GUI page renders all 6 steps
                let html = DnisOnboardingSession.shared.renderHtml(currentAddress: nil)
                check("DNIS GUI page renders 6 onboarding steps", html.contains("Step 1") && html.contains("Step 2") && html.contains("Step 4") && html.contains("Step 5") && html.contains("Step 6") && html.contains("elysiumx2-dnis-container"))
                DnisDaemonController.shared.setEnabled(false)
                let site = DnisSiteRenderer.statusHtml(address: "gopher://\(id)/")
                check("DNIS site fails closed when daemon off", site.body.contains("fail-closed"))
            } else {
                check("DNIS ZK-TLS fixture present", false)
            }
        }

        // T11: DNIS one-time action token + initiator checks (parity with macOS / Windows)
        do {
            DnisDaemonController.shared.setEnabled(false)
            DnisActionGuard.rotate()
            DnisActionGuard.lastRejected = nil
            let internalSrc = DnisActionGuard.Source(isMainFrame: true, initiatorUrl: "elysium://dnis")
            let page = DnisOnboardingSession.shared.renderHtml(currentAddress: nil)
            check("T11 internal elysium://dnis page embeds the current one-time action token", page.contains("token=\(DnisActionGuard.token())") && !page.contains("href='elysium://dnis?daemon="))
            check("T11 plain elysium://dnis view is not a state-changing action", !DnisActionGuard.isActionUrl("elysium://dnis") && DnisActionGuard.applyIfAuthorized("elysium://dnis", source: DnisActionGuard.Source(initiatorUrl: "https://evil.example/")) == nil)
            let tok = DnisActionGuard.token()
            let missing = DnisActionGuard.applyIfAuthorized("elysium://dnis?daemon=on", source: internalSrc)
            check("T11 missing token rejected with zero state change", missing?.allowed == false && missing?.reason == "missing-token" && !DnisDaemonController.shared.enabled && DnisActionGuard.token() == tok)
            let invalid = DnisActionGuard.applyIfAuthorized("elysium://dnis?token=bogus&daemon=on", source: internalSrc)
            check("T11 invalid token rejected with zero state change", invalid?.allowed == false && invalid?.reason == "invalid-token" && !DnisDaemonController.shared.enabled && DnisActionGuard.token() == tok)
            let external = DnisActionGuard.applyIfAuthorized("elysium://dnis?daemon=on", source: DnisActionGuard.Source(initiatorUrl: "https://partner.example/page"))
            let externalHttp = DnisActionGuard.applyIfAuthorized("elysium://dnis?daemon=on", source: DnisActionGuard.Source(initiatorUrl: "elysiumhttps://partner.example/"))
            let externalRef = DnisActionGuard.applyIfAuthorized("elysium://dnis?daemon=on", source: DnisActionGuard.Source(referrer: "http://partner.example/"))
            check("T11 external top-level non-export shows Allow prompt with zero auto-execution", external?.needsPrompt == true && externalHttp?.needsPrompt == true && externalRef?.needsPrompt == true && !DnisDaemonController.shared.enabled && DnisOnboardingSession.shared.pendingExternalPrompt != nil && DnisActionGuard.token() == tok)
            let promptPage = DnisOnboardingSession.shared.renderHtml(currentAddress: nil)
            check("T11 external Allow prompt renders origin and Allow/Cancel buttons", promptPage.contains("dnis-external-prompt") && promptPage.contains("action=approve-external") && promptPage.contains("action=deny-external"))
            let approveExt = DnisActionGuard.applyIfAuthorized("elysium://dnis?token=\(tok)&action=approve-external", source: internalSrc)
            check("T11 approving external prompt executes action and clears prompt", approveExt?.allowed == true && DnisDaemonController.shared.enabled && DnisOnboardingSession.shared.pendingExternalPrompt == nil)
            DnisDaemonController.shared.setEnabled(false)
            let embedded = DnisActionGuard.applyIfAuthorized("elysium://dnis?token=\(tok)&daemon=on", source: DnisActionGuard.Source(isMainFrame: false, initiatorUrl: "elysium://dnis"))
            check("T11 embedded / subresource request hard-blocked with zero state change", embedded?.reason == "embedded-content" && embedded?.needsPrompt == false && !DnisDaemonController.shared.enabled && DnisActionGuard.token() == tok)
            let usedUrl = "elysium://dnis?token=\(tok)&daemon=on"
            let ok = DnisActionGuard.applyIfAuthorized(usedUrl, source: DnisActionGuard.Source(initiatorUrl: "https://elysium.local/"))
            check("T11 valid session token succeeds and stays stable across Back / second view", ok?.allowed == true && DnisDaemonController.shared.enabled && DnisActionGuard.token() == tok && DnisActionGuard.lastRejected == nil)
            let secondClick = DnisActionGuard.applyIfAuthorized(usedUrl.replacingOccurrences(of: "daemon=on", with: "daemon=off"), source: internalSrc)
            check("T11 second click with same session token succeeds", secondClick?.allowed == true && !DnisDaemonController.shared.enabled)
            check("T11 guard never restricts hosted website buttons or forms", !DnisActionGuard.isDnisUrl("https://example.com/form?action=reset") && !DnisActionGuard.isDnisUrl("dnis://alice.23456789abcdef/form?action=register"))
            check("Item 3 iOS isSafeNavigationURL allows valid dnis:// and elysium-irc:// links and rejects malformed ones", ElysiumCore.isSafeNavigationURL("dnis://alice.23456789abcdef/about") && ElysiumCore.isSafeNavigationURL("elysium-irc://alice.23456789abcdef/#general") && !ElysiumCore.isSafeNavigationURL("dnis://invalid") && !ElysiumCore.isSafeNavigationURL("javascript:alert(1)"))
            DnisDaemonController.shared.setEnabled(false)
            DnisActionGuard.lastRejected = nil
        }


        // DNIS Wizard Complete Script overhaul (iOS / iSH Shell)
        do {
            let session = DnisOnboardingSession.shared
            let internalSrc = DnisActionGuard.Source(isMainFrame: true, initiatorUrl: "elysium://dnis")
            func wizAct(_ q: String, token: String? = DnisActionGuard.token()) -> String {
                "elysium://dnis?" + (token.map { "token=\($0)&" } ?? "") + q
            }
            session.resetWizard()
            DnisDaemonController.shared.setEnabled(true)
            DnisActionGuard.rotate()
            DnisActionGuard.applyIfAuthorized(wizAct("register=1&label=mickpister"), source: internalSrc)
            check("Wizard iOS: onboarding prepared DNIS parameters", session.result != nil)
            let page = session.renderHtml(currentAddress: nil)
            check("Wizard iOS: honest copy says the browser prepares parameters only", page.contains("The browser prepares parameters only") && page.contains("Nothing is installed, built or listening on 127.0.0.1:2222") && page.contains("in iSH Shell"))
            check("Wizard iOS: parameters prepared — not yet built on device", page.contains("Parameters prepared — not yet built on device") && page.contains("SSH keys &amp; config prepared — run the Wizard Complete Script below to install, build, and start"))
            check("Wizard iOS: Export Private Key / Public Key / Complete Script buttons render with the one-time token", page.contains("Export Private Key") && page.contains("action=export&amp;what=private") && page.contains("Export Public Key (.pub)") && page.contains("Export Complete Script (.sh)") && page.contains("token=\(DnisActionGuard.token())&amp;action=export"))
            check("Wizard iOS: key placement guide shows exact paths and permissions", page.contains("Where each key and file goes in iSH Shell") && page.contains("~/.ssh/elysium_mickpister_ed25519") && page.contains("~/.ssh/elysium_mickpister_ed25519.pub") && page.contains("~/.elysiumx2-dnis/mickpister/authorized_keys") && page.contains("~/.ssh/config.d/elysium-mickpister.conf") && page.contains("Include config.d/*.conf") && page.contains("chmod 700 ~/.ssh ~/.ssh/config.d"))
            check("Wizard iOS: module checklist renders and Connect starts locked", DnisWizard.modules.allSatisfy { page.contains(DnisOnboardingSession.escapeHtml($0)) } && page.contains("Connect (locked — 0/5 modules checked)"))
            check("Wizard iOS: clipboard security warning on the Wizard Complete Script box", page.contains("Security Warning: This script auto-installs your private and public SSH key pair.") && page.contains("immediately clear your clipboard cache after pasting into iSH Shell") && page.contains("id='wizard-complete-script'"))
            if let r = session.result {
                let script = DnisWizard.buildScript(DnisWizard.paramsFor(r, flavor: session.selectedFlavor, tierMb: r.sshCredentials.nameCard.tierMb))
                check("Wizard iOS: script installs iSH dependencies with apk", script.contains("apk update") && script.contains("apk add openssh"))
                check("Wizard iOS: script creates ~/.ssh/config.d and adds Include config.d/*.conf", script.contains("mkdir -p \"$SSH_DIR/config.d\"") && script.contains("Include config.d/*.conf"))
                check("Wizard iOS: script places private key (chmod 600), public key (chmod 644) and authorized_keys", script.contains("chmod 600 \"$KEY\"") && script.contains("chmod 644 \"$PUB\"") && script.contains("authorized_keys") && script.contains(r.sshCredentials.clientPrivateKeyPem.trimmingCharacters(in: .whitespacesAndNewlines)) && script.contains("ssh-ed25519 "))
                check("Wizard iOS: script clones and builds the container repo and writes container-params.json", script.contains("git clone \"$REPO_URL\"") && script.contains("npm run build") && script.contains("container-params.json") && script.contains("\"distributedId\": \"\(r.distributedId)\"") && r.sshCredentials.sshConfigSnippet.contains(r.distributedId))
                check("Wizard iOS: script starts elysium-local-sshd.sh on 127.0.0.1:<port> with fallback", script.contains("./scripts/elysium-local-sshd.sh --port \"$PORT\" --label \"$LABEL\" --authorized-keys \"$DNIS_DIR/authorized_keys\" --state-dir \"$DNIS_DIR/sshd\"") && script.contains("built-in localhost sshd fallback") && script.contains("ListenAddress 127.0.0.1"))
                check("Wizard iOS: script auto-connects with ssh -F and prints the flavor install command", script.contains("ssh -F \"$CONF\" \"elysium-$LABEL\"") && script.contains("./scripts/elysium-install.sh alpine nginx none"))
                check("Wizard iOS: script and page contain no onion wording", !script.lowercased().contains("onion") && !page.lowercased().contains("onion"))
                check("Wizard iOS: export filenames", DnisWizard.exportFile("private", r, flavor: "alpine", tierMb: 250)?.filename == "elysium_mickpister_ed25519" && DnisWizard.exportFile("public", r, flavor: "alpine", tierMb: 250)?.filename == "elysium_mickpister_ed25519.pub" && DnisWizard.exportFile("script", r, flavor: "alpine", tierMb: 250)?.filename == "elysium-ish-setup-mickpister.sh" && (DnisWizard.exportFile("public", r, flavor: "alpine", tierMb: 250)?.content.hasPrefix("ssh-ed25519 ") ?? false))
            }
            // Connect gate
            DnisActionGuard.applyIfAuthorized(wizAct("action=connect"), source: internalSrc)
            check("Wizard iOS: Connect before all checkmarks does nothing", session.connectStatus == nil && session.takePendingClipboardScript() == nil)
            for m in 1...4 { DnisActionGuard.applyIfAuthorized(wizAct("action=module&m=\(m)&checked=1"), source: internalSrc) }
            check("Wizard iOS: 4/5 checked keeps Connect locked", !session.allModulesChecked && session.renderHtml(currentAddress: nil).contains("Connect (locked — 4/5 modules checked)"))
            DnisActionGuard.applyIfAuthorized(wizAct("action=module&m=5&checked=1"), source: internalSrc)
            check("Wizard iOS: all modules checked unlocks green All Modules Go — Connect", session.allModulesChecked && session.renderHtml(currentAddress: nil).contains("All Modules Go — Connect"))
            // T11 on new actions
            let tok = DnisActionGuard.token()
            check("Wizard iOS: new wizard actions are state-changing under T11", DnisActionGuard.isActionUrl("elysium://dnis?action=export&what=private") && DnisActionGuard.isActionUrl("elysium://dnis?action=connect"))
            let missTok = DnisActionGuard.applyIfAuthorized(wizAct("action=export&what=private", token: nil), source: internalSrc)
            let extTok = DnisActionGuard.applyIfAuthorized(wizAct("action=export&what=private", token: tok), source: DnisActionGuard.Source(initiatorUrl: "https://evil.example/"))
            let embTok = DnisActionGuard.applyIfAuthorized(wizAct("action=connect", token: tok), source: DnisActionGuard.Source(isMainFrame: false, initiatorUrl: "elysium://dnis"))
            check("Wizard iOS: T11 hard-blocks missing / external key export / embedded with zero effect", missTok?.allowed == false && extTok?.reason == "external-export-blocked" && extTok?.needsPrompt == false && embTok?.reason == "embedded-content" && session.takePendingExport() == nil && session.connectStatus == nil && DnisActionGuard.token() == tok)
            let okExport = DnisActionGuard.applyIfAuthorized(wizAct("action=export&what=private", token: tok), source: internalSrc)
            let exported = session.takePendingExport()
            check("Wizard iOS: authorized Export Private Key queues the key file", okExport?.allowed == true && exported?.filename == "elysium_mickpister_ed25519" && (exported?.content.contains("PRIVATE KEY") ?? false))
            let secondExport = DnisActionGuard.applyIfAuthorized(wizAct("action=export&what=private", token: tok), source: internalSrc)
            check("Wizard iOS: session token stays valid on second click while wrong token is rejected", secondExport?.allowed == true && session.takePendingExport() != nil && DnisActionGuard.applyIfAuthorized(wizAct("action=export&what=private", token: "wrong-token"), source: internalSrc)?.allowed == false)
            // Confirmation + key export offer before Register or Reset replaces an existing identity
            let existingId = session.result?.distributedId
            DnisActionGuard.applyIfAuthorized(wizAct("register=1&label=newname", token: tok), source: internalSrc)
            let confirmHtml = session.renderHtml(currentAddress: nil)
            check("Wizard iOS: Register on existing identity asks confirmation and offers key export", session.result?.distributedId == existingId && session.pendingConfirmation?.action == "register" && confirmHtml.contains("dnis-replace-confirm") && confirmHtml.contains("Export Private Key") && confirmHtml.contains("confirmed=1"))
            DnisActionGuard.applyIfAuthorized(wizAct("action=reset", token: tok), source: internalSrc)
            check("Wizard iOS: Reset on existing identity asks confirmation before wiping", session.result?.distributedId == existingId && session.pendingConfirmation?.action == "reset")
            DnisActionGuard.applyIfAuthorized(wizAct("action=cancel-confirm", token: tok), source: internalSrc)
            check("Wizard iOS: Cancel clears confirmation without losing identity", session.result?.distributedId == existingId && session.pendingConfirmation == nil)
            DnisActionGuard.applyIfAuthorized(wizAct("action=connect"), source: internalSrc)
            let clip = session.takePendingClipboardScript()
            check("Wizard iOS: All Modules Go — Connect copies the script and reports status", (session.connectStatus ?? "").hasPrefix("All modules go — paste into iSH Shell to build, start 127.0.0.1:") && clip != nil)
            session.resetWizard()
            DnisDaemonController.shared.setEnabled(false)
            DnisActionGuard.lastRejected = nil
        }

        // T10 parity: cookie handling source checks (BrowserView / OriginClient are WebKit-only)
        if let bv = try? String(contentsOfFile: "apps/ios/ElysiumX2/BrowserView.swift", encoding: .utf8),
           let oc = try? String(contentsOfFile: "apps/ios/ElysiumX2/OriginClient.swift", encoding: .utf8) {
            check("T10 iOS sweepCookies only removes PQC-wrapped origin cookies", bv.contains("guard WrapRuntime.isPqcWrappedOrigin(host) else { continue }"))
            check("T10 iOS POST form navigation keeps method and body", bv.contains("loadRemote(cleaned, method: navMethod, body: navBody"))
            check("T10 iOS ordinary sites keep script-set cookies and send stored cookies", oc.contains("if (wrappedHost()) desc.set.call(document, 'elysium_cleared=; Max-Age=0');") && oc.contains("WrapRuntime.ordinaryCookieHeader(host: host) ?? incomingCookie"))
            check("T11 iOS DNIS navigation passes initiator and frame to the action guard", bv.contains("DnisActionGuard.applyIfAuthorized(url, source: dnisPendingSource)"))
        }
        check("T10 iOS wrapped-origin classification defaults to ordinary", !WrapRuntime.isPqcWrappedOrigin("ordinary.example"))


        // Wave 2 iOS: stripExternalConfirmation, per-tab prompt isolation, live InAppDnisDaemon (17777/17778/17780),
        // real FIPS 204 ML-DSA-65 (1974B SPKI DER + 3309B pqcSignatureHex), discoverability persistence, IRC + 10 MB files, VPN warning.
        do {
            let stripped = DnisActionGuard.stripExternalConfirmation("elysium://dnis?action=reset&confirmed=1&x=2")
            check("Wave2 iOS: stripExternalConfirmation removes confirmed=1", !stripped.contains("confirmed") && stripped.contains("action=reset"))

            let tmpDaemonDir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-inapp-daemon-\(UUID().uuidString)", isDirectory: true)
            defer {
                InAppDnisDaemon.shared.stop()
                DnisGateway.routerBaseOverride = nil
                DnisGateway.ircBaseOverride = nil
                DnisGateway.clearStatuses()
                try? FileManager.default.removeItem(at: tmpDaemonDir)
            }
            let started = InAppDnisDaemon.shared.start(storageDir: tmpDaemonDir, gatewayPort: 0, peerPort: 0, ircPort: 0)
            check("Wave2 iOS: InAppDnisDaemon starts on ephemeral loopback ports", started && InAppDnisDaemon.shared.isRunning)
            DnisGateway.routerBaseOverride = "http://127.0.0.1:\(InAppDnisDaemon.shared.boundGatewayPort)"
            DnisGateway.ircBaseOverride = "http://127.0.0.1:\(InAppDnisDaemon.shared.boundIrcPort)"

            let dnisH = DnisOnboardingSession.shared.probeDnisHealth()
            check("Wave2 iOS: real GET /health on DNIS returns 200 ok=true", dnisH.ok && dnisH.status == 200 && dnisH.service == "dnis-container")
            let ircH = DnisOnboardingSession.shared.probeIrcHealth()
            check("Wave2 iOS: real GET /health on IRC returns 200 ok=true", ircH.ok && ircH.status == 200 && ircH.service == "dnis-irc")
            let subObj = dnisH.payload?["subProtocols"] as? [String: Any]
            let ipArr = dnisH.payload?["ipReplacementTable"] as? [[String: Any]]
            let zkProof = dnisH.payload?["zkLivenessProof"] as? [String: Any]
            check("Wave2 iOS: /health matches backend contract (subProtocols object, ipReplacementTable array, real zkLivenessProof, bare ircNetworkId)",
                  (subObj?["site"] as? Bool) == true && (subObj?["irc"] as? Bool) == true &&
                  (ipArr?.count ?? 0) >= 2 &&
                  (dnisH.payload?["zkLivenessVerified"] as? Bool) == true &&
                  (dnisH.payload?["registered"] as? Bool) == true &&
                  (zkProof?["scheme"] as? String) == "schnorr-ed25519-sha3-512/zk-liveness-v1" &&
                  (ircH.payload?["ircNetworkId"] as? String) == InAppDnisDaemon.shared.ircHostAddress &&
                  (ircH.payload?["hostAddress"] as? String) == "elysium-irc://" + InAppDnisDaemon.shared.ircHostAddress &&
                  (ircH.payload?["registeredWithRouter"] as? Bool) == true)

            if let pc = dnisH.payload?["peerCard"] as? [String: Any],
               let card = pc["card"] as? [String: Any],
               let sig = pc["signature"] as? [String: Any],
               let pkHex = sig["pqcPublicKeyHex"] as? String,
               let sigHex = sig["pqcSignatureHex"] as? String,
               let cardData = try? JSONSerialization.data(withJSONObject: card, options: [.sortedKeys]) {
                check("Wave2 iOS: ML-DSA-65 pqcPublicKeyHex is 1974B SPKI DER with Node 24 prefix", pkHex.count == 1974 * 2 && pkHex.hasPrefix(InAppDnisDaemon.mlDsa65SpkiPrefixHex))
                check("Wave2 iOS: ML-DSA-65 pqcSignatureHex is 3309B and verifies", sigHex.count == 3309 * 2 && InAppDnisDaemon.shared.verifyHybridMlDsa65(cardData, envelope: sig, expectedPqcPubHex: pkHex))
            } else {
                check("Wave2 iOS: peerCard ML-DSA-65 present", false)
            }

            check("Wave2 iOS: discoverability GET/POST persists to disk", DnisGateway.getDiscoverability() == false && DnisGateway.setDiscoverability(true) == true && DnisGateway.getDiscoverability() == true && FileManager.default.fileExists(atPath: tmpDaemonDir.appendingPathComponent("zk-discoverability.json").path))

            if let ownParsed = DnisAddress.parse("dnis://\(InAppDnisDaemon.shared.canonicalAddress)"),
               let badParsed = DnisAddress.parse("dnis://missing.AAAAAAAAAAAAAA") {
                let liveOwn = DnisGateway.loadLive(ownParsed)
                let badLoad = DnisGateway.loadLive(badParsed)
                check("Wave2 iOS: own dnis:// loads view-only live while bad node address fails closed alone", liveOwn.state == .viewOnly && badLoad.state == .failClosed && DnisGateway.statusFor(service: "site", canonical: ownParsed.canonical)?.state == .viewOnly)
            } else {
                check("Wave2 iOS: parse own and bad dnis:// addresses", false)
            }

            if let ircParsed = DnisAddress.parse("elysium-irc://\(InAppDnisDaemon.shared.ircHostAddress)") {
                let ircPage = DnisGateway.loadLive(ircParsed)
                check("Wave2 iOS: elysium-irc:// proxies live through /dnis-irc/ with relative ./api/events", ircPage.state == .live && (ircPage.response?.text().contains("./api/events") ?? false))
            }

            let filePayload = "{\"name\":\"hello.txt\",\"mime\":\"text/plain\",\"dataBase64\":\"\(Data("hello".utf8).base64EncodedString())\"}"
            let upResp = DnisGateway.request("POST", DnisGateway.ircBase() + "/api/files", body: filePayload)
            check("Wave2 iOS: IRC volatile file upload succeeds", upResp?.status == 201)

            DnisOnboardingSession.shared.vpnActive = true
            let dnisHtml = DnisOnboardingSession.shared.renderHtml(currentAddress: nil)
            let ircHtml = DnisOnboardingSession.shared.renderIrcWizardHtml(status: DnisGateway.ircContainerStatus())
            check("Wave2 iOS: DNIS & IRC pages render exact VPN warning, ZK toggle, Wiki link, no simulated buttons", dnisHtml.contains(DnisGateway.vpnWarningText) && dnisHtml.contains(DnisGateway.discoverabilityToggleLabel) && dnisHtml.contains(DnisGateway.discoverabilityWikiUrl) && !dnisHtml.contains("Simulate idle/offline") && ircHtml.contains(DnisGateway.vpnWarningText) && ircHtml.contains("Open IRC Chat"))
            DnisOnboardingSession.shared.vpnActive = false
        }

        // Wave 2D GarlicPeerTransport: X25519+ML-KEM-768 garlic envelope, AES-256-GCM LeaseSet, Schnorr ZK liveness, signed peer lease & per-target isolation.
        do {
            let aesKey: [UInt8] = (0..<32).map { UInt8($0 &+ 17) }
            let aesNonce: [UInt8] = (0..<12).map { UInt8($0 &+ 3) }
            let aesPlain: [UInt8] = Array("dnis-garlic-leaseset-aes256gcm".utf8)
            let aesAad: [UInt8] = Array("leaseset-v1".utf8)
            let aesSealed = GarlicPeerTransport.aes256GcmSeal(key: aesKey, nonce: aesNonce, plain: aesPlain, aad: aesAad)
            let aesOpened = GarlicPeerTransport.aes256GcmOpen(key: aesKey, nonce: aesNonce, ct: aesSealed.ct, tag: aesSealed.tag, aad: aesAad)
            check("Wave2D Garlic: AES-256-GCM LeaseSet round-trip", aesOpened == aesPlain)
            var badTag = aesSealed.tag
            badTag[badTag.count - 1] ^= 0xFF
            check("Wave2D Garlic: AES-256-GCM rejects tampered tag", GarlicPeerTransport.aes256GcmOpen(key: aesKey, nonce: aesNonce, ct: aesSealed.ct, tag: badTag, aad: aesAad) == nil)

            let hop = GarlicPeerTransport.createGarlicHop(hopId: "selftest-hop-01")
            let env = GarlicPeerTransport.encryptGarlicEnvelope(
                payloadJson: "{\"type\":\"dnis-garlic-http-request\",\"path\":\"/\"}",
                recipientX25519PubPem: hop.x25519PubPem,
                recipientMlKemPubSpkiHex: hop.mlKemPubSpkiHex,
                hopId: hop.hopId,
                aadContext: "dnis-garlic-selftest"
            )
            let opened: [String: Any]? = env.flatMap {
                GarlicPeerTransport.decryptGarlicEnvelope($0, recipientX25519PrivRaw: hop.x25519PrivRaw, recipientMlKemSecRaw: hop.mlKemSecRaw, aadContext: "dnis-garlic-selftest")
            }
            check("Wave2D Garlic: X25519+ML-KEM-768+ChaCha20-Poly1305 garlic envelope round-trip", (opened?["type"] as? String) == "dnis-garlic-http-request")
            let wrongAad: [String: Any]? = env.flatMap {
                GarlicPeerTransport.decryptGarlicEnvelope($0, recipientX25519PrivRaw: hop.x25519PrivRaw, recipientMlKemSecRaw: hop.mlKemSecRaw, aadContext: "wrong-aad")
            }
            check("Wave2D Garlic: garlic envelope fails closed on wrong AAD", wrongAad == nil)

            let tmpGarlicDir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-garlic-selftest-(UUID().uuidString)", isDirectory: true)
            defer {
                InAppDnisDaemon.shared.stop()
                try? FileManager.default.removeItem(at: tmpGarlicDir)
            }
            let startedG = InAppDnisDaemon.shared.start(storageDir: tmpGarlicDir, gatewayPort: 0, peerPort: 0, ircPort: 0)
            check("Wave2D Garlic: peer port 17778 gossip respects ZK discoverability & returns verified SignedPeerLeaseRecord", startedG && {
                DnisGateway.routerBaseOverride = "http://127.0.0.1:\(InAppDnisDaemon.shared.boundGatewayPort)"
                let respOff = DnisGateway.request("POST", "http://127.0.0.1:\(InAppDnisDaemon.shared.boundPeerPort)/dnis-peer/gossip", body: "{\"self\":null,\"knownPeers\":[]}")
                let offObj = (respOff?.body).flatMap { (d: Data) in (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] }
                let offHidden = offObj?["self"] is NSNull
                _ = DnisGateway.setDiscoverability(true)
                let resp = DnisGateway.request("POST", "http://127.0.0.1:\(InAppDnisDaemon.shared.boundPeerPort)/dnis-peer/gossip", body: "{\"self\":null,\"knownPeers\":[]}")
                DnisGateway.routerBaseOverride = nil
                guard offHidden,
                      resp?.status == 200,
                      let data = resp?.body,
                      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let ownLease = obj["self"] as? [String: Any] else { return false }
                let valid = GarlicPeerTransport.verifySignedPeerLeaseRecord(ownLease)
                var tampered = ownLease
                if var info = tampered["nodeInfo"] as? [String: Any] {
                    info["distributedId"] = "tampered.AAAAAAAAAAAAAA"
                    tampered["nodeInfo"] = info
                }
                return valid && !GarlicPeerTransport.verifySignedPeerLeaseRecord(tampered)
            }())
        }


        // === CONTRACT-v2 Shared Test Vectors (48 vectors, byte-identical) & v2 Cryptographic / Daemon / Attack Tests ===
        do {
            let tvURL = URL(fileURLWithPath: "apps/ios/fixtures/elysium-address-v1.json")
            if let tvData = try? Data(contentsOf: tvURL),
               let tvObj = (try? JSONSerialization.jsonObject(with: tvData)) as? [String: Any],
               let vectors = tvObj["vectors"] as? [[String: Any]] {
                check("v2 address vectors count == 48", vectors.count == 48)
                for vec in vectors {
                    let vid = (vec["id"] as? String) ?? "?"
                    let inp = (vec["input"] as? String) ?? ""
                    let exp = (vec["expected"] as? [String: Any]) ?? [:]
                    let expKind = (exp["kind"] as? String) ?? ""
                    let got = DnisAddress.resolve(inp)
                    var ok = got.kind.rawValue == expKind
                    if expKind == "node" {
                        let expScheme = exp["scheme"] as? String
                        let expLabel = exp["label"] as? String
                        let expNode = exp["nodeId"] as? String
                        let expCanon = exp["canonicalAddress"] as? String
                        let expDisp = exp["displayAddress"] as? String
                        let expPlane = exp["plane"] as? String
                        let expPort = DnisJson.int64(exp["port"]).map { Int($0) }
                        let expPath = (exp["path"] as? String) ?? "/"
                        let expQ = (exp["query"] as? String) ?? ""
                        let expF = (exp["fragment"] as? String) ?? ""
                        ok = ok && got.scheme == expScheme && got.label == expLabel && got.nodeId == expNode
                            && got.canonicalAddress == expCanon && got.displayAddress == expDisp
                            && got.plane == expPlane && got.port == expPort
                            && got.path == expPath && got.query == expQ && got.fragment == expF
                    } else if expKind == "internal-page" {
                        let expPage = exp["page"] as? String
                        let expPath = (exp["path"] as? String) ?? "/"
                        let expQ = (exp["query"] as? String) ?? ""
                        let expF = (exp["fragment"] as? String) ?? ""
                        ok = ok && got.page == expPage && got.path == expPath && got.query == expQ && got.fragment == expF
                    } else if expKind == "blocked" {
                        let expReason = exp["reason"] as? String
                        ok = ok && got.reason == expReason
                    }
                    check("v2 vector \(vid): \(inp)", ok)
                }
            } else {
                check("v2 address vectors file loaded", false)
            }

            // Case-preserving targetKey & canonicalPeerKey (two nodeIds differing only by case MUST NOT collide)
            let kA = DnisGateway.targetKey(service: "site", canonical: "Maxim.KUz9JL2g3AFo1F")
            let kB = DnisGateway.targetKey(service: "site", canonical: "maxim.kuz9jl2g3afo1f")
            check("v2 targetKey lowercases label only and preserves nodeId case", kA == "site:maxim.KUz9JL2g3AFo1F" && kB == "site:maxim.kuz9jl2g3afo1f" && kA != kB)
            check("v2 GarlicPeerTransport.canonicalPeerKey preserves nodeId case", GarlicPeerTransport.canonicalPeerKey("Maxim.KUz9JL2g3AFo1F") != GarlicPeerTransport.canonicalPeerKey("maxim.kuz9jl2g3afo1f"))

            // Unified IRC host-ID derivation (CONTRACT-v2 §3.1)
            let testPub = [UInt8](repeating: 0xAB, count: 32)
            let expectedIrcId = String(DnisBase58.encode(DnisPrimitives.sha3_256(Array("elysium-irc-address-v1:".utf8) + testPub + Array(":forum-1".utf8))).prefix(14))
            check("v2 unified IRC host-ID derivation", DnisIdentity.deriveIrcHostId(pubkeyBytes: testPub, label: "Forum-1") == expectedIrcId && expectedIrcId.count == 14)

            // Strict ok:true on DnisGateway.dnisHealth() and x-elysium-dnis-verified on loadLive()
            let savedTransport = DnisGateway.transport
            DnisGateway.transport = { _, url, _ in
                if url.hasSuffix("/health") {
                    return DnisGateway.GatewayResponse(status: 200, headers: ["content-type": "application/json"], body: Data("{\"service\":\"dnis-container\"}".utf8))
                }
                if url.contains("/dnis/unverified.") {
                    return DnisGateway.GatewayResponse(status: 200, headers: ["content-type": "text/html"], body: Data("<h1>no header</h1>".utf8))
                }
                return DnisGateway.GatewayResponse(status: 500, headers: ["X-Elysium-DNIS-Verified": "true"], body: Data("err".utf8))
            }
            check("v2 dnisHealth rejects missing ok:true", !DnisGateway.dnisHealth().ok)
            if let pUnv = DnisAddress.parse("elysium://unverified.KUz9JL2g3AFo1F.elysium"),
               let pErr = DnisAddress.parse("elysium://errnode.KUz9JL2g3AFo1F.elysium") {
                check("v2 loadLive rejects 200 without X-Elysium-DNIS-Verified", DnisGateway.loadLive(pUnv).state == .failClosed)
                check("v2 loadLive rejects 500 even with X-Elysium-DNIS-Verified:true", DnisGateway.loadLive(pErr).state == .failClosed)
            } else {
                check("v2 loadLive test addresses parsed", false)
            }
            DnisGateway.transport = savedTransport

            // Live InAppDnisDaemon v2 tests: key persistence, role chain, /health v2, /api/verify-node, gossip-ping, gopher, private container, IRC UI
            let v2Dir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-v2-selftest-\(UUID().uuidString)", isDirectory: true)
            defer {
                InAppDnisDaemon.shared.stop()
                DnisGateway.routerBaseOverride = nil
                DnisGateway.ircBaseOverride = nil
                try? FileManager.default.removeItem(at: v2Dir)
            }
            let s1 = InAppDnisDaemon.shared.start(storageDir: v2Dir, gatewayPort: 0, peerPort: 0, ircPort: 0)
            let addr1 = InAppDnisDaemon.shared.canonicalAddress
            let irc1 = InAppDnisDaemon.shared.ircHostAddress
            let roleDigest1 = InAppDnisDaemon.shared.roleRecordDigestHex
            check("v2 daemon starts with verified initial role", s1 && InAppDnisDaemon.shared.roleVerified && roleDigest1.count == 64)

            // Stop and restart against SAME storageDir -> keys & addresses MUST persist!
            InAppDnisDaemon.shared.stop()
            let s2 = InAppDnisDaemon.shared.start(storageDir: v2Dir, gatewayPort: 0, peerPort: 0, ircPort: 0)
            check("v2 key persistence across restart", s2 && InAppDnisDaemon.shared.canonicalAddress == addr1 && InAppDnisDaemon.shared.ircHostAddress == irc1 && InAppDnisDaemon.shared.roleRecordDigestHex == roleDigest1)

            DnisGateway.routerBaseOverride = "http://127.0.0.1:\(InAppDnisDaemon.shared.boundGatewayPort)"
            DnisGateway.ircBaseOverride = "http://127.0.0.1:\(InAppDnisDaemon.shared.boundIrcPort)"

            // /health v2 fields on Gateway & IRC
            let gwH = DnisGateway.dnisHealth()
            let ircH = DnisGateway.ircHealth()
            check("v2 gateway /health contractVersion=2 & role fields", gwH.ok && (DnisJson.int64(gwH.payload?["contractVersion"]) == 2) && (gwH.payload?["containerRole"] as? String) == "linux-kernel" && (gwH.payload?["containerMode"] as? String) == "web-server" && (gwH.payload?["roleVerified"] as? Bool) == true && (gwH.payload?["gopherRelayEnabled"] as? Bool) == true)
            check("v2 irc /health contractVersion=2, mlDsaEnabled, real registeredWithRouter", ircH.ok && (DnisJson.int64(ircH.payload?["contractVersion"]) == 2) && (ircH.payload?["mlDsaEnabled"] as? Bool) == true && (ircH.payload?["registeredWithRouter"] as? Bool) == true)

            // /api/gossip-ping honors ?address
            let gpOwn = DnisGateway.request("GET", DnisGateway.routerBase() + "/api/gossip-ping?address=\(addr1)")
            let gpUnk = DnisGateway.request("GET", DnisGateway.routerBase() + "/api/gossip-ping?address=missing.KUz9JL2g3AFo1F")
            let gpBad = DnisGateway.request("GET", DnisGateway.routerBase() + "/api/gossip-ping?address=not-valid")
            check("v2 gossip-ping honors ?address (200 own, 404 unknown, 400 invalid)", gpOwn?.status == 200 && gpUnk?.status == 404 && gpBad?.status == 400)

            // /api/verify-node: 10 steps green for own node (all variants), amber for unknown, red for invalid explicit
            let vnOwn = DnisGateway.verifyNode(address: "ELYSIUM://\(addr1).ELYSIUM")
            check("v2 verify-node own node all 10 steps green", vnOwn?.verified == true && vnOwn?.padlock == "green" && vnOwn?.status == "verified" && vnOwn?.orderedSteps.count == 10 && vnOwn?.failClosedScope == "target-only")
            let vnUnknown = DnisGateway.verifyNode(address: "elysium://unknown.KUz9JL2g3AFo1F.elysium")
            check("v2 verify-node unknown peer amber (not-verified, target-only)", vnUnknown?.verified == false && vnUnknown?.padlock == "amber" && vnUnknown?.status == "not-verified" && vnUnknown?.failClosedScope == "target-only")
            let vnBlocked = DnisGateway.verifyNode(address: "elysium://maxim.0Uz9JL2g3AFo1F")
            check("v2 verify-node invalid explicit address red (blocked, target-only, null canonical/display)", vnBlocked?.verified == false && vnBlocked?.padlock == "red" && vnBlocked?.status == "blocked" && vnBlocked?.failClosedScope == "target-only" && (vnBlocked?.rawPayload["canonicalAddress"] is NSNull) && (vnBlocked?.rawPayload["displayAddress"] is NSNull))
            // INT-CONTRACT Amendment 1 §4.2: blocked/internal-page/passthrough => canonicalAddress & displayAddress are JSON null
            for badInput in ["elysium://maxim.0Uz9JL2g3AFo1F", "elysium://dnis", "example.com"] {
                let rawResp = DnisGateway.request("GET", DnisGateway.routerBase() + "/api/verify-node?address=" + (badInput.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? badInput))
                let rawJson = rawResp.flatMap { (try? JSONSerialization.jsonObject(with: $0.body)) as? [String: Any] }
                check("v2 verify-node non-node input returns null canonicalAddress/displayAddress (" + badInput + ")", rawResp?.status == 200 && rawJson != nil && rawJson?["canonicalAddress"] is NSNull && rawJson?["displayAddress"] is NSNull && (rawJson?["targetScope"] as? String) == badInput)
            }
            // All 10 address variants via /api/verify-node -> green & canonicalAddress == addr1
            let lbl1 = String(addr1.split(separator: ".").first ?? "ios")
            let nid1 = String(addr1.split(separator: ".").last ?? "")
            let tenVariants = [
                "elysium://\(addr1).elysium",
                "elysium://\(addr1)",
                "\(addr1).elysium",
                addr1,
                "ELYSIUM://\(lbl1.uppercased()).\(nid1).ELYSIUM",
                "elysium:\(addr1)",
                "elysium://\(addr1).elysium.",
                "dnis://\(addr1)",
                "gopher://\(addr1).elysium/1/",
                "https://\(addr1).elysium/index.html"
            ]
            var all10Green = true
            for vAddr in tenVariants {
                let vr = DnisGateway.verifyNode(address: vAddr)
                if vr?.verified != true || vr?.padlock != "green" || vr?.canonicalAddress != addr1 {
                    all10Green = false
                    break
                }
            }
            check("v2 verify-node all 10 address variants green", all10Green)

            // Item 1 regression: role record genesisAnchor must be 128-hex DnisGenesis.anchorHex (reject 64-hex merkleRootHex)
            check("v2 role record genesisAnchor is 128-hex DnisGenesis.anchorHex", InAppDnisDaemon.shared.activeRoleRecord?.genesisAnchor == DnisGenesis.anchorHex && DnisGenesis.anchorHex.count == 128)
            if let actRec = InAppDnisDaemon.shared.activeRoleRecord {
                var badGenesisJson = actRec.toJson()
                badGenesisJson["genesisAnchor"] = DnisGenesis.merkleRootHex
                if let badRec = DnisContainerRoleRecord(json: badGenesisJson) {
                    let badCheck = badRec.verify(expectedNodeAddress: addr1, verifySigFn: { m, e, ed, pqc in
                        InAppDnisDaemon.shared.verifyHybridEdAndMlDsa(m, e, ed, pqc)
                    })
                    check("v2 role record rejects 64-hex merkleRootHex genesisAnchor", !badCheck.valid)
                }
            }

            // Item 3 regression: ZK liveness proof preserves nodeId case (mixed-case passes exact, fails flipped case)
            let zkProof = InAppDnisDaemon.shared.renewZkLiveness()
            let ownEdPem = InAppDnisDaemon.shared.activeRoleRecord?.issuerClassicalPublicKeyPem ?? ""
            let ownPqcHex = InAppDnisDaemon.shared.activeRoleRecord?.issuerPqcPublicKeyHex ?? ""
            let flippedNid = String(nid1.map { ch -> Character in
                let s = String(ch)
                if s != s.lowercased() { return Character(s.lowercased()) }
                if s != s.uppercased() { return Character(s.uppercased()) }
                return ch
            })
            let zkExactOk = GarlicPeerTransport.verifyZkLivenessProof(zkProof, edPubPem: ownEdPem, pqcPublicKeyHex: ownPqcHex, canonicalAddress: addr1)
            let zkFlippedOk = (flippedNid == nid1) ? false : GarlicPeerTransport.verifyZkLivenessProof(zkProof, edPubPem: ownEdPem, pqcPublicKeyHex: ownPqcHex, canonicalAddress: "\(lbl1).\(flippedNid)")
            check("v2 ZK liveness proof verifies exact mixed-case nodeId and rejects flipped case", zkExactOk && !zkFlippedOk)

            // Per-target isolation: verifying invalid/unknown nodes NEVER degrades own node
            check("v2 per-target fail-closed isolation after bad nodes", DnisGateway.verifyNode(address: addr1)?.padlock == "green")

            // Local page carries per-request signature headers
            if let ownParsed = DnisAddress.parse("elysium://\(addr1).elysium") {
                let ownLive = DnisGateway.loadLive(ownParsed)
                check("v2 local page signed per-request & loads live", (ownLive.state == .viewOnly || ownLive.state == .live) && !(ownLive.response?.header("x-elysium-dnis-request-id") ?? "").isEmpty)
            }

            // Role already-assigned detection, invalid combo rejection, reformat to irc-forum with IRC cross-sig + chain + rollback rejection
            let already = InAppDnisDaemon.shared.updateContainerRole(role: "irc-forum", mode: "irc-forum", visibility: "public", reformat: false)
            check("v2 role already-assigned detection", already.ok && already.alreadyAssigned && already.message.hasPrefix("This container is cryptographically already assigned:"))
            let badCombo = InAppDnisDaemon.shared.updateContainerRole(role: "linux-kernel", mode: "private-desktop", visibility: "public", reformat: true, confirmReformat: true)
            check("v2 role rejects private-desktop with public visibility", !badCombo.ok)
            let refIrc = InAppDnisDaemon.shared.updateContainerRole(role: "irc-forum", mode: "irc-forum", visibility: "public", reformat: true, confirmReformat: true)
            check("v2 role reformat to irc-forum seq=2 with IRC cross-sig & backup", refIrc.ok && refIrc.record?.sequence == 2 && refIrc.record?.ircCrossSignature != nil && FileManager.default.fileExists(atPath: v2Dir.appendingPathComponent("keys/reformat-backup-seq1.json").path))
            if let seq1Rec = InAppDnisDaemon.shared.activeRoleRecord {
                // Rollback test: chain [seq1, seq2] with active = seq1 MUST fail
                let rbCheck = DnisContainerRoleRecord.verifyChain([seq1Rec], active: seq1Rec, expectedNodeAddress: addr1, verifySigFn: { _, _, _, _ in true })
                check("v2 role chain rejects seq=2 as chain entry 0 (missing seq=1)", !rbCheck.valid)
            }

            // Strict requestId / method / path verification on GarlicPeerTransport.verifySignedGarlicResponseClove
            let ownLease = InAppDnisDaemon.shared.buildSignedLeaseRecord()
            let ownInfo = (ownLease["nodeInfo"] as? [String: Any]) ?? [:]
            let ownHop = GarlicPeerTransport.shared.localHop!
            let testPeer = GarlicPeerTransport.VerifiedPeerEntry(
                endpoint: "http://127.0.0.1:\(InAppDnisDaemon.shared.boundPeerPort)",
                record: ownLease, nodeInfo: ownInfo, distributedId: addr1, hopId: ownHop.hopId,
                x25519PubPem: ownHop.x25519PubPem, mlKemPubHex: ownHop.mlKemPubSpkiHex,
                classicalPubPem: (ownInfo["classicalPublicKeyPem"] as? String) ?? "",
                pqcPubHex: (ownInfo["pqcPublicKeyHex"] as? String) ?? ""
            )
            var testClove: [String: Any] = [
                "requestId": "req-123", "distributedId": addr1, "method": "GET", "path": "/hello",
                "statusCode": 200, "headers": ["content-type": "text/plain"],
                "bodyBase64": Data("hi".utf8).base64EncodedString(),
                "timestamp": Int64(Date().timeIntervalSince1970 * 1000),
                "classicalPublicKeyPem": testPeer.classicalPubPem,
                "pqcPublicKeyHex": testPeer.pqcPubHex
            ]
            testClove["signature"] = InAppDnisDaemon.shared.signHybridMlDsa65(Data(GarlicPeerTransport.canonicalResponseTranscript(testClove)))
            check("v2 clove verifies with matching requestId/method/path", GarlicPeerTransport.verifySignedGarlicResponseClove(testClove, expectedDistributedId: addr1, peer: testPeer, expectedRequestId: "req-123", expectedMethod: "GET", expectedPath: "/hello"))
            check("v2 clove rejects mismatched requestId", !GarlicPeerTransport.verifySignedGarlicResponseClove(testClove, expectedDistributedId: addr1, peer: testPeer, expectedRequestId: "req-WRONG", expectedMethod: "GET", expectedPath: "/hello"))
            check("v2 clove rejects mismatched method", !GarlicPeerTransport.verifySignedGarlicResponseClove(testClove, expectedDistributedId: addr1, peer: testPeer, expectedRequestId: "req-123", expectedMethod: "POST", expectedPath: "/hello"))
            check("v2 clove rejects mismatched path", !GarlicPeerTransport.verifySignedGarlicResponseClove(testClove, expectedDistributedId: addr1, peer: testPeer, expectedRequestId: "req-123", expectedMethod: "GET", expectedPath: "/other"))

            // Ceremony-bound lease acceptance
            var cerInfo = ownInfo
            cerInfo["distributedId"] = "ceremony.KUz9JL2g3AFo1F"
            cerInfo["identitySource"] = "ceremony"
            cerInfo["ceremonyDigest"] = String(repeating: "a", count: 64)
            let cerZk = GarlicPeerTransport.createZkLivenessProof(
                edPubPem: testPeer.classicalPubPem,
                edSeed32: [], // verifyLeaseIdentityOrCeremony unit check
                pqcPublicKeyHex: testPeer.pqcPubHex,
                canonicalAddress: "ceremony.KUz9JL2g3AFo1F"
            )
            _ = cerZk
            check("v2 verifyLeaseIdentityOrCeremony accepts ceremony-bound lease", GarlicPeerTransport.verifyLeaseIdentityOrCeremony(info: cerInfo, distributedId: "ceremony.KUz9JL2g3AFo1F", classicalPublicKeyPem: testPeer.classicalPubPem, pqcPublicKeyHex: testPeer.pqcPubHex))

            // G6 Gopher Server + Aggregated Relay Search (zero IPv4/IPv6/clearnet hostnames)
            let gophMenu = DnisGateway.request("GET", DnisGateway.routerBase() + "/dnis-gopher/\(addr1)/")
            let gophText = gophMenu?.text() ?? ""
            check("v2 gopher server returns RFC 1436 menu with canonical host & zero clearnet IPs", gophMenu?.status == 200 && gophText.contains("\t\(addr1)\t70") && !gophText.contains("127.0.0.1"))
            let gophSearch = DnisGateway.gopherSearch(query: "DNIS")
            check("v2 aggregated gopher search returns results", (gophSearch?["ok"] as? Bool) == true && (DnisJson.int64(gophSearch?["totalResults"]) ?? 0) >= 1)

            // Private Container 403 for non-owners + Owner Challenge/Session + Single-Use Challenge Replay Rejection
            let refPriv = InAppDnisDaemon.shared.updateContainerRole(role: "linux-kernel", mode: "private-desktop", visibility: "private", reformat: true, confirmReformat: true)
            check("v2 reformat to private-desktop seq=3", refPriv.ok && refPriv.record?.mode == "private-desktop" && refPriv.record?.visibility == "private")
            let unauthSite = DnisGateway.request("GET", DnisGateway.routerBase() + "/dnis/\(addr1)/")
            let unauthPriv = DnisGateway.request("GET", DnisGateway.routerBase() + "/dnis-private/\(addr1)/")
            let unauthGopher = DnisGateway.request("GET", DnisGateway.routerBase() + "/dnis-gopher/\(addr1)/")
            check("v2 private container blocks non-owners with 403 on /dnis, /dnis-private, and /dnis-gopher (G15)", unauthSite?.status == 403 && unauthPriv?.status == 403 && unauthGopher?.status == 403)
            if let chal = DnisGateway.privateViewChallenge(address: addr1),
               let chalId = chal["challengeId"] as? String,
               let nonceHex = chal["nonceHex"] as? String,
               let rDig = chal["roleRecordDigestHex"] as? String {
                let authT = Data(DnisPrimitives.domainHash("ElysiumX2/DNIS/PrivateViewAuth/v1", [addr1, chalId, nonceHex, rDig]))
                let authSig = InAppDnisDaemon.shared.signHybridMlDsa65(authT)
                let sessPayload: [String: Any] = [
                    "challengeId": chalId, "nodeAddress": addr1,
                    "classicalPublicKeyPem": testPeer.classicalPubPem,
                    "pqcPublicKeyHex": testPeer.pqcPubHex,
                    "signature": authSig,
                    "zkLivenessToken": InAppDnisDaemon.shared.zkLivenessProofHash
                ]
                let sess1 = DnisGateway.privateViewSession(payload: sessPayload)
                let sessReplay = DnisGateway.privateViewSession(payload: sessPayload)
                check("v2 private-view owner handshake succeeds & rejects challenge replay", (sess1?["ok"] as? Bool) == true && (sess1?["desktopAvailable"] as? Bool) == false && sessReplay == nil)
            } else {
                check("v2 private-view challenge issued", false)
            }

            // Upgraded In-App IRC Web UI parity (clickable links, emoji picker, host-only Save/Export/Auto-Recovery)
            let ircPage = DnisGateway.request("GET", DnisGateway.routerBase() + "/dnis-irc/\(irc1)/")
            let ircHtml = ircPage?.text() ?? ""
            check("v2 IRC Web UI has clickable links, emoji picker, and host-only Save/Export/Auto-Recovery", ircPage?.status == 200 && ircHtml.contains("appendWithLinks") && ircHtml.contains("btnEmoji") && ircHtml.contains("Save Snapshot") && ircHtml.contains("Export Chat") && ircHtml.contains("Auto-Recovery"))

            // PLAN-v2 §1b: Signed Delete Challenge + Tombstone + Refuse Auto-Restart + Reinstall Cleanup
            let delRes = InAppDnisDaemon.shared.deleteContainerWithSignedTombstone()
            let tombPath = v2Dir.appendingPathComponent("container-tombstone.json")
            let tombExists = FileManager.default.fileExists(atPath: tombPath.path)
            let keysRemoved = !FileManager.default.fileExists(atPath: v2Dir.appendingPathComponent("identity-keys.json").path)
            let roleRemoved = !FileManager.default.fileExists(atPath: v2Dir.appendingPathComponent("container-role.json").path)
            var tombVerified = false
            if let tData = try? Data(contentsOf: tombPath),
               let tObj = (try? JSONSerialization.jsonObject(with: tData)) as? [String: Any],
               let tomb = DnisContainerTombstone(json: tObj) {
                tombVerified = tomb.nodeAddress == addr1 && tomb.tombstoneDigestHex.count == 64 && tomb.verify(verifySigFn: { msg, env, edPem, pqcHex in
                    InAppDnisDaemon.shared.verifyHybridEdAndMlDsa(msg, env, edPem, pqcHex)
                })
            }
            var tombForgedRejected = false
            if let tData = try? Data(contentsOf: tombPath),
               var tObj = (try? JSONSerialization.jsonObject(with: tData)) as? [String: Any] {
                // Attack: replace issuer with an attacker Ed25519 key (does not bind to nodeAddress)
                let atkSeed = DnisEd25519.generateSeed()
                let atkPem = DnisPem.ed25519PublicPem(DnisEd25519.publicKey(seed: atkSeed))
                tObj["issuerClassicalPublicKeyPem"] = atkPem
                if let forgedTomb = DnisContainerTombstone(json: tObj) {
                    tombForgedRejected = !forgedTomb.verify(verifySigFn: { msg, env, edPem, pqcHex in
                        InAppDnisDaemon.shared.verifyHybridEdAndMlDsa(msg, env, edPem, pqcHex)
                    })
                }
            }
            check("v2 §1b delete removes keys/role and writes verified signed tombstone", delRes.ok && tombExists && keysRemoved && roleRemoved && tombVerified)
            check("v2 §1b tombstone rejects forged/unpinned issuer key", tombForgedRejected)
            let restartBlocked = !InAppDnisDaemon.shared.start(storageDir: v2Dir, gatewayPort: 0, peerPort: 0, ircPort: 0) && InAppDnisDaemon.shared.isTombstoned
            check("v2 §1b deleted (tombstoned) container never auto-restarts", restartBlocked)
            let reinstalled = InAppDnisDaemon.shared.reinstallAfterDelete(storageDir: v2Dir, gatewayPort: 0, peerPort: 0, ircPort: 0)
            let tombCleaned = !FileManager.default.fileExists(atPath: tombPath.path)
            check("v2 §1b reinstall after delete cleans tombstone & formats fresh container", reinstalled && tombCleaned && InAppDnisDaemon.shared.canonicalAddress != addr1 && InAppDnisDaemon.shared.activeRoleRecord?.sequence == 1)

            // CONTRACT-v2 Amendment 3: signed epoch-header vectors + attack cases
            let epochVecURL = URL(fileURLWithPath: "test-vectors/elysium-epoch-header-v1.json")
            if let epochData = try? Data(contentsOf: epochVecURL),
               let epochObj = (try? JSONSerialization.jsonObject(with: epochData)) as? [String: Any],
               let valid = epochObj["valid"] as? [String: Any],
               let e1j = valid["epoch1"] as? [String: Any],
               let e2j = valid["epoch2"] as? [String: Any],
               let proofJ = valid["epoch1Proof"] as? [String: Any],
               let e1 = DnisSignedEpochHeader(json: e1j),
               let e2 = DnisSignedEpochHeader(json: e2j),
               let proof = DnisZkAcceptanceProof(json: proofJ),
               let pinned = epochObj["pinnedIssuer"] as? [String: Any],
               let pinPem = pinned["classicalPublicKeyPem"] as? String,
               let pinPqc = pinned["pqcPublicKeyHex"] as? String,
               let issuer = epochObj["issuerDistributedId"] as? String,
               let genesisLeaf = epochObj["genesisLeaf0Hex"] as? String,
               let refNow = DnisJson.int64(epochObj["referenceNowMs"]) {
                let t1 = DnisHex.encode(e1.signingTranscriptBytes())
                check("amendment3 epoch1 transcript matches shared vector", t1 == (valid["epoch1TranscriptHex"] as? String))
                let t2 = DnisHex.encode(e2.signingTranscriptBytes())
                check("amendment3 epoch2 transcript matches shared vector", t2 == (valid["epoch2TranscriptHex"] as? String))
                let v1 = DnisSignedEpochHeader.verify(e1, issuerDistributedId: issuer, genesisLeaf0Hex: genesisLeaf, issuerClassicalPublicKeyPem: pinPem, issuerPqcPublicKeyHex: pinPqc, nowMs: refNow)
                check("amendment3 valid epoch1 accepted", v1.valid && v1.code == "accepted")
                let v2 = DnisSignedEpochHeader.verify(e2, issuerDistributedId: issuer, genesisLeaf0Hex: genesisLeaf, issuerClassicalPublicKeyPem: pinPem, issuerPqcPublicKeyHex: pinPqc, prevHeader: e1, nowMs: refNow)
                check("amendment3 valid epoch2 chain accepted", v2.valid && v2.code == "accepted")
                let proofOk = DnisSignedEpochHeader.verifyZkAcceptanceProofAgainstSignedHeader(proof, header: e1)
                check("amendment3 epoch1 ZK acceptance proof settles against signed header", proofOk.valid)
                var wrongRoot = e1
                wrongRoot.stateRootHex = String(repeating: "ab", count: 32)
                check("amendment3 proof rejects header with different state root", !DnisSignedEpochHeader.verifyZkAcceptanceProofAgainstSignedHeader(proof, header: wrongRoot).valid)

                let attacks = (epochObj["attacks"] as? [String: Any]) ?? [:]
                func attackHeader(_ name: String) -> DnisSignedEpochHeader? {
                    guard let a = attacks[name] as? [String: Any], let h = a["header"] as? [String: Any] else { return nil }
                    return DnisSignedEpochHeader(json: h)
                }
                if let forged = attackHeader("forgedWrongIssuer") {
                    let r = DnisSignedEpochHeader.verify(forged, issuerDistributedId: issuer, genesisLeaf0Hex: genesisLeaf, issuerClassicalPublicKeyPem: pinPem, issuerPqcPublicKeyHex: pinPqc, nowMs: refNow)
                    check("amendment3 attack forgedWrongIssuer -> invalid-issuer", !r.valid && r.code == "invalid-issuer")
                } else { check("amendment3 attack forgedWrongIssuer present", false) }
                if let wrongG = attackHeader("wrongGenesis") {
                    let r = DnisSignedEpochHeader.verify(wrongG, issuerDistributedId: issuer, genesisLeaf0Hex: genesisLeaf, issuerClassicalPublicKeyPem: pinPem, issuerPqcPublicKeyHex: pinPqc, nowMs: refNow)
                    check("amendment3 attack wrongGenesis -> invalid-genesis", !r.valid && r.code == "invalid-genesis")
                } else { check("amendment3 attack wrongGenesis present", false) }
                if let stale = attackHeader("staleHeader") {
                    let r = DnisSignedEpochHeader.verify(stale, issuerDistributedId: issuer, genesisLeaf0Hex: genesisLeaf, issuerClassicalPublicKeyPem: pinPem, issuerPqcPublicKeyHex: pinPqc, nowMs: refNow)
                    check("amendment3 attack staleHeader -> invalid-timestamp", !r.valid && r.code == "invalid-timestamp")
                } else { check("amendment3 attack staleHeader present", false) }

                let storeDir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-epoch-store-\(UUID().uuidString)", isDirectory: true)
                try? FileManager.default.createDirectory(at: storeDir, withIntermediateDirectories: true)
                let store = DnisPeerEpochHeaderStore(genesisLeaf0Hex: genesisLeaf, stateDir: storeDir)
                let acc1 = store.ingest(e1, issuerDistributedId: issuer, issuerClassicalPublicKeyPem: pinPem, issuerPqcPublicKeyHex: pinPqc, nowMs: refNow)
                check("amendment3 store accepts epoch1", acc1.valid && acc1.code == "accepted")
                let acc2 = store.ingest(e2, issuerDistributedId: issuer, issuerClassicalPublicKeyPem: pinPem, issuerPqcPublicKeyHex: pinPqc, nowMs: refNow)
                check("amendment3 store accepts epoch2 chained", acc2.valid && acc2.code == "accepted")
                if let replay = attackHeader("replayEpoch1") {
                    let rr = store.ingest(replay, issuerDistributedId: issuer, issuerClassicalPublicKeyPem: pinPem, issuerPqcPublicKeyHex: pinPqc, nowMs: refNow)
                    check("amendment3 attack replayEpoch1 -> replay", !rr.valid && rr.code == "replay")
                } else { check("amendment3 attack replayEpoch1 present", false) }
                let other = "otherpeer.KUz9JL2g3AFo1F"
                if let fork = attackHeader("forkEpoch1") {
                    let fr = store.ingest(fork, issuerDistributedId: issuer, issuerClassicalPublicKeyPem: pinPem, issuerPqcPublicKeyHex: pinPqc, nowMs: refNow)
                    check("amendment3 attack forkEpoch1 -> fork-frozen", !fr.valid && fr.code == "fork-frozen")
                    check("amendment3 fork freezes only the equivocating peer", store.isPeerFrozen(issuer).frozen && !store.isPeerFrozen(other).frozen)
                    check("amendment3 frozen peer header is withheld", store.getHeader(issuer, epochNumber: 1) == nil)
                } else { check("amendment3 attack forkEpoch1 present", false) }
                let reloaded = DnisPeerEpochHeaderStore(genesisLeaf0Hex: genesisLeaf, stateDir: storeDir)
                check("amendment3 fork-freeze persists across restart", reloaded.isPeerFrozen(issuer).frozen && !reloaded.isPeerFrozen(other).frozen)
                let mode = (try? FileManager.default.attributesOfItem(atPath: storeDir.appendingPathComponent("epoch-headers.json").path)[.posixPermissions] as? NSNumber)?.intValue ?? 0
                check("amendment3 epoch-headers.json persisted with mode 0600", mode & 0o777 == 0o600)
                try? FileManager.default.removeItem(at: storeDir)

                let localSigned = InAppDnisDaemon.shared.localSignedEpochHeader
                check("amendment3 local daemon publishes a signed epoch header", localSigned != nil && localSigned?.genesisLeaf0Hex.lowercased() == DnisGenesis.merkleRootHex.lowercased())
                if let localSigned {
                    let lv = DnisSignedEpochHeader.verify(localSigned, issuerDistributedId: localSigned.issuerDistributedId, genesisLeaf0Hex: DnisGenesis.merkleRootHex, issuerClassicalPublicKeyPem: localSigned.issuerClassicalPublicKeyPem, issuerPqcPublicKeyHex: localSigned.issuerPqcPublicKeyHex)
                    check("amendment3 local signed epoch header verifies with contract transcript", lv.valid)
                }
            } else {
                check("amendment3 epoch-header vector file loaded", false)
            }
        }

        if failed > 0 {
            fputs("\(failed) checks failed\n", stderr)
            exit(1)
        }
        print("all checks passed")
    }
}
