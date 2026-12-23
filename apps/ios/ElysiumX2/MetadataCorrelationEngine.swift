import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// MARK: - Web-to-Organic Metadata Harvesting & Keyword Correlation

/// Structured page metadata harvested statelessly and cookie-free from open-web pages
/// returned by Web Compare or any open-web organic crawl.
struct HarvestedMetadata: Equatable {
    var url: String
    var canonicalUrl: String
    var domain: String
    var title: String
    var metaDescription: String
    var ogTitle: String
    var ogDescription: String
    var metaKeywords: [String]
    var h1: [String]
    var h2: [String]
    var keyphrases: [String]
    var harvestedAt: Double
    var quality: Double
    var queries: [String]

    init(
        url: String,
        canonicalUrl: String,
        domain: String,
        title: String,
        metaDescription: String,
        ogTitle: String,
        ogDescription: String,
        metaKeywords: [String],
        h1: [String],
        h2: [String],
        keyphrases: [String],
        harvestedAt: Double,
        quality: Double,
        queries: [String] = []
    ) {
        self.url = url
        self.canonicalUrl = canonicalUrl
        self.domain = domain
        self.title = title
        self.metaDescription = metaDescription
        self.ogTitle = ogTitle
        self.ogDescription = ogDescription
        self.metaKeywords = metaKeywords
        self.h1 = h1
        self.h2 = h2
        self.keyphrases = keyphrases
        self.harvestedAt = harvestedAt
        self.quality = quality
        self.queries = queries
    }

    var allText: String {
        ([title, ogTitle, metaDescription, ogDescription] + metaKeywords + h1 + h2 + keyphrases)
            .filter { !$0.isEmpty }.joined(separator: " ")
    }

    var headingsAndKeywords: String { (h1 + h2 + metaKeywords + keyphrases).joined(separator: " ") }

    var descriptionText: String { [metaDescription, ogDescription].filter { !$0.isEmpty }.joined(separator: " ") }

    var displayTitle: String {
        if !title.isEmpty { return title }
        if !ogTitle.isEmpty { return ogTitle }
        return domain
    }

    func toJSON() -> [String: Any] {
        [
            "url": url, "canonicalUrl": canonicalUrl, "domain": domain, "title": title,
            "metaDescription": metaDescription, "ogTitle": ogTitle, "ogDescription": ogDescription,
            "metaKeywords": metaKeywords, "h1": h1, "h2": h2, "keyphrases": keyphrases,
            "harvestedAt": harvestedAt, "quality": quality, "queries": queries,
        ]
    }

    static func fromJSON(_ o: [String: Any]) -> HarvestedMetadata? {
        guard let url = o["url"] as? String else { return nil }
        func arr(_ k: String) -> [String] { (o[k] as? [Any])?.compactMap { $0 as? String }.filter { !$0.isEmpty } ?? [] }
        func num(_ k: String, _ d: Double) -> Double {
            if let v = o[k] as? Double { return v }
            if let v = o[k] as? Int { return Double(v) }
            if let v = o[k] as? NSNumber { return v.doubleValue }
            return d
        }
        return HarvestedMetadata(
            url: url,
            canonicalUrl: o["canonicalUrl"] as? String ?? url,
            domain: o["domain"] as? String ?? "",
            title: o["title"] as? String ?? "",
            metaDescription: o["metaDescription"] as? String ?? "",
            ogTitle: o["ogTitle"] as? String ?? "",
            ogDescription: o["ogDescription"] as? String ?? "",
            metaKeywords: arr("metaKeywords"),
            h1: arr("h1"),
            h2: arr("h2"),
            keyphrases: arr("keyphrases"),
            harvestedAt: num("harvestedAt", 0),
            quality: num("quality", 0.5),
            queries: arr("queries")
        )
    }

    /// Organic document representation persisted into the compressed 16-shard index.
    func toOrganicDocument(existing: OrganicDocument? = nil) -> OrganicDocument {
        let metaText = [descriptionText, headingsAndKeywords].filter { !$0.isEmpty }.joined(separator: ". ")
        let body: String
        if let e = existing, e.text.count >= metaText.count {
            body = e.text
        } else {
            body = (metaText + " " + (existing?.text ?? "")).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let finalBody = body.isEmpty ? displayTitle : body
        let headingsText = (h1 + h2).joined(separator: " ")
        return OrganicDocument(
            id: existing?.id ?? OrganicCrawler.docId(for: canonicalUrl),
            url: canonicalUrl,
            title: String((existing?.title.isEmpty == false ? existing!.title : displayTitle).prefix(180)),
            text: String(finalBody.prefix(3500)),
            snippet: String((descriptionText.isEmpty ? finalBody : descriptionText).prefix(260)),
            path: existing?.path ?? "Metadata/\(domain)",
            field: existing?.field ?? OrganicCrawler.inferField(url: canonicalUrl, title: displayTitle, text: finalBody),
            source: existing?.source ?? "metadata-harvest",
            links: existing?.links ?? [],
            crawledAt: existing?.crawledAt ?? harvestedAt,
            visitedCount: existing?.visitedCount ?? 0,
            publishedAt: existing?.publishedAt,
            headings: headingsText.isEmpty ? existing?.headings : headingsText
        )
    }
}

/// Crawl expansion seeds discovered from previously harvested metadata for the same or related keywords.
struct CorrelationExpansion {
    var matchedKeywords: [String]
    var seedUrls: [String]
    var seedDomains: [String]
    var relatedKeywords: [String]

    var isEmpty: Bool { seedUrls.isEmpty && relatedKeywords.isEmpty }
    static let empty = CorrelationExpansion(matchedKeywords: [], seedUrls: [], seedDomains: [], relatedKeywords: [])
}

struct HarvestReport {
    var query: String
    var attempted: Int
    var harvested: Int
    var persistedDocs: Int
    var persistedLedger: Bool
    var privateMode: Bool
    var elapsedMs: Int
}

/// Web-to-Organic metadata harvesting & keyword correlation engine.
///
/// - Stateless, cookie-free page metadata fetch (2.5 s per-host timeout, 256 KB body cap).
/// - Harvested metadata documents are persisted into the compressed 16-shard organic index.
/// - keyword-correlation-ledger.json.gz maps normalized keywords/phrases <-> correlated URLs,
///   co-occurring terms, domains and cross-web metadata affinity (atomic write, LRU/quality bounded).
/// - Strict Private Mode firewall: nothing is written to disk or to the shared in-memory stores.
final class MetadataCorrelationEngine: @unchecked Sendable {
    static let shared = MetadataCorrelationEngine()

    static let ledgerFilename = "keyword-correlation-ledger.json.gz"
    static let metadataStoreFilename = "metadata-harvest-store.json.gz"
    static let perHostTimeout: TimeInterval = 2.5
    static let maxBodyBytes = 256 * 1024
    static let maxLedgerKeywords = 6000
    static let maxUrlsPerKeyword = 60
    static let maxMetadataDocs = 6000

    static let stop: Set<String> = [
        "a", "an", "the", "and", "or", "of", "to", "in", "on", "for", "is", "are", "how", "does", "do", "what", "which",
        "when", "with", "by", "at", "from", "that", "this", "it", "as", "be", "was", "were", "your", "you", "can", "will",
        "i", "we", "they", "he", "she", "its", "our", "their", "my", "not", "but", "if", "than", "then", "so", "about",
        "into", "over", "up", "out", "all", "any", "more", "most", "other", "some", "such", "no", "only", "own", "same",
        "too", "very", "just", "also", "has", "have", "had", "been", "being", "would", "could", "should", "there", "here",
    ]

    final class KeywordEntry {
        let keyword: String
        var urls: [String: UrlAffinity] = [:]
        var coTerms: [String: Int] = [:]
        var domains: [String: Int] = [:]
        var observations = 0
        var lastSeen = 0.0
        init(_ keyword: String) { self.keyword = keyword }
    }

    struct UrlAffinity {
        var affinity: Double
        var hits: Int
        var lastSeen: Double
    }

    struct QueryHistoryEntry {
        var query: String
        var count: Int
        var lastSeen: Double
    }

    private let lock = NSLock()
    private var metadataByUrl: [String: HarvestedMetadata] = [:]
    private var keywordEntries: [String: KeywordEntry] = [:]
    private var queryHistory: [String: QueryHistoryEntry] = [:]
    private var storageDir: URL?
    private var predictiveSink: (([(String, Double)], String?) -> Void)?
    private var diskWrites = 0
    private var networkFetches = 0

    /// Optional crawler that owns the compressed 16-shard organic index receiving harvested documents.
    weak var shardOwner: OrganicCrawler?

    // ------------------------------------------------------------------ storage

    var diskWriteCount: Int { lock.lock(); defer { lock.unlock() }; return diskWrites }
    var networkFetchCount: Int { lock.lock(); defer { lock.unlock() }; return networkFetches }

    var storageDirectory: URL? { lock.lock(); defer { lock.unlock() }; return storageDir }

    func attachStorage(_ dir: URL) {
        lock.lock(); defer { lock.unlock() }
        if storageDir?.standardizedFileURL.path == dir.standardizedFileURL.path { return }
        storageDir = dir
        metadataByUrl.removeAll()
        keywordEntries.removeAll()
        queryHistory.removeAll()
        loadLocked(dir)
    }

    /// Test hook: detach storage and wipe shared in-memory state.
    func resetForTests() {
        lock.lock(); defer { lock.unlock() }
        storageDir = nil
        metadataByUrl.removeAll()
        keywordEntries.removeAll()
        queryHistory.removeAll()
        diskWrites = 0
    }

    func setPredictiveSink(_ sink: (([(String, Double)], String?) -> Void)?) {
        lock.lock(); defer { lock.unlock() }
        predictiveSink = sink
    }

    static func readGzipJSON(_ url: URL) -> Any? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        let plain: Data
        if data.count >= 2 && data[data.startIndex] == 0x1f && data[data.index(after: data.startIndex)] == 0x8b {
            guard let d = GzipCodec.decompress(data) else { return nil }
            plain = d
        } else {
            plain = data
        }
        return try? JSONSerialization.jsonObject(with: plain)
    }

    static func writeGzipJSONAtomic(_ obj: Any, to url: URL) -> Bool {
        guard JSONSerialization.isValidJSONObject(obj),
              let plain = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]) else { return false }
        let gz = GzipCodec.compress(plain)
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try gz.write(to: url, options: .atomic)
            return true
        } catch {
            return false
        }
    }

    private func loadLocked(_ dir: URL) {
        if let root = Self.readGzipJSON(dir.appendingPathComponent(Self.metadataStoreFilename)) as? [String: Any],
           let docs = root["documents"] as? [[String: Any]] {
            for o in docs {
                if let m = HarvestedMetadata.fromJSON(o) { metadataByUrl[m.canonicalUrl] = m }
            }
        }
        if let root = Self.readGzipJSON(dir.appendingPathComponent(Self.ledgerFilename)) as? [String: Any] {
            if let kws = root["keywords"] as? [[String: Any]] {
                for k in kws {
                    let key = k["keyword"] as? String ?? ""
                    if key.isEmpty { continue }
                    let e = KeywordEntry(key)
                    e.observations = (k["observations"] as? NSNumber)?.intValue ?? 0
                    e.lastSeen = (k["lastSeen"] as? NSNumber)?.doubleValue ?? 0
                    for u in (k["urls"] as? [[String: Any]]) ?? [] {
                        guard let url = u["url"] as? String, !url.isEmpty else { continue }
                        e.urls[url] = UrlAffinity(
                            affinity: (u["affinity"] as? NSNumber)?.doubleValue ?? 0,
                            hits: (u["hits"] as? NSNumber)?.intValue ?? 1,
                            lastSeen: (u["lastSeen"] as? NSNumber)?.doubleValue ?? 0
                        )
                    }
                    for (t, c) in (k["coTerms"] as? [String: Any]) ?? [:] { e.coTerms[t] = (c as? NSNumber)?.intValue ?? 0 }
                    for (d, c) in (k["domains"] as? [String: Any]) ?? [:] { e.domains[d] = (c as? NSNumber)?.intValue ?? 0 }
                    keywordEntries[key] = e
                }
            }
            for q in (root["history"] as? [[String: Any]]) ?? [] {
                let text = q["query"] as? String ?? ""
                if !text.isEmpty {
                    queryHistory[text] = QueryHistoryEntry(query: text, count: (q["count"] as? NSNumber)?.intValue ?? 1, lastSeen: (q["lastSeen"] as? NSNumber)?.doubleValue ?? 0)
                }
            }
        }
    }

    /// Persist metadata store + keyword-correlation ledger. Caller holds lock. Never called in Private Mode.
    private func persistLocked() -> Bool {
        guard let dir = storageDir else { return false }
        let now = Date().timeIntervalSince1970
        let docsArr = metadataByUrl.keys.sorted().compactMap { metadataByUrl[$0]?.toJSON() }
        let okStore = Self.writeGzipJSONAtomic(["version": 1, "updatedAt": now, "documents": docsArr], to: dir.appendingPathComponent(Self.metadataStoreFilename))
        if okStore { diskWrites += 1 }
        var kws: [[String: Any]] = []
        for key in keywordEntries.keys.sorted() {
            guard let e = keywordEntries[key] else { continue }
            let urls: [[String: Any]] = e.urls.keys.sorted().map { u in
                let a = e.urls[u]!
                return ["url": u, "affinity": a.affinity, "hits": a.hits, "lastSeen": a.lastSeen]
            }
            kws.append(["keyword": e.keyword, "observations": e.observations, "lastSeen": e.lastSeen, "urls": urls, "coTerms": e.coTerms, "domains": e.domains])
        }
        let hist: [[String: Any]] = queryHistory.keys.sorted().map { k in
            let h = queryHistory[k]!
            return ["query": h.query, "count": h.count, "lastSeen": h.lastSeen]
        }
        let okLedger = Self.writeGzipJSONAtomic(["version": 1, "updatedAt": now, "keywords": kws, "history": hist], to: dir.appendingPathComponent(Self.ledgerFilename))
        if okLedger { diskWrites += 1 }
        return okStore && okLedger
    }

    private static func recency(_ ts: Double) -> Double {
        let ageDays = max(0, Date().timeIntervalSince1970 - ts) / 86400.0
        return 1.0 / (1.0 + ageDays / 14.0)
    }

    private func trimLocked() {
        if metadataByUrl.count > Self.maxMetadataDocs {
            let keep = Set(metadataByUrl.values
                .sorted { ($0.quality * 0.6 + Self.recency($0.harvestedAt) * 0.4) > ($1.quality * 0.6 + Self.recency($1.harvestedAt) * 0.4) }
                .prefix(Self.maxMetadataDocs).map(\.canonicalUrl))
            metadataByUrl = metadataByUrl.filter { keep.contains($0.key) }
        }
        if keywordEntries.count > Self.maxLedgerKeywords {
            let keep = Set(keywordEntries.values
                .sorted { (log(1.0 + Double($0.observations)) * 0.5 + Self.recency($0.lastSeen) * 0.5) > (log(1.0 + Double($1.observations)) * 0.5 + Self.recency($1.lastSeen) * 0.5) }
                .prefix(Self.maxLedgerKeywords).map(\.keyword))
            keywordEntries = keywordEntries.filter { keep.contains($0.key) }
        }
        if queryHistory.count > 2000 {
            let keep = Set(queryHistory.values.sorted { $0.lastSeen > $1.lastSeen }.prefix(2000).map(\.query))
            queryHistory = queryHistory.filter { keep.contains($0.key) }
        }
    }

    // ------------------------------------------------------------------ normalization

    static let wordRegex = try? NSRegularExpression(pattern: "[\\p{L}][\\p{L}\\p{N}'+#]*|\\d+")
    static let tagRegex = try? NSRegularExpression(pattern: "<[^>]+>")

    static func normalizeKeyword(_ raw: String) -> String {
        let allowed = CharacterSet.letters.union(.decimalDigits).union(CharacterSet(charactersIn: "+#.' -"))
        let filtered = String(raw.lowercased().unicodeScalars.map { allowed.contains($0) ? Character($0) : " " })
        var s = filtered.components(separatedBy: .whitespacesAndNewlines).filter { !$0.isEmpty }.joined(separator: " ")
        while let f = s.first, f == "." || f == "-" || f == "'" { s.removeFirst() }
        while let l = s.last, l == "." || l == "-" || l == "'" { s.removeLast() }
        return s
    }

    static func tokens(_ text: String) -> [String] {
        let lower = text.lowercased()
        guard let re = wordRegex else {
            return lower.components(separatedBy: CharacterSet.alphanumerics.inverted).filter { !$0.isEmpty }
        }
        let ns = lower as NSString
        return re.matches(in: lower, range: NSRange(location: 0, length: ns.length)).map { ns.substring(with: $0.range) }
    }

    static func contentTokens(_ text: String) -> [String] { tokens(text).filter { $0.count > 1 && !stop.contains($0) } }

    static func stem(_ w: String) -> String { IncrementalIrIndex.stem(w) }

    /// Full normalized phrase plus each bigram and content term, so related-keyword lookups hit too.
    static func keywordKeysFor(_ query: String) -> [String] {
        let phrase = normalizeKeyword(query)
        if phrase.isEmpty { return [] }
        var out: [String] = [phrase]
        var seen: Set<String> = [phrase]
        let content = contentTokens(phrase)
        if content.count >= 2 {
            for i in 0..<(content.count - 1) {
                let bg = content[i] + " " + content[i + 1]
                if seen.insert(bg).inserted { out.append(bg) }
            }
        }
        for c in content where seen.insert(c).inserted { out.append(c) }
        return out
    }

    // ------------------------------------------------------------------ parsing

    static func decodeEntities(_ s: String) -> String {
        var out = s
            .replacingOccurrences(of: "&amp;", with: "&").replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">").replacingOccurrences(of: "&quot;", with: "\"")
            .replacingOccurrences(of: "&#39;", with: "'").replacingOccurrences(of: "&#x27;", with: "'")
            .replacingOccurrences(of: "&nbsp;", with: " ")
        if out.contains("&#"), let re = try? NSRegularExpression(pattern: "&#(\\d+);") {
            let ns = out as NSString
            var result = ""
            var last = 0
            for m in re.matches(in: out, range: NSRange(location: 0, length: ns.length)) {
                result += ns.substring(with: NSRange(location: last, length: m.range.location - last))
                if let code = Int(ns.substring(with: m.range(at: 1))), code >= 32, let scalar = Unicode.Scalar(code) {
                    result += String(Character(scalar))
                } else {
                    result += " "
                }
                last = m.range.location + m.range.length
            }
            result += ns.substring(from: last)
            out = result
        }
        return out
    }

    static func clean(_ raw: String, maxLen: Int) -> String {
        var s = raw
        if let re = tagRegex {
            s = re.stringByReplacingMatches(in: s, range: NSRange(location: 0, length: (s as NSString).length), withTemplate: " ")
        }
        s = decodeEntities(s)
        s = s.components(separatedBy: .whitespacesAndNewlines).filter { !$0.isEmpty }.joined(separator: " ")
        return String(s.prefix(maxLen))
    }

    static func firstGroup(_ pattern: String, in text: String, group: Int = 1) -> String? {
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return nil }
        let ns = text as NSString
        guard let m = re.firstMatch(in: text, range: NSRange(location: 0, length: ns.length)), m.numberOfRanges > group, m.range(at: group).location != NSNotFound else { return nil }
        return ns.substring(with: m.range(at: group))
    }

    static func metaContent(_ html: String, attr: String, value: String) -> String {
        let esc = NSRegularExpression.escapedPattern(for: value)
        if let v = firstGroup("<meta[^>]+\\b\(attr)\\s*=\\s*[\"']\(esc)[\"'][^>]*\\bcontent\\s*=\\s*[\"']([^\"']*)[\"']", in: html), !v.isEmpty {
            return clean(v, maxLen: 400)
        }
        return firstGroup("<meta[^>]+\\bcontent\\s*=\\s*[\"']([^\"']*)[\"'][^>]*\\b\(attr)\\s*=\\s*[\"']\(esc)[\"']", in: html).map { clean($0, maxLen: 400) } ?? ""
    }

    static func headings(_ html: String, tag: String, max maxCount: Int) -> [String] {
        guard let re = try? NSRegularExpression(pattern: "<\(tag)\\b[^>]*>([\\s\\S]*?)</\(tag)>", options: [.caseInsensitive]) else { return [] }
        let ns = html as NSString
        var out: [String] = []
        for m in re.matches(in: html, range: NSRange(location: 0, length: ns.length)) {
            if out.count >= maxCount { break }
            let h = clean(ns.substring(with: m.range(at: 1)), maxLen: 140)
            if !h.isEmpty && !out.contains(h) { out.append(h) }
        }
        return out
    }

    static func extractKeyphrases(_ texts: [String], maxPhrases: Int = 12) -> [String] {
        var scores: [String: Double] = [:]
        var order: [String] = []
        for (idx, t) in texts.enumerated() {
            let weight = idx == 0 ? 1.6 : 1.0
            let toks = tokens(t)
            for n in 1...3 {
                if toks.count < n { continue }
                for i in 0...(toks.count - n) {
                    let gram = Array(toks[i..<(i + n)])
                    if stop.contains(gram[0]) || stop.contains(gram[n - 1]) { continue }
                    if gram.contains(where: { $0.count < 2 }) { continue }
                    if n == 1 && gram[0].count < 3 { continue }
                    let key = gram.joined(separator: " ")
                    if scores[key] == nil { order.append(key) }
                    scores[key, default: 0] += weight * (n == 1 ? 0.6 : (n == 2 ? 1.2 : 1.0))
                }
            }
        }
        return order.sorted { a, b in
            if scores[a]! != scores[b]! { return scores[a]! > scores[b]! }
            return order.firstIndex(of: a)! < order.firstIndex(of: b)!
        }.prefix(maxPhrases).map { $0 }
    }

    static func canonicalize(_ raw: String) -> String {
        ElysiumCore.sanitizeExternalURL(raw) ?? raw
    }

    static func parseMetadata(url: String, html: String, harvestedAt: Double = Date().timeIntervalSince1970) -> HarvestedMetadata {
        let head = html.count > maxBodyBytes ? String(html.prefix(maxBodyBytes)) : html
        let canonicalHref = (firstGroup("<link[^>]+rel\\s*=\\s*[\"']canonical[\"'][^>]+href\\s*=\\s*[\"']([^\"']+)[\"']", in: head)
            ?? firstGroup("<link[^>]+href\\s*=\\s*[\"']([^\"']+)[\"'][^>]+rel\\s*=\\s*[\"']canonical[\"']", in: head))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let host = ElysiumCore.normalizedHost(url)
        var canonical = canonicalize(url)
        if let href = canonicalHref, !href.isEmpty, let base = URL(string: url),
           let resolved = URL(string: decodeEntities(href), relativeTo: base)?.absoluteURL.absoluteString,
           ElysiumCore.isExternalWebURL(resolved), ElysiumCore.normalizedHost(resolved) == host {
            canonical = canonicalize(resolved)
        }
        let title = firstGroup("<title[^>]*>([\\s\\S]*?)</title>", in: head).map { clean($0, maxLen: 200) } ?? ""
        let desc = metaContent(head, attr: "name", value: "description")
        let ogT = metaContent(head, attr: "property", value: "og:title")
        let ogTitle = ogT.isEmpty ? metaContent(head, attr: "name", value: "og:title") : ogT
        let ogD = metaContent(head, attr: "property", value: "og:description")
        let ogDesc = ogD.isEmpty ? metaContent(head, attr: "name", value: "og:description") : ogD
        var kw: [String] = []
        for k in metaContent(head, attr: "name", value: "keywords").components(separatedBy: ",") {
            let n = normalizeKeyword(k)
            if !n.isEmpty && !kw.contains(n) { kw.append(n) }
            if kw.count >= 20 { break }
        }
        let h1 = headings(head, tag: "h1", max: 4)
        let h2 = headings(head, tag: "h2", max: 10)
        let keyphrases = extractKeyphrases([title.isEmpty ? ogTitle : title, ogTitle, desc.isEmpty ? ogDesc : desc] + h1 + h2 + kw)
        var quality = 0.0
        if !title.isEmpty || !ogTitle.isEmpty { quality += 0.3 }
        if !desc.isEmpty || !ogDesc.isEmpty { quality += 0.3 }
        if !h1.isEmpty || !h2.isEmpty { quality += 0.2 }
        if !kw.isEmpty { quality += 0.1 }
        if keyphrases.count >= 4 { quality += 0.1 }
        return HarvestedMetadata(
            url: url, canonicalUrl: canonical, domain: host.isEmpty ? ElysiumCore.normalizedHost(canonical) : host,
            title: title, metaDescription: desc, ogTitle: ogTitle, ogDescription: ogDesc, metaKeywords: kw,
            h1: h1, h2: h2, keyphrases: keyphrases, harvestedAt: harvestedAt, quality: min(1.0, max(0.0, quality))
        )
    }

    // ------------------------------------------------------------------ fetching (stateless, cookie-free)

    /// Stateless cookie-free fetch with manual redirect handling, 2.5 s timeout and 256 KB cap.
    func fetchPageHTML(_ url: String, timeout: TimeInterval = MetadataCorrelationEngine.perHostTimeout) -> String? {
        lock.lock(); networkFetches += 1; lock.unlock()
        var current = url
        // Reuse the long-lived shared crawl session: ephemeral config (no cookies, no cache), and no
        // per-call URLSession allocation/deallocation.
        let session = OrganicCrawler.sharedCrawlSession
        for _ in 0..<4 {
            guard let safe = ElysiumCore.sanitizeExternalURL(current), let u = URL(string: safe),
                  let scheme = u.scheme?.lowercased(), scheme == "https" || scheme == "http" else { return nil }
            var req = URLRequest(url: u, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: timeout)
            OrganicCrawler.applyAntiMetadataHeaders(to: &req)
            req.setValue("text/html,application/xhtml+xml;q=0.9,*/*;q=0.5", forHTTPHeaderField: "Accept")
            let sem = DispatchSemaphore(value: 0)
            let box = LockedBox<(Int, String?, String?, String?, Data?)>((0, nil, nil, nil, nil))
            let task = session.dataTask(with: req) { data, response, _ in
                defer { sem.signal() }
                guard let http = response as? HTTPURLResponse else { return }
                box.set((http.statusCode, http.value(forHTTPHeaderField: "Location"), http.value(forHTTPHeaderField: "Content-Type"), http.value(forHTTPHeaderField: "Content-Encoding"), data))
            }
            task.resume()
            if sem.wait(timeout: .now() + timeout + 0.3) == .timedOut {
                task.cancel()
                return nil
            }
            let (code, location, ct, enc, data) = box.get()
            if [301, 302, 303, 307, 308].contains(code) {
                guard let loc = location?.trimmingCharacters(in: .whitespacesAndNewlines),
                      let base = URL(string: current),
                      let next = URL(string: loc, relativeTo: base)?.absoluteURL.absoluteString else { return nil }
                current = next
                continue
            }
            guard (200..<300).contains(code), let data else { return nil }
            let ctl = (ct ?? "").lowercased()
            if !ctl.isEmpty && !ctl.contains("html") && !ctl.contains("xml") { return nil }
            var raw = data
            if (enc ?? "").lowercased().contains("gzip") || (raw.count >= 2 && raw[raw.startIndex] == 0x1f && raw[raw.index(after: raw.startIndex)] == 0x8b) {
                raw = GzipCodec.decompress(raw) ?? raw
            }
            let capped = raw.count > Self.maxBodyBytes ? raw.prefix(Self.maxBodyBytes) : raw[...]
            return String(data: capped, encoding: .utf8) ?? String(decoding: capped, as: UTF8.self)
        }
        return nil
    }

    // ------------------------------------------------------------------ harvesting

    /// Harvest metadata for external open-web result URLs, correlate with the query, and persist into the
    /// compressed shard index and keyword-correlation-ledger.json.gz unless Private Mode is active.
    @discardableResult
    func harvest(
        query: String,
        urls: [String],
        core: ElysiumCore?,
        crawler: OrganicCrawler?,
        privateMode: Bool = false,
        maxUrls: Int = 14,
        overallBudget: TimeInterval = 4.5,
        bodies: [String: String] = [:],
        fetcher: ((String) -> String?)? = nil
    ) -> HarvestReport {
        let started = Date()
        var targets: [String] = []
        var seen = Set<String>()
        for raw in urls {
            guard let canon = ElysiumCore.sanitizeExternalURL(raw), canon.hasPrefix("http") else { continue }
            if seen.insert(canon).inserted { targets.append(canon) }
            if targets.count >= maxUrls { break }
        }
        if targets.isEmpty { return HarvestReport(query: query, attempted: 0, harvested: 0, persistedDocs: 0, persistedLedger: false, privateMode: privateMode, elapsedMs: 0) }

        let now = Date().timeIntervalSince1970
        var harvested: [HarvestedMetadata] = []
        var toFetch: [String] = []
        for t in targets {
            if let body = bodies[t] ?? bodies.first(where: { Self.canonicalize($0.key) == t })?.value {
                harvested.append(Self.parseMetadata(url: t, html: body))
                continue
            }
            if !privateMode {
                lock.lock()
                let cached = metadataByUrl[t]
                lock.unlock()
                if let c = cached, now - c.harvestedAt < 3 * 86400 {
                    harvested.append(c)
                    continue
                }
            }
            toFetch.append(t)
        }
        if !toFetch.isEmpty {
            let results = LockedBox<[Int: HarvestedMetadata]>([:])
            let group = DispatchGroup()
            let queue = DispatchQueue(label: "elysium.metadata.harvest", attributes: .concurrent)
            let gate = DispatchSemaphore(value: 8)
            for (i, t) in toFetch.enumerated() {
                group.enter()
                queue.async {
                    gate.wait()
                    defer { gate.signal(); group.leave() }
                    let html = fetcher != nil ? fetcher!(t) : self.fetchPageHTML(t)
                    if let html { results.withLock { $0[i] = Self.parseMetadata(url: t, html: html) } }
                }
            }
            _ = group.wait(timeout: .now() + overallBudget)
            let got = results.get()
            for i in toFetch.indices { if let m = got[i] { harvested.append(m) } }
        }
        let usable = harvested.filter { ($0.quality > 0 && !$0.displayTitle.isEmpty) || !$0.metaDescription.isEmpty }
        if privateMode {
            // Strict Private Mode firewall: no disk writes, no shared in-memory index or ledger mutation.
            return HarvestReport(query: query, attempted: targets.count, harvested: usable.count, persistedDocs: 0, persistedLedger: false, privateMode: true, elapsedMs: Int(Date().timeIntervalSince(started) * 1000))
        }
        var persistedDocs = 0
        var persistedLedger = false
        if !usable.isEmpty {
            lock.lock()
            for m in usable {
                let prev = metadataByUrl[m.canonicalUrl]
                var qs = prev?.queries ?? []
                let nq = Self.normalizeKeyword(query)
                if !nq.isEmpty && !qs.contains(nq) { qs.append(nq) }
                var copy = m
                copy.queries = Array(qs.suffix(12))
                metadataByUrl[m.canonicalUrl] = copy
                correlateLocked(query, m)
            }
            trimLocked()
            persistedLedger = persistLocked()
            let sink = predictiveSink
            lock.unlock()

            let owner = crawler ?? shardOwner
            if let owner {
                persistedDocs = owner.ingestHarvestedMetadata(usable, into: core, persist: true)
            } else if let core {
                for m in usable {
                    core.ingest(m.toOrganicDocument().toCoreDoc())
                    persistedDocs += 1
                }
            }
            if let sink {
                for m in usable { sink(Self.predictivePhrases(of: m), m.domain) }
            }
        }
        return HarvestReport(query: query, attempted: targets.count, harvested: usable.count, persistedDocs: persistedDocs, persistedLedger: persistedLedger, privateMode: false, elapsedMs: Int(Date().timeIntervalSince(started) * 1000))
    }

    static func predictivePhrases(of m: HarvestedMetadata) -> [(String, Double)] {
        var out: [(String, Double)] = []
        if !m.title.isEmpty { out.append((m.title, 1.0)) }
        if !m.ogTitle.isEmpty && m.ogTitle != m.title { out.append((m.ogTitle, 0.9)) }
        for h in m.h1 + m.h2 { out.append((h, 0.8)) }
        for k in m.metaKeywords { out.append((k, 0.9)) }
        for k in m.keyphrases where k.contains(" ") { out.append((k, 0.7)) }
        return out
    }

    private func correlateLocked(_ query: String, _ m: HarvestedMetadata) {
        let now = Date().timeIntervalSince1970
        let metaSet = Set(Self.contentTokens(m.allText).map(Self.stem))
        var keys = Self.keywordKeysFor(query)
        var keySeen = Set(keys)
        // Metadata-derived keyphrases are also ledger keys, so related searches find this URL later.
        for kp in m.keyphrases.prefix(8) where keySeen.insert(kp).inserted { keys.append(kp) }
        for q in m.queries { if let k = Self.keywordKeysFor(q).first, keySeen.insert(k).inserted { keys.append(k) } }
        let titleSet = Set(Self.contentTokens(m.title + " " + m.ogTitle).map(Self.stem))
        for key in keys {
            if key.count < 2 { continue }
            let entry: KeywordEntry
            if let e = keywordEntries[key] { entry = e } else { entry = KeywordEntry(key); keywordEntries[key] = entry }
            let keyTerms = Self.contentTokens(key).map(Self.stem)
            let overlap = keyTerms.isEmpty ? 0 : Double(keyTerms.filter { metaSet.contains($0) }.count) / Double(keyTerms.count)
            let titleOverlap = keyTerms.isEmpty ? 0 : Double(keyTerms.filter { titleSet.contains($0) }.count) / Double(keyTerms.count)
            let affinity = min(1.0, max(0.0, 0.25 + 0.35 * overlap + 0.25 * titleOverlap + 0.15 * m.quality))
            if var prev = entry.urls[m.canonicalUrl] {
                prev.affinity = min(1.0, max(prev.affinity, affinity) * 0.7 + affinity * 0.3 + 0.02 * Double(min(prev.hits, 5)))
                prev.hits += 1
                prev.lastSeen = now
                entry.urls[m.canonicalUrl] = prev
            } else {
                entry.urls[m.canonicalUrl] = UrlAffinity(affinity: affinity, hits: 1, lastSeen: now)
            }
            if entry.urls.count > Self.maxUrlsPerKeyword {
                let keep = Set(entry.urls.sorted { ($0.value.affinity + 0.1 * Self.recency($0.value.lastSeen)) > ($1.value.affinity + 0.1 * Self.recency($1.value.lastSeen)) }.prefix(Self.maxUrlsPerKeyword).map(\.key))
                entry.urls = entry.urls.filter { keep.contains($0.key) }
            }
            let keyTermSet = Set(keyTerms)
            for t in metaSet where !keyTermSet.contains(t) { entry.coTerms[t, default: 0] += 1 }
            if entry.coTerms.count > 80 {
                let keep = Set(entry.coTerms.sorted { $0.value > $1.value }.prefix(60).map(\.key))
                entry.coTerms = entry.coTerms.filter { keep.contains($0.key) }
            }
            if !m.domain.isEmpty { entry.domains[m.domain, default: 0] += 1 }
            entry.observations += 1
            entry.lastSeen = now
        }
    }

    // ------------------------------------------------------------------ history (non-private searches & visits)

    func recordSearchHistory(_ query: String, privateMode: Bool) {
        if privateMode { return }
        let q = Self.normalizeKeyword(query)
        if q.count < 2 || q.count > 120 { return }
        lock.lock(); defer { lock.unlock() }
        let now = Date().timeIntervalSince1970
        if var e = queryHistory[q] {
            e.count += 1
            e.lastSeen = now
            queryHistory[q] = e
        } else {
            queryHistory[q] = QueryHistoryEntry(query: q, count: 1, lastSeen: now)
        }
        trimLocked()
        _ = persistLocked()
    }

    func searchHistory() -> [(String, Int)] {
        lock.lock(); defer { lock.unlock() }
        return queryHistory.values.map { ($0.query, $0.count) }
    }

    // ------------------------------------------------------------------ lookups

    func metadataFor(_ url: String) -> HarvestedMetadata? {
        let canon = Self.canonicalize(url)
        lock.lock(); defer { lock.unlock() }
        return metadataByUrl[canon] ?? metadataByUrl[url]
    }

    func metadataSnapshot() -> [HarvestedMetadata] {
        lock.lock(); defer { lock.unlock() }
        return Array(metadataByUrl.values)
    }

    var metadataCount: Int { lock.lock(); defer { lock.unlock() }; return metadataByUrl.count }
    var ledgerKeywordCount: Int { lock.lock(); defer { lock.unlock() }; return keywordEntries.count }

    func ledgerDomains(for keyword: String) -> [String: Int] {
        lock.lock(); defer { lock.unlock() }
        return keywordEntries[Self.normalizeKeyword(keyword)]?.domains ?? [:]
    }

    func ledgerCoTerms(for keyword: String) -> [String: Int] {
        lock.lock(); defer { lock.unlock() }
        return keywordEntries[Self.normalizeKeyword(keyword)]?.coTerms ?? [:]
    }

    func correlatedUrlsFor(_ query: String) -> [String: Double] {
        lock.lock(); defer { lock.unlock() }
        return correlatedUrlsLocked(query)
    }

    private func correlatedUrlsLocked(_ query: String) -> [String: Double] {
        var out: [String: Double] = [:]
        let keys = Self.keywordKeysFor(query)
        guard let phrase = keys.first else { return out }
        for (idx, key) in keys.enumerated() {
            let weight = key == phrase ? 1.0 : (key.contains(" ") ? 0.7 : 0.5)
            guard let e = keywordEntries[key] else { continue }
            for (u, a) in e.urls { out[u] = max(out[u] ?? 0, a.affinity * weight) }
            if idx > 12 { break }
        }
        // Related keys whose keyword shares content terms with the query (cross-comparative related search)
        let qTerms = Set(Self.contentTokens(phrase).map(Self.stem))
        if !qTerms.isEmpty {
            let keySet = Set(keys)
            for e in keywordEntries.values {
                if keySet.contains(e.keyword) { continue }
                let kTerms = Set(Self.contentTokens(e.keyword).map(Self.stem))
                if kTerms.isEmpty { continue }
                let shared = kTerms.filter { qTerms.contains($0) }.count
                if shared == 0 { continue }
                let rel = Double(shared) / Double(kTerms.union(qTerms).count)
                if rel < 0.2 { continue }
                for (u, a) in e.urls { out[u] = max(out[u] ?? 0, a.affinity * rel * 0.6) }
            }
        }
        return out
    }

    /// Correlated domains and related keywords for seeding/expanding the open-web organic crawl.
    func expansionFor(_ query: String, maxSeeds: Int = 8) -> CorrelationExpansion {
        lock.lock(); defer { lock.unlock() }
        let keys = Self.keywordKeysFor(query)
        if keys.isEmpty { return .empty }
        let matched = keys.filter { keywordEntries[$0] != nil }
        let urlScores = correlatedUrlsLocked(query)
        if urlScores.isEmpty && matched.isEmpty { return .empty }
        let seedUrls = urlScores.sorted { a, b in a.value != b.value ? a.value > b.value : a.key < b.key }
            .map(\.key).filter { ElysiumCore.isExternalWebURL($0) && $0.hasPrefix("http") }.prefix(maxSeeds).map { $0 }
        var domainCounts: [String: Double] = [:]
        for k in matched {
            for (d, c) in keywordEntries[k]?.domains ?? [:] { domainCounts[d, default: 0] += Double(c) }
        }
        for u in seedUrls {
            let h = ElysiumCore.normalizedHost(u)
            if !h.isEmpty { domainCounts[h, default: 0] += 1 }
        }
        let seedDomains = domainCounts.sorted { a, b in a.value != b.value ? a.value > b.value : a.key < b.key }.prefix(maxSeeds).map(\.key)
        var related: [String: Double] = [:]
        for k in matched {
            for (t, c) in keywordEntries[k]?.coTerms ?? [:] { related[t, default: 0] += Double(c) }
        }
        let qTerms = Set(Self.contentTokens(query).map(Self.stem))
        let relatedKeywords = related.filter { !qTerms.contains($0.key) }
            .sorted { a, b in a.value != b.value ? a.value > b.value : a.key < b.key }.prefix(6).map(\.key)
        return CorrelationExpansion(matchedKeywords: matched, seedUrls: seedUrls, seedDomains: seedDomains, relatedKeywords: relatedKeywords)
    }

    /// Cross-comparative correlation score in [0, 1]: compares a live organic hit against harvested website
    /// metadata and keyword co-occurrence recorded for the same or related keywords.
    func crossComparativeScore(query: String, url: String, title: String, text: String, correlated: [String: Double]? = nil) -> Double {
        let canon = Self.canonicalize(url)
        let corr = correlated ?? correlatedUrlsFor(query)
        let direct = corr[canon] ?? corr[url] ?? 0
        let meta = metadataFor(canon)
        let qTerms = Set(Self.contentTokens(query).map(Self.stem))
        if qTerms.isEmpty { return direct }
        var metaOverlap = 0.0
        var headingOverlap = 0.0
        if let meta {
            let mSet = Set(Self.contentTokens(meta.allText).map(Self.stem))
            metaOverlap = Double(qTerms.filter { mSet.contains($0) }.count) / Double(qTerms.count)
            let hSet = Set(Self.contentTokens(meta.headingsAndKeywords + " " + meta.title).map(Self.stem))
            headingOverlap = Double(qTerms.filter { hSet.contains($0) }.count) / Double(qTerms.count)
        }
        let host = ElysiumCore.normalizedHost(canon)
        var domainAffinity = 0.0
        var coTermAffinity = 0.0
        lock.lock()
        let keys = Self.keywordKeysFor(query)
        var domTotal = 0
        var domHit = 0
        var co: [String: Int] = [:]
        for k in keys {
            guard let e = keywordEntries[k] else { continue }
            domTotal += e.domains.values.reduce(0, +)
            domHit += e.domains[host] ?? 0
            for (t, c) in e.coTerms { co[t, default: 0] += c }
        }
        lock.unlock()
        if domTotal > 0 { domainAffinity = (Double(domHit) / Double(domTotal)) * min(1.0, Double(domTotal) / 3.0) }
        if !co.isEmpty {
            let top = co.sorted { a, b in a.value != b.value ? a.value > b.value : a.key < b.key }.prefix(10).map(\.key)
            var dSet = Set(Self.contentTokens(title + " " + text).map(Self.stem))
            if let meta { dSet.formUnion(Self.contentTokens(meta.allText).map(Self.stem)) }
            coTermAffinity = Double(top.filter { dSet.contains($0) }.count) / Double(top.count)
        }
        let score = 0.40 * direct + 0.22 * metaOverlap + 0.13 * headingOverlap + 0.10 * domainAffinity + 0.15 * coTermAffinity
        return min(1.0, max(0.0, score))
    }

    /// Predictive vocabulary: harvested titles, headings, keywords, keyphrases, ledger keys and history.
    func predictiveVocabulary() -> [(text: String, weight: Double, domain: String?)] {
        lock.lock(); defer { lock.unlock() }
        var out: [(text: String, weight: Double, domain: String?)] = []
        for m in metadataByUrl.values {
            for (p, w) in Self.predictivePhrases(of: m) { out.append((p, w * (0.5 + 0.5 * m.quality), m.domain)) }
        }
        for e in keywordEntries.values { out.append((e.keyword, 0.5 + 0.1 * Double(min(e.observations, 5)), nil)) }
        for h in queryHistory.values { out.append((h.query, 1.2 + 0.2 * Double(min(h.count, 5)), nil)) }
        return out
    }
}
