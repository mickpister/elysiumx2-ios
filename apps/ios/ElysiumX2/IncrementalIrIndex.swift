import Foundation

// MARK: - Phase 3 IR Core: Incremental Inverted Index + Field-Weighted BM25F

/// Incremental inverted index with true field-weighted BM25F.
///
/// Fields: 0 = title, 1 = url/slug, 2 = headings/metaKeywords, 3 = metaDescription, 4 = body.
/// Inserts, updates and removals touch only the postings of the affected document, so indexing
/// costs O(document length) per insert instead of an O(N^2) corpus rebuild, scaling to 50k+ docs.
final class IncrementalIrIndex {
    static let fTitle = 0
    static let fSlug = 1
    static let fHeadings = 2
    static let fDescription = 3
    static let fBody = 4
    static let fieldCount = 5
    static let fieldWeights: [Double] = [3.0, 2.0, 1.8, 1.2, 1.0]
    static let fieldB: [Double] = [0.6, 0.5, 0.6, 0.7, 0.75]
    static let k1 = 1.4

    static let stop: Set<String> = ["a", "an", "the", "and", "or", "of", "to", "in", "on", "for", "is", "are", "how", "does", "do", "what", "which", "when"]

    struct Entry {
        var fields: [[String: Int]]
        var lengths: [Int]
        var semantic: [String: Double]
        var fingerprint: Int
    }

    private let lock = NSLock()
    private var entries: [String: Entry] = [:]
    /// term -> docId -> per-field term frequency. Reference-typed posting lists keep updates
    /// in place (no copy-on-write of the whole list), so each insert stays O(document length).
    private final class PostingList {
        var docs: [String: [Int]] = [:]
    }
    private var postings: [String: PostingList] = [:]
    private var fieldLengthTotals = [Int](repeating: 0, count: IncrementalIrIndex.fieldCount)
    private var updates: Int = 0
    private var fullRebuilds: Int = 0

    private(set) var lastSyncTouched: Int = 0

    static let tokenRegex = try? NSRegularExpression(pattern: "[A-Za-z][A-Za-z0-9'\\-]*|\\d+")

    static func tokenize(_ text: String) -> [String] {
        let lower = text.lowercased()
        guard let re = tokenRegex else {
            return lower.components(separatedBy: CharacterSet.alphanumerics.inverted).filter { !$0.isEmpty }
        }
        let ns = lower as NSString
        return re.matches(in: lower, range: NSRange(location: 0, length: ns.length)).map { ns.substring(with: $0.range) }
    }

    static func stem(_ w: String) -> String {
        let s = w.lowercased()
        if s.count > 4 && s.hasSuffix("ies") { return String(s.dropLast(3)) + "y" }
        for suf in ["ing", "ed", "es", "s"] where s.count > suf.count + 3 && s.hasSuffix(suf) && !s.hasSuffix("ss") {
            return String(s.dropLast(suf.count))
        }
        return s
    }

    static func terms(_ text: String) -> [String] {
        tokenize(text).filter { !stop.contains($0) && $0.count > 1 }.map(stem)
    }

    static func slugText(_ url: String) -> String {
        var s = url
        if let comps = URLComponents(string: url) {
            s = (comps.host ?? "") + " " + comps.path
        }
        for ch in ["/", ".", "_", "-", ":", "?"] { s = s.replacingOccurrences(of: ch, with: " ") }
        return s
    }

    static func fingerprint(of doc: CoreDoc) -> Int {
        var h = Hasher()
        h.combine(doc.title)
        h.combine(doc.text)
        h.combine(doc.headings)
        h.combine(doc.url)
        return h.finalize()
    }

    /// Field texts for a document, enriched with harvested website metadata when available.
    static func fieldsFor(_ doc: CoreDoc, metadata: HarvestedMetadata?) -> [String] {
        let text = doc.text
        let headings: String
        if !doc.headings.isEmpty {
            headings = doc.headings + " " + (metadata?.headingsAndKeywords ?? "")
        } else if let m = metadata, !m.headingsAndKeywords.isEmpty {
            headings = m.headingsAndKeywords + " " + String(text.prefix(180))
        } else {
            headings = String(text.prefix(180))
        }
        let description: String
        if let m = metadata, !m.descriptionText.isEmpty {
            description = m.descriptionText
        } else {
            description = String(text.prefix(320))
        }
        var title = doc.title
        if let m = metadata, !m.ogTitle.isEmpty, m.ogTitle != doc.title { title += " " + m.ogTitle }
        return [
            title,
            slugText(doc.url) + " " + doc.path.replacingOccurrences(of: "/", with: " "),
            headings,
            description,
            text,
        ]
    }

    var count: Int {
        lock.lock(); defer { lock.unlock() }
        return entries.count
    }

    var updateCount: Int {
        lock.lock(); defer { lock.unlock() }
        return updates
    }

    var fullRebuildCount: Int {
        lock.lock(); defer { lock.unlock() }
        return fullRebuilds
    }

    func contains(_ docId: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return entries[docId] != nil
    }

    func upsert(_ doc: CoreDoc, metadata: HarvestedMetadata? = nil) {
        lock.lock(); defer { lock.unlock() }
        upsertLocked(doc, metadata: metadata)
    }

    private func upsertLocked(_ doc: CoreDoc, metadata: HarvestedMetadata?) {
        removeLocked(doc.id)
        let fieldTexts = Self.fieldsFor(doc, metadata: metadata)
        var fields: [[String: Int]] = []
        var lengths: [Int] = []
        for f in 0..<Self.fieldCount {
            var tf: [String: Int] = [:]
            for t in Self.terms(fieldTexts[f]) { tf[t, default: 0] += 1 }
            fields.append(tf)
            let len = Self.tokenize(fieldTexts[f]).count
            lengths.append(len)
            fieldLengthTotals[f] += len
            for (t, c) in tf {
                let p: PostingList
                if let existing = postings[t] {
                    p = existing
                } else {
                    p = PostingList()
                    postings[t] = p
                }
                var arr = p.docs[doc.id] ?? [Int](repeating: 0, count: Self.fieldCount)
                arr[f] = c
                p.docs[doc.id] = arr
            }
        }
        let semTokens = Self.terms(doc.title + " " + doc.title + " " + String(doc.text.prefix(2500)))
        var semCount: [String: Int] = [:]
        for t in semTokens { semCount[t, default: 0] += 1 }
        let sem = semCount.mapValues { 1.0 + log(Double($0)) }
        entries[doc.id] = Entry(fields: fields, lengths: lengths, semantic: sem, fingerprint: Self.fingerprint(of: doc))
        updates += 1
    }

    func remove(_ docId: String) {
        lock.lock(); defer { lock.unlock() }
        removeLocked(docId)
    }

    private func removeLocked(_ docId: String) {
        guard let old = entries.removeValue(forKey: docId) else { return }
        for f in 0..<Self.fieldCount {
            fieldLengthTotals[f] -= old.lengths[f]
            for t in old.fields[f].keys {
                guard let p = postings[t] else { continue }
                p.docs.removeValue(forKey: docId)
                if p.docs.isEmpty { postings.removeValue(forKey: t) }
            }
        }
    }

    /// Incrementally reconcile with the current corpus: drop evicted/expired docs, add new ones,
    /// and refresh documents whose content changed. Unchanged documents are never re-tokenized.
    func syncWith(_ docs: [CoreDoc], metadataLookup: (String) -> HarvestedMetadata? = { _ in nil }) {
        lock.lock(); defer { lock.unlock() }
        var touched = 0
        var ids = Set<String>()
        ids.reserveCapacity(docs.count)
        for d in docs { ids.insert(d.id) }
        let stale = entries.keys.filter { !ids.contains($0) }
        for id in stale { removeLocked(id); touched += 1 }
        for d in docs {
            if let e = entries[d.id], e.fingerprint == Self.fingerprint(of: d) { continue }
            upsertLocked(d, metadata: ElysiumCore.isExternalWebURL(d.url) ? metadataLookup(d.url) : nil)
            touched += 1
        }
        lastSyncTouched = touched
    }

    func documentFrequency(_ term: String) -> Int {
        lock.lock(); defer { lock.unlock() }
        return postings[Self.stem(term)]?.docs.count ?? 0
    }

    func candidates(for queryTerms: [String]) -> Set<String> {
        lock.lock(); defer { lock.unlock() }
        var out = Set<String>()
        for t in queryTerms { if let p = postings[t] { out.formUnion(p.docs.keys) } }
        return out
    }

    /// Field-weighted BM25F with per-field length normalization.
    func bm25f(_ docId: String, queryTerms: [String]) -> Double {
        lock.lock(); defer { lock.unlock() }
        guard let e = entries[docId] else { return 0 }
        let n = max(entries.count, 1)
        var score = 0.0
        for t in Set(queryTerms) {
            guard let p = postings[t], let tfFields = p.docs[docId] else { continue }
            let df = p.docs.count
            let idf = log(1.0 + (Double(n - df) + 0.5) / (Double(df) + 0.5))
            var weighted = 0.0
            for f in 0..<Self.fieldCount {
                let tf = tfFields[f]
                if tf == 0 { continue }
                let avgLen = max(1.0, Double(fieldLengthTotals[f]) / Double(n))
                let norm = 1.0 - Self.fieldB[f] + Self.fieldB[f] * (Double(e.lengths[f]) / avgLen)
                weighted += Self.fieldWeights[f] * Double(tf) / max(0.1, norm)
            }
            if weighted > 0 { score += idf * (weighted * (Self.k1 + 1.0)) / (Self.k1 + weighted) }
        }
        return score
    }

    /// Incremental semantic similarity: cosine over stored sublinear-TF vectors with corpus IDF.
    func semanticSimilarity(_ docId: String, queryTerms: [String]) -> Double {
        lock.lock(); defer { lock.unlock() }
        guard let e = entries[docId] else { return 0 }
        let n = Double(max(entries.count, 1))
        let q = Set(queryTerms)
        if q.isEmpty || e.semantic.isEmpty { return 0 }
        func idf(_ t: String) -> Double { log(1.0 + n / (Double(postings[t]?.docs.count ?? 0) + 0.5)) }
        var dot = 0.0
        var qNorm = 0.0
        for t in q {
            let i = idf(t)
            qNorm += i * i
            if let d = e.semantic[t] { dot += i * i * d }
        }
        var dNorm = 0.0
        for (t, w) in e.semantic {
            let v = w * idf(t)
            dNorm += v * v
        }
        if dot <= 0 || dNorm <= 0 || qNorm <= 0 { return 0 }
        return min(1.0, max(0.0, dot / (sqrt(dNorm) * sqrt(qNorm))))
    }
}

// MARK: - Rank Fusion (RRF, non-starving shards, safe normalization)

enum RankFusion {
    static let rrfK = 60.0

    /// Reciprocal Rank Fusion over several ranked id lists; returns normalized scores in [0, 1].
    static func reciprocalRankFusion(_ rankings: [(ids: [String], weight: Double)], k: Double = RankFusion.rrfK) -> [String: Double] {
        var fused: [String: Double] = [:]
        var maxPossible = 0.0
        for (ranking, weight) in rankings {
            if ranking.isEmpty || weight <= 0 { continue }
            maxPossible += weight / (k + 1.0)
            for (idx, id) in ranking.enumerated() {
                fused[id, default: 0] += weight / (k + Double(idx) + 1.0)
            }
        }
        if maxPossible <= 0 { return fused }
        return fused.mapValues { min(1.0, max(0.0, $0 / maxPossible)) }
    }

    static func rankByScore(_ scores: [String: Double]) -> [String] {
        scores.filter { $0.value > 0 }
            .sorted { a, b in
                if a.value != b.value { return a.value > b.value }
                return a.key < b.key
            }
            .map(\.key)
    }

    /// Non-starving per-shard inputs for Capstone 56: every shard holding candidates gets a
    /// guaranteed floor share derived from the global maximum, so no populated shard is zeroed out.
    static func nonStarvingShardInputs(_ shardScores: [[Double]]) -> [Double] {
        let raw = shardScores.map { s -> Double in
            if s.isEmpty { return 0 }
            let mx = s.max() ?? 0
            let avg = s.reduce(0, +) / Double(s.count)
            return 0.6 * mx + 0.4 * avg
        }
        let globalMax = raw.max() ?? 0
        return shardScores.indices.map { i in
            if shardScores[i].isEmpty { return raw[i] }
            return max(raw[i], 0.15 * globalMax + 1e-6)
        }
    }

    /// Safe min-max normalization of PageRank-style authority that never divides by zero or yields NaN.
    static func safeNormalize(_ values: [String: Double]) -> [String: Double] {
        if values.isEmpty { return [:] }
        let finite = values.mapValues { $0.isFinite ? $0 : 0.0 }
        let mn = finite.values.min() ?? 0
        let mx = finite.values.max() ?? 0
        let range = mx - mn
        if range <= 1e-12 { return finite.mapValues { _ in mx > 0 ? 1.0 : 0.0 } }
        return finite.mapValues { min(1.0, max(0.0, ($0 - mn) / range)) }
    }
}
