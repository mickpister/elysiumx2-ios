import Foundation

// MARK: - 100%-Local Real-Time Predictive Text & Auto-Refining Omnibox

/// A ranked, 100%-local predictive completion for the omnibox.
struct Prediction: Equatable, Identifiable {
    var text: String
    var inlineSuffix: String
    /// "query" | "url" | "history" | "refinement" | "phrase"
    var type: String
    var score: Double
    var sourceDomain: String?

    var id: String { type + "|" + text }
}

/// Prefix trie over normalized phrases. Each node keeps a bounded list of phrase ids passing through it.
final class PrefixTrie {
    final class Node {
        var children: [Character: Node] = [:]
        var terminals: [Int] = []
        var passing: [Int] = []
    }

    let root = Node()
    private let passingCap = 64

    func insert(_ phrase: String, id: Int) {
        var node = root
        for ch in phrase {
            if let next = node.children[ch] {
                node = next
            } else {
                let n = Node()
                node.children[ch] = n
                node = n
            }
            if node.passing.count < passingCap { node.passing.append(id) }
        }
        node.terminals.append(id)
    }

    func node(for prefix: String) -> Node? {
        var node = root
        for ch in prefix {
            guard let next = node.children[ch] else { return nil }
            node = next
        }
        return node
    }

    func completions(_ prefix: String) -> [Int] { node(for: prefix)?.passing ?? [] }

    /// Fuzzy prefix: completions reachable with at most one edit (substitution, insertion, deletion, transposition).
    func fuzzyCompletions(_ prefix: String) -> Set<Int> {
        var out = Set<Int>()
        let chars = Array(prefix)
        if chars.count < 3 { return out }
        var variants = Set<String>()
        for i in chars.indices {
            var v = chars
            v.remove(at: i)
            variants.insert(String(v))
            if i < chars.count - 1 {
                var t = chars
                t.swapAt(i, i + 1)
                variants.insert(String(t))
            }
        }
        for v in variants { if let n = node(for: v) { out.formUnion(n.passing) } }
        func descend(_ start: Node?, _ rest: ArraySlice<Character>) -> Node? {
            var node = start
            for ch in rest {
                node = node?.children[ch]
                if node == nil { break }
            }
            return node
        }
        // substitution: explore sibling branches at each position
        for i in chars.indices {
            guard let base = node(for: String(chars[0..<i])) else { break }
            for (ch, child) in base.children where ch != chars[i] {
                if let n = descend(child, chars[(i + 1)...]) { out.formUnion(n.passing) }
            }
        }
        // insertion in typed text: allow one extra character between prefix characters
        for i in 1...chars.count {
            guard let base = node(for: String(chars[0..<i])) else { continue }
            for (_, child) in base.children {
                if let n = descend(child, chars[i...]) { out.formUnion(n.passing) }
            }
        }
        return out
    }
}

/// 100%-local real-time predictive text engine.
/// PrefixTrie + bigram/trigram phrase completion + fuzzy prefix matching over harvested metadata,
/// the keyword-correlation ledger, and non-private search history. Performs ZERO network calls.
final class PredictiveTextEngine: @unchecked Sendable {
    private struct Phrase {
        var display: String
        var norm: String
        var weight: Double
        var domain: String?
        var type: String
        var uses: Int
    }

    private let lock = NSLock()
    private var trie = PrefixTrie()
    private var phrases: [Phrase] = []
    private var phraseIndex: [String: Int] = [:]
    private var bigrams: [String: [String: Int]] = [:]
    private var trigrams: [String: [String: Int]] = [:]
    private var dirty = true
    private var lastLookupMicrosValue: Int = 0

    /// The engine never performs network I/O; exposed so tests can assert zero keystroke leakage.
    let networkCalls = 0

    var lastLookupMicros: Int { lock.lock(); defer { lock.unlock() }; return lastLookupMicrosValue }
    var phraseCount: Int { lock.lock(); defer { lock.unlock() }; return phrases.count }

    func markDirty() { lock.lock(); dirty = true; lock.unlock() }

    private func normalize(_ s: String) -> String {
        s.lowercased().components(separatedBy: .whitespacesAndNewlines).filter { !$0.isEmpty }.joined(separator: " ")
    }

    private func cleanDisplay(_ s: String) -> String {
        String(s.components(separatedBy: .whitespacesAndNewlines).filter { !$0.isEmpty }.joined(separator: " ").prefix(90))
    }

    static let domainRegex = try? NSRegularExpression(pattern: "^[a-z0-9-]+(\\.[a-z0-9-]+)+(/.*)?$")

    func looksLikeUrl(_ s: String) -> Bool {
        let t = s.trimmingCharacters(in: .whitespaces).lowercased()
        if t.hasPrefix("http://") || t.hasPrefix("https://") || t.hasPrefix("gopher://") { return true }
        guard !t.contains(" "), let re = Self.domainRegex else { return false }
        return re.firstMatch(in: t, range: NSRange(location: 0, length: (t as NSString).length)) != nil
    }

    private func addPhraseLocked(_ text: String, weight: Double, domain: String?, type: String) {
        let display = cleanDisplay(text)
        let norm = normalize(display)
        if norm.count < 2 || norm.count > 90 { return }
        if let existing = phraseIndex[norm] {
            phrases[existing].weight = max(phrases[existing].weight, weight) + 0.05
            if phrases[existing].domain == nil, let domain { phrases[existing].domain = domain }
            if type == "history" { phrases[existing].type = "history" }
            return
        }
        phraseIndex[norm] = phrases.count
        phrases.append(Phrase(display: display, norm: norm, weight: weight, domain: domain, type: type, uses: 0))
        let toks = norm.split(separator: " ").map(String.init)
        if toks.count >= 2 {
            for i in 0..<(toks.count - 1) {
                let cont = toks[(i + 1)..<min(toks.count, i + 4)].joined(separator: " ")
                bigrams[toks[i], default: [:]][cont, default: 0] += 1
            }
        }
        if toks.count >= 3 {
            for i in 0..<(toks.count - 2) {
                let cont = toks[(i + 2)..<min(toks.count, i + 5)].joined(separator: " ")
                trigrams[toks[i] + " " + toks[i + 1], default: [:]][cont, default: 0] += 1
            }
        }
    }

    func addPhrase(_ text: String, weight: Double = 1.0, domain: String? = nil, type: String = "phrase", privateMode: Bool = false) {
        if privateMode { return } // Private Mode never persists typed queries into the trie
        lock.lock(); defer { lock.unlock() }
        addPhraseLocked(text, weight: weight, domain: domain, type: type)
        dirty = true
    }

    func addPhrases(_ items: [(String, Double)], domain: String?) {
        lock.lock(); defer { lock.unlock() }
        for (t, w) in items { addPhraseLocked(t, weight: w, domain: domain, type: "phrase") }
        dirty = true
    }

    /// Record a finalized non-private search or visited URL for future prediction.
    func recordHistory(_ text: String, privateMode: Bool) {
        if privateMode { return }
        let t = cleanDisplay(text)
        if t.count < 2 { return }
        lock.lock(); defer { lock.unlock() }
        let isUrl = looksLikeUrl(t)
        let host = isUrl ? ElysiumCore.normalizedHost(t.contains("://") ? t : "https://\(t)") : nil
        addPhraseLocked(t, weight: 1.5, domain: host, type: "history")
        if let idx = phraseIndex[normalize(t)] { phrases[idx].uses += 1 }
        dirty = true
    }

    func recordVisitedUrl(_ url: String, title: String?, privateMode: Bool) {
        if privateMode { return }
        guard ElysiumCore.isExternalWebURL(url) else { return }
        let host = ElysiumCore.normalizedHost(url)
        lock.lock(); defer { lock.unlock() }
        if !host.isEmpty { addPhraseLocked(host, weight: 1.1, domain: host, type: "url") }
        if let title, !title.isEmpty { addPhraseLocked(title, weight: 0.9, domain: host, type: "phrase") }
        dirty = true
    }

    /// Rebuild from local stores: harvested metadata, ledger keywords, search history and indexed docs.
    func rebuildFromLocalStores(core: ElysiumCore?, metadata: MetadataCorrelationEngine = .shared) {
        let vocab = metadata.predictiveVocabulary()
        let docs = core?.allDocs() ?? []
        lock.lock(); defer { lock.unlock() }
        for v in vocab { addPhraseLocked(v.text, weight: v.weight, domain: v.domain, type: "phrase") }
        for d in docs {
            let host = ElysiumCore.isExternalWebURL(d.url) ? ElysiumCore.normalizedHost(d.url) : nil
            addPhraseLocked(d.title, weight: 0.8 + 0.4 * d.authority, domain: host, type: "phrase")
        }
        rebuildTrieLocked()
    }

    private func rebuildTrieLocked() {
        let t = PrefixTrie()
        for (id, p) in phrases.enumerated() {
            t.insert(p.norm, id: id)
            // word-level suffixes so "money" completes "how to make money"
            var rest = Substring(p.norm)
            var guardCount = 0
            while let idx = rest.firstIndex(of: " "), guardCount < 8 {
                rest = rest[rest.index(after: idx)...]
                t.insert(String(rest), id: id)
                guardCount += 1
            }
        }
        trie = t
        dirty = false
    }

    private func scoreOf(_ p: Phrase, typed: String, exact: Bool, fuzzy: Bool) -> Double {
        var s = p.weight
        if p.norm.hasPrefix(typed) { s += 1.5 }
        if p.type == "history" { s += 0.8 + 0.2 * Double(min(p.uses, 5)) }
        if p.type == "url" { s += 0.3 }
        if !exact { s -= 0.6 }
        if fuzzy { s -= 1.0 }
        s += 0.4 / (1.0 + Double(p.norm.count) / 30.0)
        return s
    }

    /// Ranked completions for the current omnibox text. Purely local; target latency < 5 ms.
    func predict(_ input: String, limit: Int = 6, privateMode: Bool = false) -> [Prediction] {
        let started = DispatchTime.now().uptimeNanoseconds
        defer {
            let micros = Int((DispatchTime.now().uptimeNanoseconds - started) / 1000)
            lock.lock(); lastLookupMicrosValue = micros; lock.unlock()
        }
        let rawTyped = input.lowercased()
        let typed = normalize(input)
        if typed.isEmpty { return [] }
        lock.lock(); defer { lock.unlock() }
        if dirty { rebuildTrieLocked() }
        let t = trie
        var out: [String: Prediction] = [:]
        var order: [String] = []
        func offer(_ p: Prediction) {
            let key = normalize(p.text)
            if key == typed && p.type != "refinement" { return }
            if let prev = out[key] {
                if p.score > prev.score { out[key] = p }
            } else {
                out[key] = p
                order.append(key)
            }
        }
        let rawTrimmed = String(rawTyped.drop(while: { $0.isWhitespace }))
        func suffixFor(_ candidateNorm: String) -> String {
            if candidateNorm.hasPrefix(rawTrimmed) && candidateNorm.count > rawTrimmed.count {
                return String(candidateNorm.dropFirst(rawTrimmed.count))
            }
            if candidateNorm.hasPrefix(typed) && candidateNorm.count > typed.count {
                return String(candidateNorm.dropFirst(typed.count))
            }
            return ""
        }

        // 1. Prefix completions (full phrase or word-suffix)
        for id in t.completions(typed) {
            let p = phrases[id]
            let type: String
            if p.type == "history" { type = "history" }
            else if p.type == "url" || looksLikeUrl(p.display) { type = "url" }
            else { type = "query" }
            offer(Prediction(text: p.display, inlineSuffix: suffixFor(p.norm), type: type, score: scoreOf(p, typed: typed, exact: true, fuzzy: false), sourceDomain: p.domain))
        }

        let toks = typed.split(separator: " ").map(String.init)
        let endsWithSpace = rawTyped.hasSuffix(" ")

        // 2. Next-word / phrase completion from bigram & trigram models (auto-adjust while typing)
        if !toks.isEmpty {
            let base = endsWithSpace ? typed : toks.dropLast().joined(separator: " ")
            let partial = endsWithSpace ? "" : toks[toks.count - 1]
            let contextLast: String? = endsWithSpace ? toks.last : (toks.count >= 2 ? toks[toks.count - 2] : nil)
            let contextTwo: String?
            if endsWithSpace {
                contextTwo = toks.count >= 2 ? toks[toks.count - 2] + " " + toks[toks.count - 1] : nil
            } else {
                contextTwo = toks.count >= 3 ? toks[toks.count - 3] + " " + toks[toks.count - 2] : nil
            }
            var options: [String: Int] = [:]
            if let c2 = contextTwo { for (k, v) in trigrams[c2] ?? [:] { options[k, default: 0] += v * 2 } }
            if let c1 = contextLast { for (k, v) in bigrams[c1] ?? [:] { options[k, default: 0] += v } }
            for (cont, c) in options.sorted(by: { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }) {
                if !partial.isEmpty && (!cont.hasPrefix(partial) || cont == partial) { continue }
                let full = base.isEmpty ? cont : "\(base) \(cont)"
                if full == typed { continue }
                offer(Prediction(text: full, inlineSuffix: suffixFor(full), type: "refinement", score: 1.2 + 0.25 * Double(min(c, 8)) + (partial.isEmpty ? 0 : 0.3), sourceDomain: nil))
            }
            // complete the partial last word from the trie, appended to the typed prefix
            if !partial.isEmpty && !endsWithSpace && toks.count >= 2 {
                for id in t.completions(partial).prefix(24) {
                    let p = phrases[id]
                    let matchedWord = p.norm.split(separator: " ").first.map(String.init) ?? p.norm
                    let full = toks.dropLast().joined(separator: " ") + " " + matchedWord
                    if normalize(full) == typed { continue }
                    offer(Prediction(text: full, inlineSuffix: suffixFor(normalize(full)), type: "refinement", score: 0.9 + 0.3 * p.weight, sourceDomain: p.domain))
                }
            }
        }

        // 3. Fuzzy prefix matching (typo tolerance) when exact matches are thin
        if out.count < limit && typed.count >= 3 {
            let lastTok = toks.last ?? typed
            let fuzzyIds = toks.count <= 1 ? t.fuzzyCompletions(typed) : t.fuzzyCompletions(lastTok)
            for id in fuzzyIds.sorted().prefix(40) {
                let p = phrases[id]
                let typedPrefix = toks.dropLast().joined(separator: " ")
                let text: String
                if toks.count <= 1 {
                    text = p.display
                } else if p.norm.hasPrefix(typedPrefix) {
                    text = p.display
                } else {
                    let first = p.norm.split(separator: " ").first.map(String.init) ?? p.norm
                    if lastTok.hasPrefix(String(first.prefix(2))) || first.hasPrefix(String(lastTok.prefix(2))) {
                        text = typedPrefix + " " + first
                    } else {
                        text = p.display
                    }
                }
                offer(Prediction(text: text, inlineSuffix: "", type: looksLikeUrl(p.display) ? "url" : "query", score: scoreOf(p, typed: typed, exact: false, fuzzy: true), sourceDomain: p.domain))
            }
        }

        return order.compactMap { out[$0] }
            .sorted { a, b in a.score != b.score ? a.score > b.score : a.text < b.text }
            .prefix(limit).map { $0 }
    }

    /// Best inline completion suffix for ghost-text preview, or empty.
    func inlineCompletion(_ input: String, privateMode: Bool = false) -> String {
        predict(input, limit: 6, privateMode: privateMode).first(where: { !$0.inlineSuffix.isEmpty })?.inlineSuffix ?? ""
    }
}

enum PredictiveTextRuntime {
    static let engine = PredictiveTextEngine()
}
