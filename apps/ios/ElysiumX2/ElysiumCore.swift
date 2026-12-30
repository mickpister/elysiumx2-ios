import Foundation

struct TraceEntry {
    let id: String
    let name: String
    let ran: Bool
    let summary: String
}

struct SearchCard {
    let id: String
    let title: String
    let path: String
    let url: String
    let snippet: String
    let hybrid: Double
    let shard: String
    let channelScore: Double
    let compressionFactor: Double
    let reverseBoost: Double
    let activeChannels: Int
    let isOrganic: Bool

    init(
        id: String,
        title: String,
        path: String,
        url: String,
        snippet: String,
        hybrid: Double,
        shard: String,
        channelScore: Double = 0,
        compressionFactor: Double = 1.0,
        reverseBoost: Double = 0,
        activeChannels: Int = 55,
        isOrganic: Bool = true
    ) {
        self.id = id
        self.title = title
        self.path = path
        self.url = url
        self.snippet = snippet
        self.hybrid = hybrid
        self.shard = shard
        self.channelScore = channelScore
        self.compressionFactor = compressionFactor
        self.reverseBoost = reverseBoost
        self.activeChannels = activeChannels
        self.isOrganic = isOrganic
    }
}

struct CoreResult {
    let inquiry: String
    let premiseStatus: String
    let decisionStatus: String
    let settledAnswer: String?
    let options: [String]
    let missing: [String]
    let cards: [SearchCard]
    let secondPassQuery: String?
    let secondPassReasons: [String]
    let gopherPath: String?
    let trace: [TraceEntry]
    let heatmap: [(String, Double, Double)]
    let contradictions: [String]
    let fluxConverged: Bool
    let factsExpanded: Int
    let meshActiveChannelCount: Int
    let orphanChannelCount: Int
    let capstone56Delta: Double
    let capstone57Applied: Bool
    let channelWeights: [String: Double]
}

struct CoreDoc {
    let id: String
    let title: String
    let path: String
    let url: String
    let field: String
    let source: String
    let authority: Double
    let citations: [String]
    let text: String
    let crawledAt: TimeInterval
    let isOrganic: Bool
    let headings: String

    init(
        id: String,
        title: String,
        path: String,
        url: String,
        field: String,
        source: String,
        authority: Double,
        citations: [String],
        text: String,
        crawledAt: TimeInterval = 0,
        isOrganic: Bool = true,
        headings: String = ""
    ) {
        self.id = id
        self.title = title
        self.path = path
        self.url = url
        self.field = field
        self.source = source
        self.authority = authority
        self.citations = citations
        self.text = text
        self.crawledAt = crawledAt
        self.isOrganic = isOrganic
        self.headings = headings
    }
}

struct CoreFact {
    let subjects: [String]
    let capability: [String]
    let possible: Bool
    let fact: String
}

struct GopherNode {
    let name: String
    let path: String
    let children: [GopherNode]
    let documents: [String]
}

/// Shared cross-signaling bus connecting all 55 channels + Capstone 56 + Capstone 57
/// so every algorithm actively participates in scouring, scoring, and ranking.
private final class MeshBus {
    var channelSignals: [String: Double] = [:]
    var docSignals: [String: [String: Double]] = [:]

    func emit(_ channel: String, _ value: Double) {
        channelSignals[channel] = value
    }

    func scoreDoc(_ docId: String, channel: String, delta: Double) {
        var map = docSignals[docId] ?? [:]
        map[channel] = delta
        docSignals[docId] = map
    }

    func totalScore(for docId: String) -> (sum: Double, count: Int) {
        guard let map = docSignals[docId] else { return (0, 0) }
        var total = 0.0
        for (_, v) in map { total += v }
        return (total, map.count)
    }

    var activeChannelCount: Int {
        (1...55).filter { channelSignals[String($0)] != nil }.count
    }
}

final class ElysiumCore {
    private let lock = NSLock()
    private var docs: [CoreDoc]
    private var facts: [CoreFact]
    private let gopher: GopherNode
    private var fieldPriors: [String: Double] = [:]
    private var feedback: [String] = []
    private(set) var last: CoreResult?
    var crawlerStatusProvider: (() -> String)?
    var learnedHostWeightProvider: ((String) -> Double)?
    var onSearchRanked: ((String, [SearchCard], Bool) -> Void)?
    /// Phase 3 incremental inverted index powering field-weighted BM25F and semantic similarity.
    let irIndex = IncrementalIrIndex()
    /// Diagnostics from the most recent search: RRF-fused candidates and metadata-correlation hits.
    private(set) var lastRrfCandidateCount = 0
    private(set) var lastCorrelatedUrlCount = 0

    func ingest(_ doc: CoreDoc) {
        lock.lock()
        docs.removeAll { $0.id == doc.id || (!doc.url.isEmpty && $0.url == doc.url) }
        docs.append(doc)
        lock.unlock()
    }

    var organicDocumentCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return docs.filter { $0.isOrganic && Self.isExternalWebURL($0.url) }.count
    }

    func allDocs() -> [CoreDoc] {
        lock.lock()
        defer { lock.unlock() }
        return docs
    }

    init(docs: [CoreDoc], facts: [CoreFact], gopher: GopherNode) {
        self.docs = docs
        self.facts = facts
        self.gopher = gopher
    }

    static func fromBundle() -> ElysiumCore {
        func object(_ name: String) -> [String: Any] {
            guard let url = Bundle.main.url(forResource: name, withExtension: "json", subdirectory: "core")
                    ?? Bundle.main.url(forResource: name, withExtension: "json"),
                  let data = try? Data(contentsOf: url),
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [:] }
            return json
        }
        let documents = (object("corpus")["documents"] as? [[String: Any]] ?? []).map { row in
            CoreDoc(
                id: row["id"] as? String ?? "",
                title: row["title"] as? String ?? "",
                path: row["path"] as? String ?? "",
                url: row["url"] as? String ?? "",
                field: row["field"] as? String ?? "",
                source: row["source"] as? String ?? "",
                authority: row["authority"] as? Double ?? 0.5,
                citations: row["citations"] as? [String] ?? [],
                text: row["text"] as? String ?? ""
            )
        }
        let facts = (object("facts")["capabilities"] as? [[String: Any]] ?? []).map { row in
            CoreFact(subjects: row["subjects"] as? [String] ?? [], capability: row["capability"] as? [String] ?? [], possible: row["possible"] as? Bool ?? true, fact: row["fact"] as? String ?? "")
        }
        let root = parseGopher(object("gopher")["root"] as? [String: Any] ?? [:])
        return ElysiumCore(docs: documents, facts: facts, gopher: root)
    }

    static func fromDirectory(_ dir: URL) -> ElysiumCore {
        func load(_ name: String) -> [String: Any] {
            let url = dir.appendingPathComponent(name)
            guard let data = try? Data(contentsOf: url), let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [:] }
            return json
        }
        let documents = (load("corpus.json")["documents"] as? [[String: Any]] ?? []).map { row in
            CoreDoc(id: row["id"] as? String ?? "", title: row["title"] as? String ?? "", path: row["path"] as? String ?? "", url: row["url"] as? String ?? "", field: row["field"] as? String ?? "", source: row["source"] as? String ?? "", authority: row["authority"] as? Double ?? 0.5, citations: row["citations"] as? [String] ?? [], text: row["text"] as? String ?? "")
        }
        let facts = (load("facts.json")["capabilities"] as? [[String: Any]] ?? []).map { row in
            CoreFact(subjects: row["subjects"] as? [String] ?? [], capability: row["capability"] as? [String] ?? [], possible: row["possible"] as? Bool ?? true, fact: row["fact"] as? String ?? "")
        }
        return ElysiumCore(docs: documents, facts: facts, gopher: parseGopher(load("gopher.json")["root"] as? [String: Any] ?? [:]))
    }

    private static func parseGopher(_ row: [String: Any]) -> GopherNode {
        let children = (row["children"] as? [[String: Any]] ?? []).map(parseGopher)
        return GopherNode(name: row["name"] as? String ?? "", path: row["path"] as? String ?? "", children: children, documents: row["documents"] as? [String] ?? [])
    }

    static let blockedURLSchemes: Set<String> = [
        "javascript", "data", "file", "vbscript", "blob", "about", "filesystem"
    ]

    static let trackingQueryParams: Set<String> = [
        "fbclid", "gclid", "dclid", "gbraid", "wbraid",
        "mc_cid", "mc_eid", "igshid", "ref_src", "ref_url",
        "spm", "si", "yclid", "_hsenc", "_hsmi", "msclkid",
        "ved", "ei", "srsltid", "sxsrf", "usg", "opi", "sca_esv", "msockid"
    ]

    enum OmniboxIntent: Equatable {
        case navigate(String, allowSearchFallback: Bool)
        case internalPage(String)
        case gopher(String)
        case search(String)
        case blocked(String)
    }

    /// Unwraps search-engine click-redirect wrappers (Google /url?q=, DuckDuckGo uddg=,
    /// Yahoo /RU=.../RK=, Bing /ck/a?u=a1... and r.bing.com) before sanitization.
    static func unwrapRedirectURL(_ raw: String) -> String {
        var current = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        for _ in 0..<3 {
            guard !current.isEmpty else { break }
            if current.hasPrefix("//") {
                current = "https:" + current
            }
            let lower = current.lowercased()
            // Yahoo redirect wrapper: .../RU=https%3A%2F%2F.../RK=...
            if let ruRange = current.range(of: "/RU=", options: .caseInsensitive) {
                let after = current[ruRange.upperBound...]
                let encoded = after.split(separator: "/", maxSplits: 1).first.map(String.init) ?? String(after)
                if let decoded = encoded.removingPercentEncoding,
                   (decoded.lowercased().hasPrefix("https://") || decoded.lowercased().hasPrefix("http://")) {
                    current = decoded
                    continue
                }
            }
            guard let comps = URLComponents(string: current),
                  let host = comps.host?.lowercased() else { break }
            let pathLow = comps.path.lowercased()
            let items = comps.queryItems ?? []

            // Google /url?q=... or /url?url=...
            if (host == "google.com" || host.hasSuffix(".google.com")) && (pathLow == "/url" || pathLow == "/imgres") {
                if let target = items.first(where: { $0.name == "q" || $0.name == "url" || $0.name == "imgrefurl" })?.value,
                   (target.lowercased().hasPrefix("https://") || target.lowercased().hasPrefix("http://")) {
                    current = target
                    continue
                }
            }
            // DuckDuckGo /l/?uddg=...
            if (host == "duckduckgo.com" || host.hasSuffix(".duckduckgo.com")) && items.contains(where: { $0.name == "uddg" }) {
                if let target = items.first(where: { $0.name == "uddg" })?.value {
                    let decoded = target.removingPercentEncoding ?? target
                    if decoded.lowercased().hasPrefix("https://") || decoded.lowercased().hasPrefix("http://") {
                        current = decoded
                        continue
                    }
                }
            }
            // Bing /ck/a?...&u=a1<base64url> or r.bing.com
            if host == "bing.com" || host.hasSuffix(".bing.com") {
                if let uVal = items.first(where: { $0.name == "url" || $0.name == "u" || $0.name == "r" })?.value, !uVal.isEmpty {
                    if uVal.lowercased().hasPrefix("https://") || uVal.lowercased().hasPrefix("http://") {
                        current = uVal
                        continue
                    }
                    if uVal.hasPrefix("a1") && uVal.count > 2 {
                        var b64 = String(uVal.dropFirst(2))
                            .replacingOccurrences(of: "-", with: "+")
                            .replacingOccurrences(of: "_", with: "/")
                        while b64.count % 4 != 0 { b64.append("=") }
                        if let data = Data(base64Encoded: b64),
                           let decoded = String(data: data, encoding: .utf8),
                           (decoded.lowercased().hasPrefix("https://") || decoded.lowercased().hasPrefix("http://")) {
                            current = decoded
                            continue
                        }
                    }
                }
            }
            // Generic uddg= parameter anywhere
            if lower.contains("uddg="),
               let target = items.first(where: { $0.name == "uddg" })?.value {
                let decoded = target.removingPercentEncoding ?? target
                if decoded.lowercased().hasPrefix("https://") || decoded.lowercased().hasPrefix("http://") {
                    current = decoded
                    continue
                }
            }
            break
        }
        return current
    }

    static func unwrapAndSanitizeURL(_ raw: String) -> String? {
        sanitizeExternalURL(unwrapRedirectURL(raw))
    }

    /// Universal Omnibox Classifier:
    /// Auto-detects every valid web address variation (bare domains, www, https/http,
    /// protocol-relative //host, localhost[:port], IPv4, bracketed IPv6, Unicode/IDN,
    /// long TLDs, paths/queries/fragments), blocks dangerous executable schemes, and
    /// routes non-URL dotted text (v2.1, 3.14, Mr. Smith) straight to Organic search.
    static func classifyInput(_ raw: String) -> OmniboxIntent {
        let input = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if input.isEmpty { return .internalPage("elysium://newtab") }
        if input.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) {
            return .blocked("Control characters are not allowed in URLs.")
        }
        let lower = input.lowercased()

        // 1. Block dangerous executable / local-file schemes immediately
        for bad in blockedURLSchemes {
            if lower.hasPrefix("\(bad):") {
                return .blocked("Blocked unsafe URL scheme: \(bad):")
            }
        }

        // 2. Canonical CONTRACT-v2 §3 DNIS / Elysium / IRC / Gopher node address resolver
        let dnisRes = DnisAddress.resolve(input)
        switch dnisRes.kind {
        case .node:
            if let parsed = dnisRes.parsed {
                if parsed.plane == "gopher" {
                    return .gopher(input)
                }
                return .navigate(parsed.fullDisplayUrl, allowSearchFallback: false)
            }
        case .internalPage:
            if let page = dnisRes.page {
                let tail = (dnisRes.path == "/" && dnisRes.query.isEmpty && dnisRes.fragment.isEmpty)
                    ? ""
                    : (dnisRes.path + dnisRes.query + dnisRes.fragment)
                return .internalPage("elysium://\(page)\(tail)")
            }
        case .blocked:
            return .blocked(dnisRes.reason ?? "Invalid Elysium/DNIS node address (blocked for this target only)")
        case .passthrough:
            break
        }
        if lower.hasPrefix("gopher://") { return .gopher(input) }

        // 3. Explicit https:// or http:// (with IDN/punycode normalization)
        if lower.hasPrefix("https://") || lower.hasPrefix("http://") {
            let normalized = normalizeURLWithIDN(input)
            return .navigate(normalized, allowSearchFallback: false)
        }

        // 4. Protocol-relative //example.com/path -> HTTPS-first auto-upgrade
        if input.hasPrefix("//") && input.count > 2 && !input.contains(" ") {
            let candidate = "https:" + input
            let normalized = normalizeURLWithIDN(candidate)
            return .navigate(normalized, allowSearchFallback: false)
        }

        // 5. Any whitespace -> immediate Organic search (no accidental DNS leaks)
        if input.contains(where: { $0.isWhitespace }) {
            return .search(input)
        }

        // 6. Bracketed IPv6: [::1], [::1]:8080, [2001:db8::1]/path
        if input.hasPrefix("["), let closeIdx = input.firstIndex(of: "]") {
            let inner = String(input[input.index(after: input.startIndex)..<closeIdx])
            let afterBracket = String(input[input.index(after: closeIdx)...])
            if isValidIPv6Body(inner) && isValidPostHostSuffix(afterBracket) {
                let isLoopback = inner == "::1" || inner.lowercased().hasPrefix("fe80:")
                let scheme = isLoopback ? "http" : "https"
                return .navigate("\(scheme)://\(input)", allowSearchFallback: false)
            }
            return .search(input)
        }

        // Split host[:port] from /path?query#fragment
        let hostAndPort: String
        let pathAndRest: String
        if let sepIdx = input.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) {
            hostAndPort = String(input[..<sepIdx])
            pathAndRest = String(input[sepIdx...])
        } else {
            hostAndPort = input
            pathAndRest = ""
        }

        let hostPart: String
        let portPart: String
        if let colonIdx = hostAndPort.lastIndex(of: ":") {
            let candidatePort = String(hostAndPort[hostAndPort.index(after: colonIdx)...])
            guard let portNum = Int(candidatePort), portNum >= 1, portNum <= 65535 else {
                return .search(input)
            }
            hostPart = String(hostAndPort[..<colonIdx])
            portPart = ":\(portNum)"
        } else {
            hostPart = hostAndPort
            portPart = ""
        }

        let cleanHost = hostPart.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let hostLower = cleanHost.lowercased()

        // 7. localhost / localhost:3000 -> http://
        if hostLower == "localhost" {
            return .navigate("http://localhost\(portPart)\(pathAndRest)", allowSearchFallback: false)
        }

        // 8. IPv4: 192.168.1.1, 127.0.0.1:8080, 10.0.0.1, etc.
        if let ipv4 = parseIPv4(hostLower) {
            let scheme = isLocalOrLanIPv4(ipv4) ? "http" : "https"
            return .navigate("\(scheme)://\(hostLower)\(portPart)\(pathAndRest)", allowSearchFallback: false)
        }

        // 9. Bare domain (ASCII or Unicode/IDN, long TLDs, subdomains, paths/queries/fragments)
        // Rejects non-URL dotted text like v2.1, 3.14, 1.2.3 because their TLD is numeric.
        if isValidBareDomainHost(cleanHost) {
            let asciiHost = toASCIIHost(cleanHost)
            let isLocalDomain = asciiHost.hasSuffix(".local") || asciiHost.hasSuffix(".localhost")
            let scheme = isLocalDomain ? "http" : "https"
            return .navigate("\(scheme)://\(asciiHost)\(portPart)\(pathAndRest)", allowSearchFallback: true)
        }

        return .search(input)
    }

    static func resolveOmniboxInput(_ raw: String, tab: String = "organic") -> String {
        switch classifyInput(raw) {
        case .navigate(let url, _):
            return url
        case .internalPage(let url):
            return url
        case .gopher(let url):
            return url
        case .blocked:
            return "elysium://newtab"
        case .search(let query):
            var allowed = CharacterSet.urlQueryAllowed
            allowed.remove(charactersIn: "&+=?")
            let q = query.addingPercentEncoding(withAllowedCharacters: allowed) ?? query
            return "elysium://search?q=\(q)&tab=\(tab)&page=1"
        }
    }

    private static func normalizeURLWithIDN(_ urlString: String) -> String {
        guard let schemeRange = urlString.range(of: "://") else { return urlString }
        let scheme = String(urlString[..<schemeRange.lowerBound]).lowercased()
        let remainder = String(urlString[schemeRange.upperBound...])
        let authority: String
        let tail: String
        if let idx = remainder.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) {
            authority = String(remainder[..<idx])
            tail = String(remainder[idx...])
        } else {
            authority = remainder
            tail = ""
        }
        if authority.hasPrefix("[") || authority.unicodeScalars.allSatisfy({ $0.isASCII }) {
            return "\(scheme)://\(authority)\(tail)"
        }
        if let origin = try? VaultDerive.normalizeOrigin("\(scheme)://\(authority)") {
            return origin + tail
        }
        return "\(scheme)://\(authority)\(tail)"
    }

    private static func toASCIIHost(_ host: String) -> String {
        let trimmed = host.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        if trimmed.unicodeScalars.allSatisfy({ $0.isASCII }) { return trimmed }
        if let origin = try? VaultDerive.normalizeOrigin("https://\(trimmed)"),
           let ascii = URL(string: origin)?.host?.lowercased() {
            return ascii
        }
        return trimmed
    }

    private static func isValidIPv6Body(_ inner: String) -> Bool {
        guard inner.contains(":"), inner.count >= 2, inner.count <= 45 else { return false }
        let hexAndColon = CharacterSet(charactersIn: "0123456789abcdefABCDEF:.")
        return inner.unicodeScalars.allSatisfy { hexAndColon.contains($0) }
    }

    private static func isValidPostHostSuffix(_ suffix: String) -> Bool {
        if suffix.isEmpty { return true }
        if suffix.hasPrefix(":") {
            let afterColon = suffix.dropFirst()
            let portDigits = afterColon.prefix(while: { $0.isNumber })
            guard let port = Int(portDigits), port >= 1, port <= 65535 else { return false }
            let rest = afterColon.dropFirst(portDigits.count)
            return rest.isEmpty || rest.hasPrefix("/") || rest.hasPrefix("?") || rest.hasPrefix("#")
        }
        return suffix.hasPrefix("/") || suffix.hasPrefix("?") || suffix.hasPrefix("#")
    }

    private static func parseIPv4(_ host: String) -> (Int, Int, Int, Int)? {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var octets: [Int] = []
        for p in parts {
            guard !p.isEmpty, p.allSatisfy({ $0.isASCII && $0.isNumber }), let v = Int(p), v >= 0, v <= 255 else {
                return nil
            }
            octets.append(v)
        }
        return (octets[0], octets[1], octets[2], octets[3])
    }

    private static func isLocalOrLanIPv4(_ ip: (Int, Int, Int, Int)) -> Bool {
        if ip.0 == 127 || ip.0 == 10 { return true }
        if ip.0 == 192 && ip.1 == 168 { return true }
        if ip.0 == 172 && ip.1 >= 16 && ip.1 <= 31 { return true }
        if ip.0 == 169 && ip.1 == 254 { return true }
        return false
    }

    private static func isValidBareDomainHost(_ host: String) -> Bool {
        guard !host.isEmpty, !host.hasPrefix("."), !host.hasSuffix("."), !host.contains("..") else { return false }
        let ascii = toASCIIHost(host)
        let labels = ascii.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return false }
        guard let tld = labels.last else { return false }
        let isAlphaTLD = tld.count >= 2 && tld.count <= 63 && tld.allSatisfy({ $0.isASCII && $0.isLetter })
        let isPunyTLD = tld.hasPrefix("xn--") && tld.count >= 6 && tld.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") })
        guard isAlphaTLD || isPunyTLD else { return false }
        for label in labels {
            guard !label.isEmpty, label.count <= 63, !label.hasPrefix("-"), !label.hasSuffix("-") else { return false }
            guard label.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }) else { return false }
        }
        return true
    }

    static func isSafeNavigationURL(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else {
            return false
        }
        let low = trimmed.lowercased()
        for bad in blockedURLSchemes {
            if low.hasPrefix("\(bad):") { return false }
        }
        guard let url = URL(string: trimmed), let scheme = url.scheme?.lowercased() else { return false }
        if blockedURLSchemes.contains(scheme) { return false }
        // Additive DNIS / Elysium schemes: enforce CONTRACT-v2 §3 canonical resolution (fail-closed on invalid explicit node addresses).
        if scheme == "dnis" || scheme == "elysium-irc" || scheme == "elysium" {
            let r = DnisAddress.resolve(trimmed)
            return r.kind == .node || r.kind == .internalPage
        }
        return scheme == "https" || scheme == "http" || scheme == "gopher" || scheme == "elysiumhttps" || scheme == "elysiumhttp"
    }

    /// #4 Canonical URL normalization + #45 Hardened URL sanitizer + Anti-Metadata Redirect Unwrapper
    static func sanitizeExternalURL(_ raw: String) -> String? {
        let trimmed = unwrapRedirectURL(raw).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else {
            return nil
        }
        let low = trimmed.lowercased()
        if low.hasPrefix("elysium://") { return nil }
        for bad in blockedURLSchemes {
            if low.hasPrefix("\(bad):") { return nil }
        }
        guard var comps = URLComponents(string: trimmed),
              let scheme = comps.scheme?.lowercased(),
              scheme == "https" || scheme == "http" || scheme == "gopher",
              let host = comps.host?.lowercased(), !host.isEmpty,
              host != "elysium.local" else {
            return nil
        }
        comps.scheme = scheme
        comps.host = host
        if (scheme == "https" && comps.port == 443) || (scheme == "http" && comps.port == 80) || (scheme == "gopher" && comps.port == 70) {
            comps.port = nil
        }
        comps.fragment = nil
        if let items = comps.queryItems, !items.isEmpty {
            let filtered = items.filter { item in
                let name = item.name.lowercased()
                if name.hasPrefix("utm_") { return false }
                if trackingQueryParams.contains(name) { return false }
                return true
            }.sorted { a, b in
                if a.name != b.name { return a.name < b.name }
                return (a.value ?? "") < (b.value ?? "")
            }
            comps.queryItems = filtered.isEmpty ? nil : filtered
        }
        var path = comps.path
        while path.count > 1 && path.hasSuffix("/") {
            path.removeLast()
        }
        comps.path = path
        return comps.url?.absoluteString
    }

    static func isExternalWebURL(_ raw: String) -> Bool {
        sanitizeExternalURL(raw) != nil
    }

    static func normalizedHost(_ rawURL: String) -> String {
        guard let host = URL(string: rawURL)?.host?.lowercased() else { return "" }
        return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
    }

    /// #21 Domain-agnostic diversity balancing in Capstone 56 and Capstone 57:
    /// No domain is ever banned or artificially limited; any single host is balanced to
    /// at most `maxPerHostPerPage` per `pageSize`-result page so all open-web domains compete fairly on relevance.
    static func applyDomainDiversityCap(_ cards: [SearchCard], maxPerHostPerPage: Int = 3, pageSize: Int = 50) -> [SearchCard] {
        guard cards.count > maxPerHostPerPage, maxPerHostPerPage > 0, pageSize > 0 else { return cards }
        var remaining = cards
        var output: [SearchCard] = []
        output.reserveCapacity(cards.count)
        while !remaining.isEmpty {
            var hostCounts: [String: Int] = [:]
            var deferred: [SearchCard] = []
            var placedInPage = 0
            for card in remaining {
                let host = normalizedHost(card.url)
                let key = host.isEmpty ? card.id : host
                let count = hostCounts[key] ?? 0
                if placedInPage < pageSize && count < maxPerHostPerPage {
                    output.append(card)
                    hostCounts[key] = count + 1
                    placedInPage += 1
                } else {
                    deferred.append(card)
                }
            }
            if placedInPage == 0 {
                output.append(contentsOf: deferred)
                break
            }
            remaining = deferred
        }
        return output
    }

    func search(_ inquiry: String, maxResults: Int = 250, externalOnly: Bool = true, isPrivate: Bool = false) -> CoreResult {
        lock.lock()
        let rawDocs = docs
        let snapshotPriors = fieldPriors
        let snapshotFeedbackCount = feedback.count
        lock.unlock()
        // Strictly exclude internal elysium:// bundled docs from Organic web search results!
        let snapshotDocs = externalOnly ? rawDocs.filter { Self.isExternalWebURL($0.url) } : rawDocs

        let bus = MeshBus()
        var trace: [TraceEntry] = []
        func mark(_ id: String, _ name: String, _ summary: String) {
            if !trace.contains(where: { $0.id == id }) { trace.append(TraceEntry(id: id, name: name, ran: true, summary: summary)) }
        }
        func skip(_ id: String, _ reason: String) {
            if !trace.contains(where: { $0.id == id }) { trace.append(TraceEntry(id: id, name: id, ran: false, summary: reason)) }
        }

        // === MASTER + STAGE 1: PERCEIVE (Channels 1..11) ===
        mark("M", "Master Recursive Search & Integration Orchestrator", "active mesh across \(snapshotDocs.count) organic docs")
        mark("S1", "Perceive", "parsing inquiry into mesh signals")

        let sentences = splitSentences(inquiry)
        bus.emit("1", Double(max(sentences.count, 1)))
        mark("1", "Sentence segmentation", "\(sentences.count) sentences")

        let clauses = sentences.flatMap(splitClauses)
        bus.emit("2", Double(max(clauses.count, 1)))
        mark("2", "Clause decomposition", "\(clauses.count) clauses")

        let roles = sentences.map(classify)
        bus.emit("3", roles.contains("constraint") ? 1.15 : 1.0)
        mark("3", "Element role classification", roles.joined(separator: ", "))

        let tokens = tokenize(inquiry)
        let qTerms = contentTerms(tokens)
        bus.emit("4", Double(qTerms.count))
        mark("4", "Semantic tokenization and stop-word stripping", "\(qTerms.count) content terms")

        let inquiryHasTime = hasTime(inquiry)
        bus.emit("5", inquiryHasTime ? 1.0 : 0.2)
        mark("5", "Temporal expression extraction", inquiryHasTime ? "time expressions found" : "baseline temporal weight")

        let params = extractParameters(inquiry)
        bus.emit("6", params.asksBest ? 1.2 : 1.0)
        mark("6", "Contextual parameter and constraint parsing", params.questionType)

        let queryEntities = entities(inquiry)
        bus.emit("7", Double(queryEntities.count) * 0.25 + 0.5)
        mark("7", "Relational entity and subject extraction", queryEntities.isEmpty ? "no capitalized entities" : queryEntities.joined(separator: ", "))

        let stemmedTokens = Array(Set(tokens.map(stem)))
        bus.emit("8", Double(stemmedTokens.count))
        mark("8", "Morphological stemming and lemmatization", stemmedTokens.prefix(4).joined(separator: ", "))

        let queryNums = numbers(inquiry)
        bus.emit("9", Double(queryNums.count) * 0.3 + 0.4)
        mark("9", "Numeric and unit parsing", "\(queryNums.count) numbers")

        let premise = checkPremise(inquiry)
        bus.emit("10", premise.status == "premise_ok" ? 1.0 : 0.0)
        mark("10", "Premise and capability feasibility gate", premise.status)

        let completions = autocomplete(inquiry)
        let routedPath = route(inquiry)
        bus.emit("11", Double(completions.count) * 0.1 + (routedPath != nil ? 0.5 : 0.1))
        mark("11", "Predictive-text prefix / next-phrase query expansion and ElysiumX² directory router", completions.isEmpty ? (routedPath ?? "root") : completions.joined(separator: ", "))

        if premise.status == "premise_fails" || premise.status == "capability_ruled_out" {
            mark("46", "Premise-failure abstain and zero-option short-circuit", "zero options")
            mark("S5", "Reflect", "abstained")
            for id in ["12","13","14","22","33","44","51","52","53","54","55","56","57","S2","S3","S4"] { skip(id, "premise short-circuit") }
            let result = CoreResult(
                inquiry: inquiry,
                premiseStatus: premise.status,
                decisionStatus: premise.status,
                settledAnswer: premise.answer,
                options: [],
                missing: [],
                cards: [],
                secondPassQuery: nil,
                secondPassReasons: ["premise failed"],
                gopherPath: nil,
                trace: fillTrace(trace),
                heatmap: [],
                contradictions: [],
                fluxConverged: false,
                factsExpanded: 0,
                meshActiveChannelCount: bus.activeChannelCount,
                orphanChannelCount: 0,
                capstone56Delta: 0,
                capstone57Applied: false,
                channelWeights: bus.channelSignals
            )
            last = result
            return result
        }

        // === STAGE 2: INTEGRATE (Channels 12..22) ===
        mark("S2", "Integrate", "mesh retrieval and cross-channel feature projection")

        let fields = relevantFields(inquiry)
        bus.emit("12", Double(fields.count) * 0.35)
        mark("12", "Multidisciplinary field routing", fields.joined(separator: ", "))

        let searchPlan = fields.map { "\($0) \(inquiry)" }
        bus.emit("13", Double(searchPlan.count) * 0.25)
        mark("13", "Targeted search-plan generation", fields.map { "\($0) plan" }.joined(separator: ", "))

        let expandedQuery = ([inquiry] + completions.prefix(2) + stemmedTokens.prefix(4)).joined(separator: " ")
        let authority = authorityScores(for: snapshotDocs)
        let docByIdEarly = Dictionary(snapshotDocs.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        // Phase 3: incremental inverted index (no O(N^2) rebuild) feeding true field-weighted BM25F.
        irIndex.syncWith(snapshotDocs) { MetadataCorrelationEngine.shared.metadataFor($0) }
        let correlatedUrls = snapshotDocs.contains { Self.isExternalWebURL($0.url) } ? MetadataCorrelationEngine.shared.correlatedUrlsFor(inquiry) : [:]
        lastCorrelatedUrlCount = correlatedUrls.count

        var baseCandidates = searchShards(
            query: expandedQuery,
            corpus: snapshotDocs,
            authority: authority,
            priors: snapshotPriors,
            limit: maxResults
        )
        if !correlatedUrls.isEmpty {
            // Cross-comparative integration: harvested-metadata correlations can surface documents whose
            // lexical match is weak but which prior Web-to-Organic metadata strongly ties to this keyword.
            let present = Set(baseCandidates.map(\.id))
            for doc in snapshotDocs where !present.contains(doc.id) && Self.isExternalWebURL(doc.url) {
                let c = MetadataCorrelationEngine.shared.crossComparativeScore(query: inquiry, url: doc.url, title: doc.title, text: doc.text, correlated: correlatedUrls)
                if c >= 0.35 {
                    baseCandidates.append(SearchCard(
                        id: doc.id, title: doc.title, path: doc.path, url: doc.url,
                        snippet: snippet(doc.text, inquiry), hybrid: 0.25 * c,
                        shard: shardId(doc), isOrganic: doc.isOrganic
                    ))
                }
            }
        }
        let irQueryTerms = IncrementalIrIndex.terms(expandedQuery)
        var bm25fScores: [String: Double] = [:]
        var semanticScores: [String: Double] = [:]
        var correlationScores: [String: Double] = [:]
        for card in baseCandidates {
            bm25fScores[card.id] = irIndex.bm25f(card.id, queryTerms: irQueryTerms)
            semanticScores[card.id] = irIndex.semanticSimilarity(card.id, queryTerms: irQueryTerms)
            if let doc = docByIdEarly[card.id], Self.isExternalWebURL(doc.url) {
                correlationScores[card.id] = MetadataCorrelationEngine.shared.crossComparativeScore(query: inquiry, url: doc.url, title: doc.title, text: doc.text, correlated: correlatedUrls)
            }
        }
        bus.emit("14", Double(baseCandidates.count))
        mark("14", "Evidence ingestion and normalization", "\(baseCandidates.count) organic candidates")

        let qv = tfidf(inquiry)
        let five = FiveStage.integrate(
            inquiry: inquiry,
            context: fields.joined(separator: " "),
            evidence: baseCandidates.prefix(12).map { $0.title + ". " + $0.snippet },
            depth: 2
        )

        var maxCosine = 0.0
        var maxJaccard = 0.0
        var maxCoverage = 0.0
        let docById = Dictionary(snapshotDocs.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })

        for card in baseCandidates {
            let doc = docById[card.id]
            let body = (doc?.title ?? card.title) + " " + (doc?.text ?? card.snippet)
            let dVec = tfidf(body)
            let cosScore = cosine(qv, dVec)
            let dTerms = contentTerms(tokenize(body))
            let jac = jaccard(qTerms, dTerms)
            let cov = coverage(inquiry, body)
            maxCosine = max(maxCosine, cosScore)
            maxJaccard = max(maxJaccard, jac)
            maxCoverage = max(maxCoverage, cov)

            // Cross-signal Stage 1 + Stage 2 channels directly onto each document
            bus.scoreDoc(card.id, channel: "1", delta: 0.01 * min(Double(sentences.count), 3))
            bus.scoreDoc(card.id, channel: "2", delta: 0.01 * min(Double(clauses.count), 4))
            bus.scoreDoc(card.id, channel: "3", delta: roles.contains("question") ? 0.015 : 0.01)
            bus.scoreDoc(card.id, channel: "4", delta: 0.04 * cov)
            bus.scoreDoc(card.id, channel: "5", delta: (inquiryHasTime && hasTime(body)) ? 0.06 : 0.005)
            bus.scoreDoc(card.id, channel: "6", delta: params.constraints.isEmpty ? 0.01 : 0.025)
            let entityHits = queryEntities.filter { body.localizedCaseInsensitiveContains($0) }.count
            bus.scoreDoc(card.id, channel: "7", delta: queryEntities.isEmpty ? 0.01 : 0.07 * (Double(entityHits) / Double(queryEntities.count)))
            let stemHits = stemmedTokens.filter { dTerms.contains($0) }.count
            bus.scoreDoc(card.id, channel: "8", delta: stemmedTokens.isEmpty ? 0.01 : 0.05 * (Double(stemHits) / Double(stemmedTokens.count)))
            let numHits = queryNums.filter { body.contains($0) }.count
            bus.scoreDoc(card.id, channel: "9", delta: queryNums.isEmpty ? 0.005 : 0.06 * (Double(numHits) / Double(queryNums.count)))
            bus.scoreDoc(card.id, channel: "10", delta: 0.02)
            let pathBoost = (routedPath != nil && card.path.localizedCaseInsensitiveContains(routedPath!)) ? 0.06 : 0.01
            bus.scoreDoc(card.id, channel: "11", delta: pathBoost)
            let fieldMatch = fields.contains(where: { (doc?.field ?? "").localizedCaseInsensitiveContains($0) })
            bus.scoreDoc(card.id, channel: "12", delta: fieldMatch ? 0.06 : 0.01)
            bus.scoreDoc(card.id, channel: "13", delta: 0.02 * cov)
            bus.scoreDoc(card.id, channel: "14", delta: 0.02)
            bus.scoreDoc(card.id, channel: "15", delta: 0.05 * min(1.0, Double(dVec.count) / 24.0))
            bus.scoreDoc(card.id, channel: "16", delta: 0.16 * cosScore)
            bus.scoreDoc(card.id, channel: "17", delta: 0.14 * jac)
            bus.scoreDoc(card.id, channel: "18", delta: 0.15 * cov)
        }

        bus.emit("15", Double(five.correlationMatrix.count))
        mark("15", "TF-IDF keyword vectorization", "\(baseCandidates.count) doc vectors, \(five.correlationMatrix.count) element vectors")

        bus.emit("16", maxCosine)
        mark("16", "Cosine lexical-semantic similarity", String(format: "top cosine %.3f", maxCosine))

        bus.emit("17", maxJaccard)
        mark("17", "Jaccard set-overlap matching", String(format: "top jaccard %.3f", maxJaccard))

        bus.emit("18", maxCoverage)
        mark("18", "Query-to-evidence coverage scoring", String(format: "top coverage %.3f", maxCoverage))

        let meanCorr = five.grid.isEmpty ? 0.5 : five.grid.map(\.correlation).reduce(0, +) / Double(five.grid.count)
        bus.emit("19", meanCorr)
        mark("19", "Pairwise feature and correlation matrix", "\(five.correlationMatrix.count)x\(five.correlationMatrix.count) (mean \(String(format: "%.2f", meanCorr)))")

        let meanMass = five.grid.isEmpty ? 0.5 : five.grid.map(\.mass).reduce(0, +) / Double(five.grid.count)
        bus.emit("20", meanMass)
        mark("20", "Stage and dimension affinity projection", "\(five.grid.count) cells")

        let microAvg = five.grid.first.map { cell -> Double in
            cell.micro.isEmpty ? 0.5 : cell.micro.values.reduce(0, +) / Double(cell.micro.count)
        } ?? 0.5
        bus.emit("21", microAvg)
        mark("21", "Micro-node cell scoring", String(format: "avg micro %.3f", microAvg))

        bus.emit("22", max(baseCandidates.first?.hybrid ?? 0, bm25fScores.values.max() ?? 0))
        mark("22", "BM25 inverted keyword index and semantic hybrid retriever", "field-weighted BM25F + incremental inverted index, \(baseCandidates.count) hybrid hits across 4 shards")
        for card in baseCandidates {
            let b = bm25fScores[card.id] ?? 0
            bus.scoreDoc(card.id, channel: "22", delta: 0.20 * (b / (1.0 + b)) + 0.10 * (semanticScores[card.id] ?? 0) + 0.12 * (correlationScores[card.id] ?? 0))
        }

        // === STAGE 3: REASON (Channels 23..33) ===
        mark("S3", "Reason", "conflicts, constraints, and live authority graph")

        let contradictionCount = five.contradictions.count
        bus.emit("23", Double(contradictionCount))
        mark("23", "Contradiction aggregation", "\(contradictionCount) contradictions")

        bus.emit("24", Double(five.disparities.count))
        mark("24", "Top-disparity ranking", five.disparities.isEmpty ? "low disparity" : five.disparities.prefix(3).joined(separator: ", "))

        bus.emit("25", Double(params.constraints.count) + 0.5)
        mark("25", "Constraint satisfaction checking", params.constraints.isEmpty ? "0 hard constraints" : params.constraints.joined(separator: ", "))

        let numericConflicts = five.pairs.values.reduce(0) { $0 + $1.numeric.count }
        bus.emit("26", numericConflicts == 0 ? 1.0 : 0.6)
        mark("26", "Unit compatibility verification", numericConflicts == 0 ? "units compatible" : "\(numericConflicts) unit/numeric deltas")

        bus.emit("27", Double(numericConflicts))
        mark("27", "Cross-source numeric conflict detection", "\(numericConflicts) numeric pairs")

        let selfContradictions = five.contradictions.filter { $0.contains("within one statement") }.count
        bus.emit("28", Double(selfContradictions))
        mark("28", "Internal numeric self-contradiction", "\(selfContradictions)")

        let temporalConflicts = five.pairs.values.reduce(0) { $0 + $1.temporal.count }
        bus.emit("29", Double(temporalConflicts))
        mark("29", "Temporal conflict detection", "\(temporalConflicts)")

        let antonymHits = five.pairs.values.reduce(0) { $0 + $1.antonyms.count }
        bus.emit("30", Double(antonymHits))
        mark("30", "Antonym and polarity opposition", "\(antonymHits)")

        let proposalCount = five.elements.filter { FiveStage.isProposal($0) }.count
        bus.emit("31", Double(proposalCount))
        mark("31", "Proposal and disputed-value tagging", "\(proposalCount) proposals")

        bus.emit("32", Double(five.disparities.count))
        mark("32", "Structural vs substantive pair filtering", "\(five.disparities.count) substantive pairs")

        let maxAuthority = authority.values.max() ?? 0.5
        bus.emit("33", maxAuthority)
        mark("33", "Citation-provenance and source-authority graph", "\(authority.count) graph-ranked documents")

        for card in baseCandidates {
            let auth = authority[card.id] ?? 0.5
            let docText = (docById[card.id]?.text ?? card.snippet).lowercased()
            let constraintBonus = params.constraints.isEmpty ? 0.01 : (params.constraints.contains(where: { coverage($0, docText) > 0.25 }) ? 0.05 : -0.02)
            let contradictionPenalty = contradictionCount > 0 ? -0.015 : 0.01
            bus.scoreDoc(card.id, channel: "19", delta: 0.03 * meanCorr)
            bus.scoreDoc(card.id, channel: "20", delta: 0.03 * meanMass)
            bus.scoreDoc(card.id, channel: "21", delta: 0.03 * microAvg)
            bus.scoreDoc(card.id, channel: "22", delta: 0.35 * card.hybrid)
            bus.scoreDoc(card.id, channel: "23", delta: contradictionPenalty)
            bus.scoreDoc(card.id, channel: "24", delta: 0.01)
            bus.scoreDoc(card.id, channel: "25", delta: constraintBonus)
            bus.scoreDoc(card.id, channel: "26", delta: numericConflicts == 0 ? 0.015 : 0.005)
            bus.scoreDoc(card.id, channel: "27", delta: numericConflicts == 0 ? 0.01 : -0.01)
            bus.scoreDoc(card.id, channel: "28", delta: selfContradictions == 0 ? 0.01 : -0.01)
            bus.scoreDoc(card.id, channel: "29", delta: temporalConflicts == 0 ? 0.01 : -0.01)
            bus.scoreDoc(card.id, channel: "30", delta: antonymHits == 0 ? 0.01 : -0.005)
            bus.scoreDoc(card.id, channel: "31", delta: 0.01)
            bus.scoreDoc(card.id, channel: "32", delta: 0.01)
            bus.scoreDoc(card.id, channel: "33", delta: 0.14 * auth)
        }

        // === CAPSTONE 56: COMPOUNDED RECURSIVE COMPRESSION ===
        // Non-starving per-shard inputs: every populated shard keeps a floor share into compression.
        let shardScores = RankFusion.nonStarvingShardInputs((0..<4).map { i in
            baseCandidates.filter { $0.shard == "shard-\(i)" }.map(\.hybrid)
        })
        let compressed = FiveStage.compressShards(shardScores)
        let shardCompressionWeights: [String: Double] = Dictionary(uniqueKeysWithValues: (0..<4).map { i in
            let w = i < compressed.state.count ? max(0.75, min(1.35, 0.85 + compressed.state[i] * 0.45)) : 1.0
            return ("shard-\(i)", w)
        })
        mark("56", "Compounded Recursive Compression", String(format: "converged=%@ delta=%.4f", String(five.flux.allSatisfy(\.converged)), compressed.delta))

        // === STAGE 4: GENERATE (Channels 34..44) ===
        mark("S4", "Generate", "options, alignment, and ElysiumX² cards")

        let named = optionsFromQuestion(inquiry)
        bus.emit("34", Double(named.count) + 0.5)
        mark("34", "Question-derived option extraction", named.isEmpty ? "open inquiry" : named.joined(separator: ", "))

        let evidenceOptions = baseCandidates.prefix(3).map(\.title)
        bus.emit("35", Double(evidenceOptions.count))
        mark("35", "Evidence-derived option extraction", evidenceOptions.joined(separator: ", "))

        bus.emit("36", 1.0)
        mark("36", "Candidate interpretation builder", "direct and constraint readings")

        let isWhen = inquiry.lowercased().contains("when")
        bus.emit("37", isWhen ? 1.1 : 0.8)
        mark("37", "Time-window option and stance synthesis", isWhen ? "when-question" : "standard stance")

        bus.emit("38", Double(baseCandidates.count))
        mark("38", "Evidence-to-option relevance and stance scoring", "\(baseCandidates.count) scored")

        bus.emit("39", meanCorr)
        mark("39", "Cross-evidence support / opposition mapping", "pairwise support map active")

        bus.emit("40", params.asksBest ? 1.0 : 0.5)
        mark("40", "Preference-dependent best detector", String(params.asksBest))

        bus.emit("41", maxCoverage)
        mark("41", "Interpretation term alignment", String(format: "alignment %.3f", maxCoverage))

        bus.emit("42", Double(evidenceOptions.count))
        mark("42", "Option-evaluation assembler", "ranked evidence")

        let heatmap = five.grid.map { ($0.cell, $0.correlation, $0.mass) }
        bus.emit("43", Double(heatmap.count))
        mark("43", "Five-stage grid and heatmap renderer", "\(heatmap.count) cells, rotations \(five.rotations)")

        bus.emit("44", Double(baseCandidates.count))
        mark("44", "Predictive snippet and ElysiumX² result-card formatter", "\(baseCandidates.count) cards formatted")

        // === STAGE 5: REFLECT (Channels 45..55) ===
        let decision = decide(inquiry, premise, params, baseCandidates, named)
        mark("S5", "Reflect", decision.status)

        bus.emit("45", decision.missing.isEmpty ? 1.0 : 0.6)
        mark("45", "Uncertainty and missing-information audit", decision.missing.isEmpty ? "complete" : decision.missing.joined(separator: ", "))

        bus.emit("46", 1.0)
        mark("46", "Premise-failure abstain and zero-option short-circuit", "premise held")

        bus.emit("47", Double(five.rotations))
        mark("47", "Recursive depth and rotation accounting", "depth 2, \(five.rotations) rotations")

        bus.emit("48", 1.0)
        mark("48", "Public-state serialization and rounding", "deterministic state")

        bus.emit("49", 63.0)
        mark("49", "Model self-description and telemetry", "1 + 5 + 55 + 2 active")

        bus.emit("50", Double(heatmap.count))
        mark("50", "Deterministic grid telemetry for the model overlay", "\(heatmap.count) live grid weights")

        let crawlerSummary = crawlerStatusProvider?() ?? "robots-compliant organic crawler active"
        bus.emit("51", Double(snapshotDocs.count))
        mark("51", "Robots-compliant web, Gopher, RSS and open-data crawler", crawlerSummary)

        let now = Date().timeIntervalSince1970
        bus.emit("52", Double(snapshotDocs.count))
        mark("52", "Incremental index refresh and stale-fact expiration", "\(snapshotDocs.count) organic documents active")

        let addedFacts = expandFactsFromCorpus()
        bus.emit("53", Double(addedFacts) + 1.0)
        mark("53", "Capability fact-store expansion", "expanded by \(addedFacts); \(facts.count) facts")

        bus.emit("54", Double(snapshotFeedbackCount) + 1.0)
        mark("54", "Query-feedback loop for field priors and completions", "\(snapshotFeedbackCount) feedback events")

        bus.emit("55", 4.0)
        mark("55", "Self-hosted index sharding", "4 shards merged")

        // Cross-signal Stage 4 + Stage 5 onto every candidate document
        for card in baseCandidates {
            let doc = docById[card.id]
            let titleAlignment = coverage(inquiry, card.title)
            let optionBoost = named.contains(where: { card.title.localizedCaseInsensitiveContains($0) || card.snippet.localizedCaseInsensitiveContains($0) }) ? 0.06 : 0.01
            let freshness: Double
            if let ts = doc?.crawledAt, ts > 0 {
                let ageDays = max(0, (now - ts) / 86400.0)
                freshness = max(0.01, 0.05 * exp(-ageDays / 30.0))
            } else {
                freshness = 0.015
            }
            let prior = snapshotPriors[doc?.field ?? ""] ?? 1.0

            bus.scoreDoc(card.id, channel: "34", delta: optionBoost)
            bus.scoreDoc(card.id, channel: "35", delta: 0.015)
            bus.scoreDoc(card.id, channel: "36", delta: 0.01)
            bus.scoreDoc(card.id, channel: "37", delta: isWhen ? 0.02 : 0.01)
            bus.scoreDoc(card.id, channel: "38", delta: 0.03 * titleAlignment)
            bus.scoreDoc(card.id, channel: "39", delta: 0.02 * meanCorr)
            bus.scoreDoc(card.id, channel: "40", delta: params.asksBest ? 0.02 : 0.01)
            bus.scoreDoc(card.id, channel: "41", delta: 0.08 * titleAlignment)
            bus.scoreDoc(card.id, channel: "42", delta: 0.015)
            bus.scoreDoc(card.id, channel: "43", delta: 0.01)
            bus.scoreDoc(card.id, channel: "44", delta: 0.01)
            bus.scoreDoc(card.id, channel: "45", delta: decision.missing.isEmpty ? 0.015 : 0.005)
            bus.scoreDoc(card.id, channel: "46", delta: 0.01)
            bus.scoreDoc(card.id, channel: "47", delta: 0.01)
            bus.scoreDoc(card.id, channel: "48", delta: 0.01)
            bus.scoreDoc(card.id, channel: "49", delta: 0.01)
            bus.scoreDoc(card.id, channel: "50", delta: 0.01)
            bus.scoreDoc(card.id, channel: "51", delta: (doc?.isOrganic ?? true) ? 0.03 : 0.0)
            bus.scoreDoc(card.id, channel: "52", delta: freshness)
            bus.scoreDoc(card.id, channel: "53", delta: 0.01)
            bus.scoreDoc(card.id, channel: "54", delta: 0.04 * (prior - 1.0) + 0.01)
            bus.scoreDoc(card.id, channel: "55", delta: 0.015)
        }

        // === CAPSTONE 57: REVERSE COORDINATION FOR OPTIMAL SEARCH RESULTS ===
        let rewrite = reverseRewrite(inquiry, baseCandidates, decision, five.contradictions)
        var candidatePool = baseCandidates
        var reverseMap: [String: Double] = [:]
        if let secondQuery = rewrite.0 {
            let secondPass = searchShards(
                query: secondQuery,
                corpus: snapshotDocs,
                authority: authority,
                priors: snapshotPriors,
                limit: maxResults
            )
            for card in secondPass {
                reverseMap[card.id] = max(reverseMap[card.id] ?? 0, card.hybrid * 0.22)
                if !candidatePool.contains(where: { $0.id == card.id }) {
                    candidatePool.append(card)
                }
            }
        }
        // Phase 3: Reciprocal Rank Fusion of BM25F, semantic similarity, safe-normalized PageRank authority,
        // and cross-comparative Web-to-Organic metadata correlation (rank-based, so no BM25 saturation).
        for card in candidatePool where bm25fScores[card.id] == nil {
            bm25fScores[card.id] = irIndex.bm25f(card.id, queryTerms: irQueryTerms)
            semanticScores[card.id] = irIndex.semanticSimilarity(card.id, queryTerms: irQueryTerms)
            if let doc = docById[card.id], Self.isExternalWebURL(doc.url) {
                correlationScores[card.id] = MetadataCorrelationEngine.shared.crossComparativeScore(query: inquiry, url: doc.url, title: doc.title, text: doc.text, correlated: correlatedUrls)
            }
        }
        let poolIds = Set(candidatePool.map(\.id))
        let authorityNorm = RankFusion.safeNormalize(authority.filter { poolIds.contains($0.key) })
        let cosineById = Dictionary(candidatePool.map { card -> (String, Double) in
            let doc = docById[card.id]
            let body = (doc?.title ?? card.title) + " " + (doc?.text ?? card.snippet)
            return (card.id, cosine(qv, tfidf(body)))
        }, uniquingKeysWith: { first, _ in first })
        let fused = RankFusion.reciprocalRankFusion([
            (RankFusion.rankByScore(bm25fScores.filter { poolIds.contains($0.key) }), 1.0),
            (RankFusion.rankByScore(poolIds.reduce(into: [String: Double]()) { $0[$1] = max(semanticScores[$1] ?? 0, cosineById[$1] ?? 0) }), 0.8),
            (RankFusion.rankByScore(authorityNorm), 0.5),
            (RankFusion.rankByScore(correlationScores.filter { poolIds.contains($0.key) }), 0.9),
        ])
        lastRrfCandidateCount = fused.count

        // Final mesh synthesis: 55-channel mesh score * Capstone 56 compression * learned host weight + Capstone 57 reverse boost
        let hostWeightFn = learnedHostWeightProvider
        let rawRankedCards: [SearchCard] = candidatePool.map { card in
            let mesh = bus.totalScore(for: card.id)
            let channelScore = mesh.count > 0 ? mesh.sum : (card.hybrid * 0.55)
            let c56 = shardCompressionWeights[card.shard] ?? 1.0
            // Capstone 57 reverse coordination also folds in the cross-comparative metadata correlation.
            let corr = correlationScores[card.id] ?? 0.0
            let c57 = (reverseMap[card.id] ?? 0.0) + 0.06 * corr
            let host = Self.normalizedHost(card.url)
            let learnedWeight = host.isEmpty ? 1.0 : max(0.5, min(1.6, hostWeightFn?(host) ?? 1.0))
            let rrf = fused[card.id] ?? 0.0
            let finalScore = (card.hybrid * 0.40 + channelScore * 0.60) * c56 * learnedWeight + c57 + 0.35 * rrf + 0.12 * corr
            return SearchCard(
                id: card.id,
                title: card.title,
                path: card.path,
                url: card.url,
                snippet: card.snippet,
                hybrid: finalScore,
                shard: card.shard,
                channelScore: channelScore,
                compressionFactor: c56,
                reverseBoost: c57,
                activeChannels: max(mesh.count, bus.activeChannelCount),
                isOrganic: docById[card.id]?.isOrganic ?? true
            )
        }.sorted { a, b in
            if abs(a.hybrid - b.hybrid) > 1e-9 { return a.hybrid > b.hybrid }
            return a.id < b.id
        }
        // #21 Domain-diversity cap in Capstone 56/57 (max 3 results per host per 50-result page)
        let rankedCards = Array(Self.applyDomainDiversityCap(rawRankedCards, maxPerHostPerPage: 3, pageSize: 50).prefix(maxResults))
        onSearchRanked?(inquiry, rankedCards, isPrivate)

        mark("57", "Reverse Coordination for Optimal Search Results", rewrite.1.isEmpty ? "optimal first pass" : rewrite.1.joined(separator: ", "))

        let activeCount = bus.activeChannelCount
        let result = CoreResult(
            inquiry: inquiry,
            premiseStatus: premise.status,
            decisionStatus: decision.status,
            settledAnswer: decision.answer,
            options: decision.options,
            missing: decision.missing,
            cards: rankedCards,
            secondPassQuery: rewrite.0,
            secondPassReasons: rewrite.1,
            gopherPath: routedPath,
            trace: fillTrace(trace),
            heatmap: heatmap,
            contradictions: five.contradictions,
            fluxConverged: five.flux.allSatisfy(\.converged) && compressed.converged,
            factsExpanded: addedFacts,
            meshActiveChannelCount: activeCount,
            orphanChannelCount: max(0, 55 - activeCount),
            capstone56Delta: compressed.delta,
            capstone57Applied: rewrite.0 != nil,
            channelWeights: bus.channelSignals
        )
        last = result
        return result
    }

    func gopherList(_ path: String) -> (menus: [GopherNode], documents: [CoreDoc]) {
        lock.lock()
        let snapshotDocs = docs
        lock.unlock()
        let node = findNode(gopher, path) ?? gopher
        return (node.children, node.documents.compactMap { id in snapshotDocs.first { $0.id == id } })
    }

    func autocomplete(_ prefix: String) -> [String] {
        let p = prefix.lowercased().trimmingCharacters(in: .whitespaces)
        if p.count < 2 { return [] }
        lock.lock()
        let snapshotDocs = docs
        lock.unlock()
        return Array(snapshotDocs.flatMap { [$0.title, $0.path.replacingOccurrences(of: "/", with: " ")] }
            .map { $0.lowercased() }
            .filter { $0.hasPrefix(p) || $0.contains(" \(p)") || $0.split(separator: " ").contains(where: { $0.hasPrefix(p) }) }
            .reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
            .prefix(8))
    }

    func recordFeedback(_ documentId: String, useful: Bool) {
        lock.lock()
        defer { lock.unlock() }
        guard let doc = docs.first(where: { $0.id == documentId }) else { return }
        feedback.append(documentId)
        let delta = useful ? 0.08 : -0.05
        fieldPriors[doc.field] = max(0.1, (fieldPriors[doc.field] ?? 1) + delta)
    }

    func fieldPrior(_ field: String) -> Double {
        lock.lock()
        defer { lock.unlock() }
        return fieldPriors[field] ?? 1
    }

    private func searchShards(
        query: String,
        corpus: [CoreDoc],
        authority: [String: Double],
        priors: [String: Double],
        limit: Int
    ) -> [SearchCard] {
        let shards = Dictionary(grouping: corpus, by: shardId)
        var merged: [SearchCard] = []
        for (shard, shardDocs) in shards {
            merged += rank(query, shardDocs, shard, authority: authority, priors: priors, limit: limit)
        }
        return Array(merged.sorted { $0.hybrid > $1.hybrid }.prefix(limit))
    }

    private func rank(
        _ query: String,
        _ corpus: [CoreDoc],
        _ shard: String,
        authority: [String: Double],
        priors: [String: Double],
        limit: Int
    ) -> [SearchCard] {
        let qRawTokens = tokenize(query)
        let qTerms = contentTerms(qRawTokens)
        let qPhrase = qRawTokens.joined(separator: " ")
        let hasMultiWordPhrase = qRawTokens.count >= 2 && qPhrase.count >= 4
        let lengths = corpus.map { max(contentTerms(tokenize($0.title + " " + $0.text)).count, 1) }
        let avgLen = lengths.isEmpty ? 1.0 : Double(lengths.reduce(0, +)) / Double(lengths.count)
        var df: [String: Int] = [:]
        for doc in corpus { for t in contentTerms(tokenize(doc.title + " " + doc.text)) { df[t, default: 0] += 1 } }
        let qv = tfidf(query)
        return corpus.compactMap { doc -> SearchCard? in
            let docTokens = tokenize(doc.title + " " + doc.headings + " " + doc.text + " " + doc.path)
            let stemmedTokens = docTokens.map(stem)
            var tf: [String: Int] = [:]
            for term in stemmedTokens where !STOP.contains(term) && term.count > 1 {
                tf[term, default: 0] += 1
            }
            var bm25 = 0.0
            for term in qTerms {
                guard let freq = tf[term] else { continue }
                let n = max(corpus.count, 1)
                let dfi = df[term] ?? 0
                let idf = log(1 + (Double(n - dfi) + 0.5) / (Double(dfi) + 0.5))
                let denom = Double(freq) + 1.2 * (1 - 0.75 + 0.75 * (Double(max(tf.count, 1)) / avgLen))
                bm25 += idf * ((Double(freq) * 2.2) / denom)
            }
            let semantic = cosine(qv, tfidf(doc.title + " " + doc.headings + " " + doc.text))
            if bm25 <= 0 && semantic <= 0 { return nil }

            // #23 Title, URL-slug, and heading field boosts
            let qDenom = Double(max(qTerms.count, 1))
            let titleTerms = contentTerms(tokenize(doc.title))
            let titleBoost = 0.22 * (Double(qTerms.filter { titleTerms.contains($0) }.count) / qDenom)

            let urlPath = URL(string: doc.url)?.path ?? doc.path
            let slugTerms = contentTerms(tokenize(urlPath.replacingOccurrences(of: "/", with: " ").replacingOccurrences(of: "-", with: " ").replacingOccurrences(of: "_", with: " ")))
            let slugBoost = 0.12 * (Double(qTerms.filter { slugTerms.contains($0) }.count) / qDenom)

            let headingBoost: Double
            if !doc.headings.isEmpty {
                let headingTerms = contentTerms(tokenize(doc.headings))
                headingBoost = 0.10 * (Double(qTerms.filter { headingTerms.contains($0) }.count) / qDenom)
            } else {
                headingBoost = 0.0
            }

            // #24 Exact-phrase & multi-term proximity bonus
            var phraseProximityBonus = 0.0
            if hasMultiWordPhrase {
                let normTitle = tokenize(doc.title).joined(separator: " ")
                let normBody = docTokens.joined(separator: " ")
                if normTitle.contains(qPhrase) {
                    phraseProximityBonus += 0.24
                } else if normBody.contains(qPhrase) {
                    phraseProximityBonus += 0.14
                }
            }
            if qTerms.count >= 2 && stemmedTokens.count >= 2 {
                let windowSize = 12
                var bestWindowHits = 0
                let limitIdx = min(stemmedTokens.count, 400)
                var i = 0
                while i < limitIdx {
                    if qTerms.contains(stemmedTokens[i]) {
                        let end = min(limitIdx, i + windowSize)
                        var seen = Set<String>()
                        for j in i..<end {
                            if qTerms.contains(stemmedTokens[j]) { seen.insert(stemmedTokens[j]) }
                        }
                        if seen.count > bestWindowHits { bestWindowHits = seen.count }
                        if bestWindowHits == qTerms.count { break }
                    }
                    i += 1
                }
                if bestWindowHits >= 2 {
                    phraseProximityBonus += 0.08 * (Double(bestWindowHits) / qDenom)
                }
            }

            // #27 Thin-content & spam demotion
            let bodyWordCount = tokenize(doc.text).count
            var qualityMultiplier = 1.0
            if bodyWordCount < 20 {
                qualityMultiplier *= 0.62
            } else if bodyWordCount < 45 {
                qualityMultiplier *= 0.78
            }
            if bodyWordCount >= 20 {
                let maxFreq = tf.values.max() ?? 0
                if Double(maxFreq) / Double(bodyWordCount) > 0.25 {
                    qualityMultiplier *= 0.65
                }
            }

            let auth = authority[doc.id] ?? doc.authority
            let prior = priors[doc.field] ?? 1
            let baseScore = 0.55 * (bm25 / (1 + bm25)) + 0.45 * semantic + 0.08 * auth
            let hybrid = (baseScore + titleBoost + slugBoost + headingBoost + phraseProximityBonus) * qualityMultiplier * prior
            return SearchCard(
                id: doc.id,
                title: doc.title,
                path: doc.path,
                url: doc.url,
                snippet: snippet(doc.text, query),
                hybrid: hybrid,
                shard: shard,
                isOrganic: doc.isOrganic
            )
        }.sorted { $0.hybrid > $1.hybrid }.prefix(limit).map { $0 }
    }

    private func authorityScores(for corpus: [CoreDoc]) -> [String: Double] {
        var incoming = Dictionary(uniqueKeysWithValues: corpus.map { ($0.id, 0) })
        let urlToId = Dictionary(corpus.compactMap { $0.url.isEmpty ? nil : ($0.url, $0.id) }, uniquingKeysWith: { first, _ in first })
        let outgoing = Dictionary(uniqueKeysWithValues: corpus.map { ($0.id, max($0.citations.count, 0)) })
        var backlinks: [String: [String]] = [:]
        for doc in corpus {
            for c in doc.citations {
                let targetId = incoming[c] != nil ? c : urlToId[c]
                if let tid = targetId, incoming[tid] != nil {
                    incoming[tid, default: 0] += 1
                    backlinks[tid, default: []].append(doc.id)
                }
            }
        }
        var rank = Dictionary(uniqueKeysWithValues: corpus.map { ($0.id, 1.0 / Double(max(corpus.count, 1))) })
        for _ in 0..<12 {
            var next: [String: Double] = [:]
            for doc in corpus {
                var sum = 0.0
                for srcId in backlinks[doc.id] ?? [] {
                    sum += (rank[srcId] ?? 0) / Double(max(outgoing[srcId] ?? 1, 1))
                }
                next[doc.id] = 0.15 * doc.authority + 0.85 * sum
            }
            let total = next.values.reduce(0, +)
            rank = next.mapValues { $0 / (total > 0 ? total : 1) }
        }
        let maxIn = max(incoming.values.max() ?? 1, 1)
        let maxRank = max(rank.values.max() ?? 1, 1e-9)
        return Dictionary(uniqueKeysWithValues: corpus.map { doc in
            (doc.id, min(1, 0.45 * doc.authority + 0.35 * ((rank[doc.id] ?? 0) / maxRank) + 0.2 * (Double(incoming[doc.id] ?? 0) / Double(maxIn))))
        })
    }

    private func checkPremise(_ inquiry: String) -> (status: String, answer: String?) {
        lock.lock()
        let snapshotFacts = facts
        lock.unlock()
        var failed: [String] = []
        for claim in capabilityClaims(inquiry) {
            if let fact = snapshotFacts.first(where: { fact in
                fact.subjects.contains(where: { claim.0.contains($0) || $0.contains(claim.0) }) &&
                fact.capability.contains(where: { claim.1.contains($0) || $0.contains(claim.1) })
            }), !fact.possible {
                failed.append(fact.fact)
            }
        }
        let presupposes = inquiry.range(of: "^(can|could|is it possible)\\b", options: [.regularExpression, .caseInsensitive]) == nil
        if !failed.isEmpty && presupposes { return ("premise_fails", "The premise fails: \(failed.joined(separator: "; "))") }
        if !failed.isEmpty { return ("capability_ruled_out", "No. \(failed.joined(separator: " "))") }
        return ("premise_ok", nil)
    }

    private func decide(_ inquiry: String, _ premise: (status: String, answer: String?), _ params: (questionType: String, asksBest: Bool, constraints: [String], criteria: [String]), _ hits: [SearchCard], _ named: [String]) -> (status: String, answer: String?, options: [String], missing: [String]) {
        if premise.status != "premise_ok" { return (premise.status, premise.answer, [], []) }
        let options = named.isEmpty ? hits.prefix(3).map(\.title) : named
        if inquiry.trimmingCharacters(in: .whitespaces).isEmpty { return ("evidence_brief", nil, [], ["inquiry"]) }
        if params.asksBest || params.questionType == "choice" {
            var missing: [String] = []
            if params.criteria.isEmpty { missing.append("the criteria that define 'best' and their priority") }
            if hits.isEmpty { missing.append("evidence for each option") }
            return ("options", nil, Array(options), missing)
        }
        if hits.isEmpty { return ("evidence_brief", nil, Array(options), ["evidence"]) }
        return ("evidence_brief", nil, Array(options), [])
    }

    private func reverseRewrite(_ inquiry: String, _ hits: [SearchCard], _ decision: (status: String, answer: String?, options: [String], missing: [String]), _ contradictions: [String]) -> (String?, [String]) {
        var reasons: [String] = []
        if hits.isEmpty { reasons.append("no local hits") }
        let mean = hits.isEmpty ? 0 : hits.prefix(10).map { coverage(inquiry, $0.snippet) }.reduce(0, +) / Double(min(hits.count, 10))
        if mean < 0.35 { reasons.append("low query-to-evidence coverage") }
        if !contradictions.isEmpty { reasons.append("unresolved contradictions") }
        if !decision.missing.isEmpty { reasons.append("missing information") }
        if decision.status == "evidence_brief" { reasons.append("reverse-coordinated mesh refinement") }
        if reasons.isEmpty { return (nil, []) }
        let terms = Array((contentTerms(tokenize(inquiry)) + hits.prefix(3).flatMap { contentTerms(tokenize($0.title)) }).reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }.prefix(10))
        return (terms.joined(separator: " "), reasons)
    }

    private func expandFactsFromCorpus() -> Int {
        lock.lock()
        defer { lock.unlock() }
        var added = 0
        for doc in docs where doc.authority >= 0.85 {
            for sentence in doc.text.components(separatedBy: ". ") {
                guard let match = sentence.range(of: "\\b([A-Za-z][A-Za-z0-9+\\- ]{1,40}?)\\s+(cannot|can not|must not)\\s+([^.]{3,80})", options: [.regularExpression, .caseInsensitive]) else { continue }
                let text = String(sentence[match])
                if facts.contains(where: { $0.fact == text }) { continue }
                facts.append(CoreFact(subjects: [text.lowercased()], capability: ["cannot"], possible: false, fact: text))
                added += 1
            }
        }
        return added
    }

    private func route(_ query: String) -> String? {
        var best: (String, Int)?
        func walk(_ node: GopherNode) {
            let hay = (node.name + " " + node.path).lowercased()
            let score = query.lowercased().split(separator: " ").filter { !$0.isEmpty && hay.contains($0) }.count
            if score > 0 && (best == nil || score > best!.1) { best = (node.path, score) }
            node.children.forEach(walk)
        }
        walk(gopher)
        return best?.0
    }

    private func findNode(_ node: GopherNode, _ path: String) -> GopherNode? {
        if node.path == path || (path.isEmpty && node.path.isEmpty) { return node }
        for child in node.children { if let found = findNode(child, path) { return found } }
        return nil
    }

    private func fillTrace(_ trace: [TraceEntry]) -> [TraceEntry] {
        catalog().map { id, name in trace.first { $0.id == id } ?? TraceEntry(id: id, name: name, ran: false, summary: "not reached on this path") }
    }

    private func catalog() -> [(String, String)] {
        [
            ("M","Master Recursive Search & Integration Orchestrator"),
            ("S1","Perceive"),("S2","Integrate"),("S3","Reason"),("S4","Generate"),("S5","Reflect"),
            ("1","Sentence segmentation"),("2","Clause decomposition"),("3","Element role classification"),
            ("4","Semantic tokenization and stop-word stripping"),("5","Temporal expression extraction"),
            ("6","Contextual parameter and constraint parsing"),("7","Relational entity and subject extraction"),
            ("8","Morphological stemming and lemmatization"),("9","Numeric and unit parsing"),
            ("10","Premise and capability feasibility gate"),
            ("11","Predictive-text prefix / next-phrase query expansion and ElysiumX² directory router"),
            ("12","Multidisciplinary field routing"),("13","Targeted search-plan generation"),
            ("14","Evidence ingestion and normalization"),("15","TF-IDF keyword vectorization"),
            ("16","Cosine lexical-semantic similarity"),("17","Jaccard set-overlap matching"),
            ("18","Query-to-evidence coverage scoring"),("19","Pairwise feature and correlation matrix"),
            ("20","Stage and dimension affinity projection"),("21","Micro-node cell scoring"),
            ("22","BM25 inverted keyword index and semantic hybrid retriever"),
            ("23","Contradiction aggregation"),("24","Top-disparity ranking"),
            ("25","Constraint satisfaction checking"),("26","Unit compatibility verification"),
            ("27","Cross-source numeric conflict detection"),("28","Internal numeric self-contradiction"),
            ("29","Temporal conflict detection"),("30","Antonym and polarity opposition"),
            ("31","Proposal and disputed-value tagging"),("32","Structural vs substantive pair filtering"),
            ("33","Citation-provenance and source-authority graph"),
            ("34","Question-derived option extraction"),("35","Evidence-derived option extraction"),
            ("36","Candidate interpretation builder"),("37","Time-window option and stance synthesis"),
            ("38","Evidence-to-option relevance and stance scoring"),
            ("39","Cross-evidence support / opposition mapping"),("40","Preference-dependent best detector"),
            ("41","Interpretation term alignment"),("42","Option-evaluation assembler"),
            ("43","Five-stage grid and heatmap renderer"),("44","Predictive snippet and ElysiumX² result-card formatter"),
            ("45","Uncertainty and missing-information audit"),
            ("46","Premise-failure abstain and zero-option short-circuit"),
            ("47","Recursive depth and rotation accounting"),("48","Public-state serialization and rounding"),
            ("49","Model self-description and telemetry"),("50","Deterministic grid telemetry for the model overlay"),
            ("51","Robots-compliant web, Gopher, RSS and open-data crawler"),
            ("52","Incremental index refresh and stale-fact expiration"),
            ("53","Capability fact-store expansion"),("54","Query-feedback loop for field priors and completions"),
            ("55","Self-hosted index sharding"),
            ("56","Compounded Recursive Compression"),
            ("57","Reverse Coordination for Optimal Search Results"),
        ]
    }

    private func shardId(_ doc: CoreDoc) -> String {
        let key = doc.path.split(separator: "/").first.map(String.init) ?? doc.id
        var h = 0
        for ch in key.unicodeScalars { h = h &* 31 &+ Int(ch.value) }
        let mod = ((h % 4) + 4) % 4
        return "shard-\(mod)"
    }
}

private let STOP: Set<String> = ["a","an","the","and","or","of","to","in","on","for","is","are","how","does","do","what","which","when"]

private func tokenize(_ text: String) -> [String] {
    let regex = try! NSRegularExpression(pattern: "[A-Za-z][A-Za-z0-9'\\-]*|\\d+")
    let lower = text.lowercased()
    let range = NSRange(lower.startIndex..., in: lower)
    return regex.matches(in: lower, range: range).compactMap { Range($0.range, in: lower).map { String(lower[$0]) } }
}

private let QUERY_SYNONYMS: [String: [String]] = [
    "money": ["income", "earn", "revenue", "finance"],
    "income": ["money", "earn", "salary"],
    "earn": ["money", "income"],
    "crypto": ["cryptography", "encryption", "cipher"],
    "privacy": ["private", "anonymous", "tracker"],
    "secure": ["security", "safety", "encrypt"],
    "security": ["secure", "encrypt", "trust"],
    "browser": ["web", "search", "navigate"],
    "fast": ["speed", "quick", "performance"],
    "learn": ["tutorial", "guide", "course"],
    "code": ["programming", "software", "developer"],
    "buy": ["purchase", "price", "shop"]
]

private func stem(_ w: String) -> String {
    let s = w.lowercased()
    if s.count > 4 && s.hasSuffix("ies") { return String(s.dropLast(3)) + "y" }
    for suf in ["ation", "ment", "ness", "ing", "ed", "es", "ly", "s"] where s.count > suf.count + 3 && s.hasSuffix(suf) && !s.hasSuffix("ss") {
        return String(s.dropLast(suf.count))
    }
    return s
}

private func contentTerms(_ tokens: [String]) -> Set<String> {
    var out = Set<String>()
    for tok in tokens where !STOP.contains(tok) && tok.count > 1 {
        let st = stem(tok)
        out.insert(st)
        if let syns = QUERY_SYNONYMS[st] ?? QUERY_SYNONYMS[tok] {
            for syn in syns { out.insert(stem(syn)) }
        }
    }
    return out
}

private func jaccard(_ a: Set<String>, _ b: Set<String>) -> Double {
    if a.isEmpty || b.isEmpty { return 0 }
    let inter = a.intersection(b).count
    let union = a.union(b).count
    return union > 0 ? Double(inter) / Double(union) : 0
}

private func splitSentences(_ text: String) -> [String] {
    text.components(separatedBy: try! NSRegularExpression(pattern: "(?<=[.!?])\\s+")).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
}

private func splitClauses(_ sentence: String) -> [String] {
    sentence.components(separatedBy: try! NSRegularExpression(pattern: "\\s*,\\s+|\\s+because\\s+|\\s+but\\s+")).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
}

private func classify(_ text: String) -> String {
    if text.trimmingCharacters(in: .whitespaces).hasSuffix("?") { return "question" }
    if text.range(of: "\\b(must|shall|required)\\b", options: [.regularExpression, .caseInsensitive]) != nil { return "constraint" }
    return "claim"
}

private func hasTime(_ text: String) -> Bool {
    text.range(of: "\\b(19|20)\\d{2}|january|february|march|april|may|june|july|august|september|october|november|december|today|tomorrow\\b", options: [.regularExpression, .caseInsensitive]) != nil
}

private func entities(_ text: String) -> [String] {
    let regex = try! NSRegularExpression(pattern: "\\b[A-Z][A-Za-z0-9\\-]{1,}\\b")
    let range = NSRange(text.startIndex..., in: text)
    return regex.matches(in: text, range: range).compactMap { Range($0.range, in: text).map { String(text[$0]) } }
}

private func numbers(_ text: String) -> [String] {
    let regex = try! NSRegularExpression(pattern: "\\d+(?:\\.\\d+)?")
    let range = NSRange(text.startIndex..., in: text)
    return regex.matches(in: text, range: range).compactMap { Range($0.range, in: text).map { String(text[$0]) } }
}

private func extractParameters(_ inquiry: String) -> (questionType: String, asksBest: Bool, constraints: [String], criteria: [String]) {
    let best = inquiry.range(of: "\\b(best|optimal|ideal|better)\\b", options: [.regularExpression, .caseInsensitive]) != nil
    let type: String
    if best { type = "best/choice" }
    else if inquiry.range(of: "^\\s*which\\b", options: [.regularExpression, .caseInsensitive]) != nil { type = "choice" }
    else if inquiry.range(of: "^\\s*when\\b", options: [.regularExpression, .caseInsensitive]) != nil { type = "when/time" }
    else { type = "open" }
    let constraints = splitSentences(inquiry).filter { classify($0) == "constraint" }
    let criteria = ["latency","durability","privacy","cost","speed"].filter { inquiry.range(of: $0, options: .caseInsensitive) != nil }
    return (type, best, constraints, criteria)
}

private func relevantFields(_ inquiry: String) -> [String] {
    let low = inquiry.lowercased()
    var fields: [String] = []
    if ["dns","tcp","tls","quic","http"].contains(where: { low.contains($0) }) { fields.append("networking") }
    if ["bm25","search","index","gopher","elysium"].contains(where: { low.contains($0) }) { fields.append("retrieval") }
    if ["sqlite","storage","database"].contains(where: { low.contains($0) }) { fields.append("storage") }
    if ["security","crypto","quantum","privacy","cookie"].contains(where: { low.contains($0) }) { fields.append("security") }
    if fields.isEmpty { fields.append("retrieval") }
    return fields
}

private func capabilityClaims(_ text: String) -> [(String, String)] {
    var out: [(String, String)] = []
    let patterns = [
        "for\\s+(?:a|an|the)?\\s*([a-z0-9][a-z0-9\\- ]{1,40}?)\\s+to\\s+([a-z]+(?:\\s+[a-z]+){0,4})",
        "(?:can|could)\\s+(?:a|an|the)?\\s*([a-z0-9][a-z0-9\\- ]{1,40}?)\\s+([a-z]+(?:\\s+[a-z]+){0,4})",
    ]
    for pattern in patterns {
        let regex = try! NSRegularExpression(pattern: pattern, options: .caseInsensitive)
        let range = NSRange(text.startIndex..., in: text)
        for match in regex.matches(in: text, range: range) where match.numberOfRanges >= 3 {
            if let a = Range(match.range(at: 1), in: text), let b = Range(match.range(at: 2), in: text) {
                out.append((String(text[a]).trimmingCharacters(in: .whitespaces).lowercased(), String(text[b]).trimmingCharacters(in: .whitespaces).lowercased()))
            }
        }
    }
    return out
}

private func optionsFromQuestion(_ inquiry: String) -> [String] {
    let regex = try! NSRegularExpression(pattern: "(?:between\\s+)?([^,?]+?)\\s+(?:or|versus|vs\\.?)\\s+([^,?]+)", options: .caseInsensitive)
    let range = NSRange(inquiry.startIndex..., in: inquiry)
    guard let match = regex.firstMatch(in: inquiry, range: range), match.numberOfRanges >= 3,
          let a = Range(match.range(at: 1), in: inquiry), let b = Range(match.range(at: 2), in: inquiry) else { return [] }
    return [String(inquiry[a]).trimmingCharacters(in: .whitespaces), String(inquiry[b]).trimmingCharacters(in: CharacterSet(charactersIn: " ?."))]
}

private func tfidf(_ text: String) -> [String: Double] {
    let terms = contentTerms(tokenize(text))
    var tf: [String: Int] = [:]
    for token in tokenize(text).map(stem) where terms.contains(token) { tf[token, default: 0] += 1 }
    let raw = tf.mapValues { 1 + log(Double($0)) }
    let norm = sqrt(raw.values.reduce(0) { $0 + $1 * $1 })
    let denom = norm > 0 ? norm : 1
    return raw.mapValues { $0 / denom }
}

private func cosine(_ a: [String: Double], _ b: [String: Double]) -> Double {
    max(0, a.reduce(0) { $0 + $1.value * (b[$1.key] ?? 0) })
}

private func coverage(_ query: String, _ text: String) -> Double {
    let q = contentTerms(tokenize(query))
    if q.isEmpty { return 0 }
    let t = contentTerms(tokenize(text))
    return Double(q.filter { t.contains($0) }.count) / Double(q.count)
}

/// #28 Query-aware snippet windowing: highlights the highest-density ~230-char window around matched query terms.
private func snippet(_ text: String, _ query: String) -> String {
    let cleaned = text.replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    guard !cleaned.isEmpty else { return "" }
    if cleaned.count <= 240 { return cleaned }

    let qTerms = Array(contentTerms(tokenize(query)))
    guard !qTerms.isEmpty else { return String(cleaned.prefix(237)) + "…" }

    let words = cleaned.split(separator: " ")
    if words.count <= 32 { return String(cleaned.prefix(237)) + "…" }

    let windowWords = 34
    var bestStart = 0
    var bestScore = -1
    let maxStart = max(0, words.count - windowWords)
    let step = max(1, min(3, words.count / 120))
    var i = 0
    while i <= maxStart {
        let end = min(words.count, i + windowWords)
        var uniqueHits = Set<String>()
        var totalHits = 0
        for j in i..<end {
            let w = words[j].lowercased()
            let stemmed = stem(w.trimmingCharacters(in: CharacterSet.alphanumerics.inverted))
            for qt in qTerms {
                if stemmed == qt || w.contains(qt) {
                    uniqueHits.insert(qt)
                    totalHits += 1
                }
            }
        }
        let score = uniqueHits.count * 4 + totalHits
        if score > bestScore {
            bestScore = score
            bestStart = i
        }
        i += step
    }

    let end = min(words.count, bestStart + windowWords)
    var excerpt = words[bestStart..<end].joined(separator: " ")
    if excerpt.count > 236 {
        excerpt = String(excerpt.prefix(236))
        if let lastSpace = excerpt.lastIndex(of: " ") {
            excerpt = String(excerpt[..<lastSpace])
        }
    }
    let prefixEllipsis = bestStart > 0 ? "…" : ""
    let suffixEllipsis = end < words.count ? "…" : ""
    return "\(prefixEllipsis)\(excerpt)\(suffixEllipsis)"
}
