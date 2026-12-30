import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Wave 2 ordinary-site cookie jar (iOS).
///
/// Ordinary (non PQC-wrapped) sites are loaded through the elysiumhttp(s) scheme handler, whose responses
/// are built by the browser, so WebKit's own cookie store cannot be relied on for Set-Cookie. This jar keeps
/// ordinary cookies with their real attributes:
///  - Domain (domain cookies are sent to the domain and its subdomains; host-only cookies only to that host),
///  - Path (sent only to matching paths), Secure (only over https), Expires / Max-Age (expiry and deletion),
///  - Expires dates containing commas are parsed correctly (multiple Set-Cookie headers folded into one value),
///  - persistent cookies (with Expires/Max-Age) survive app restarts; session cookies stay in memory,
///  - cookies set by page script (document.cookie) are merged in, so script-set session cookies are sent too.
/// PQC-wrapped origins never use this jar (their cookies stay sealed in the Tier-2 vault).
enum OrdinaryCookieJar {
    struct Entry: Codable, Equatable {
        var name: String
        var value: String
        /// Lowercased domain without a leading dot.
        var domain: String
        var hostOnly: Bool
        var path: String
        /// Epoch seconds; nil = session cookie.
        var expiresAt: Double?
        var secure: Bool
        var httpOnly: Bool
        var createdAt: Double
    }

    private static let lock = NSLock()
    private static var entries: [Entry] = []
    private static var loaded = false
    private static var storageOverride: URL?
    private static var persistenceEnabled = true

    static var storageURL: URL? {
        if let storageOverride { return storageOverride }
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { return nil }
        return base.appendingPathComponent("ElysiumX2", isDirectory: true).appendingPathComponent("ordinary-cookies.json")
    }

    /// Test hook: point persistence at a file (nil restores the default) and reset the in-memory jar.
    static func configureForTests(storage: URL?, persistence: Bool = true) {
        lock.lock(); defer { lock.unlock() }
        storageOverride = storage
        persistenceEnabled = persistence
        entries = []
        loaded = false
    }

    /// Simulates an app restart: drops in-memory state so the next access reloads persistent cookies from disk.
    static func simulateRestartForTests() {
        lock.lock(); defer { lock.unlock() }
        entries = []
        loaded = false
    }

    static func clearAll() {
        lock.lock()
        entries = []
        loaded = true
        let url = storageURL
        lock.unlock()
        if let url { try? FileManager.default.removeItem(at: url) }
    }

    private static func loadLocked() {
        guard !loaded else { return }
        loaded = true
        guard persistenceEnabled, let url = storageURL, let data = try? Data(contentsOf: url),
              let saved = try? JSONDecoder().decode([Entry].self, from: data) else { return }
        let now = Date().timeIntervalSince1970
        entries = saved.filter { $0.expiresAt == nil ? false : $0.expiresAt! > now }
    }

    private static func persistLocked() {
        guard persistenceEnabled, let url = storageURL else { return }
        let now = Date().timeIntervalSince1970
        let persistent = entries.filter { $0.expiresAt != nil && $0.expiresAt! > now }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(persistent) {
            try? data.write(to: url, options: .atomic)
        }
    }

    // MARK: - Set-Cookie parsing

    /// Splits a folded Set-Cookie header value into individual cookies. A comma starts a new cookie only when
    /// followed by "name=" before the next ";" — commas inside Expires dates ("Wed, 21 Oct ...") are kept.
    static func splitSetCookie(_ raw: String) -> [String] {
        let chars = Array(raw)
        var out: [String] = []
        var current = ""
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if c == "," {
                var j = i + 1
                while j < chars.count && chars[j] == " " { j += 1 }
                var k = j
                var sawEquals = false
                while k < chars.count && chars[k] != ";" && chars[k] != "," {
                    if chars[k] == "=" { sawEquals = true; break }
                    k += 1
                }
                let token = String(chars[j..<min(k, chars.count)]).trimmingCharacters(in: .whitespaces)
                let looksLikeName = sawEquals && !token.isEmpty && !token.contains(" ")
                if looksLikeName {
                    if !current.trimmingCharacters(in: .whitespaces).isEmpty { out.append(current.trimmingCharacters(in: .whitespaces)) }
                    current = ""
                    i += 1
                    continue
                }
            }
            current.append(c)
            i += 1
        }
        if !current.trimmingCharacters(in: .whitespaces).isEmpty { out.append(current.trimmingCharacters(in: .whitespaces)) }
        return out
    }

    private static let httpDateFormats = [
        "EEE, dd MMM yyyy HH:mm:ss zzz",
        "EEEE, dd-MMM-yy HH:mm:ss zzz",
        "EEE MMM d HH:mm:ss yyyy",
        "EEE, dd-MMM-yyyy HH:mm:ss zzz",
        "dd MMM yyyy HH:mm:ss zzz",
    ]

    static func parseHttpDate(_ text: String) -> Double? {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        for format in httpDateFormats {
            let f = DateFormatter()
            f.locale = Locale(identifier: "en_US_POSIX")
            f.timeZone = TimeZone(secondsFromGMT: 0)
            f.dateFormat = format
            if let d = f.date(from: trimmed) { return d.timeIntervalSince1970 }
        }
        return nil
    }

    static func defaultPath(for url: URL) -> String {
        let path = url.path
        guard path.hasPrefix("/"), let last = path.lastIndex(of: "/"), last != path.startIndex else { return "/" }
        return String(path[..<last])
    }

    private static func isIpLiteral(_ host: String) -> Bool {
        if host.contains(":") { return true }
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { !$0.isEmpty && $0.allSatisfy { $0.isNumber } }
    }

    /// Domain-match (RFC 6265 5.1.3): host equals the domain or is a subdomain of it.
    static func domainMatches(host: String, domain: String) -> Bool {
        if host == domain { return true }
        if isIpLiteral(host) { return false }
        return host.hasSuffix("." + domain)
    }

    static func pathMatches(requestPath: String, cookiePath: String) -> Bool {
        let rp = requestPath.isEmpty ? "/" : requestPath
        if rp == cookiePath { return true }
        guard rp.hasPrefix(cookiePath) else { return false }
        if cookiePath.hasSuffix("/") { return true }
        let next = rp[rp.index(rp.startIndex, offsetBy: cookiePath.count)]
        return next == "/"
    }

    struct Parsed {
        var name: String
        var value: String
        var domain: String?
        var path: String?
        var expiresAt: Double?
        var delete: Bool
        var secure: Bool
        var httpOnly: Bool
    }

    static func parse(_ setCookie: String, now: Double = Date().timeIntervalSince1970) -> Parsed? {
        let pieces = setCookie.split(separator: ";", omittingEmptySubsequences: false).map { String($0).trimmingCharacters(in: .whitespaces) }
        guard let first = pieces.first, let eq = first.firstIndex(of: "=") else { return nil }
        let name = String(first[..<eq]).trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return nil }
        var value = String(first[first.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
        if value.count >= 2 && value.hasPrefix("\"") && value.hasSuffix("\"") { value = String(value.dropFirst().dropLast()) }
        var parsed = Parsed(name: name, value: value, domain: nil, path: nil, expiresAt: nil, delete: false, secure: false, httpOnly: false)
        var maxAge: Double?
        var expires: Double?
        for attr in pieces.dropFirst() {
            let parts = attr.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let key = String(parts[0]).trimmingCharacters(in: .whitespaces).lowercased()
            let val = parts.count > 1 ? String(parts[1]).trimmingCharacters(in: .whitespaces) : ""
            switch key {
            case "domain":
                var d = val.lowercased()
                while d.hasPrefix(".") { d.removeFirst() }
                if !d.isEmpty { parsed.domain = d }
            case "path":
                if val.hasPrefix("/") { parsed.path = val }
            case "max-age":
                if let n = Double(val) { maxAge = n }
            case "expires":
                expires = parseHttpDate(val)
            case "secure":
                parsed.secure = true
            case "httponly":
                parsed.httpOnly = true
            default:
                break
            }
        }
        if let maxAge {
            if maxAge <= 0 { parsed.delete = true } else { parsed.expiresAt = now + maxAge }
        } else if let expires {
            if expires <= now { parsed.delete = true } else { parsed.expiresAt = expires }
        }
        return parsed
    }

    private static func storeLocked(_ parsed: Parsed, url: URL, fromScript: Bool) {
        guard let host = url.host?.lowercased() else { return }
        var domain = host
        var hostOnly = true
        if let d = parsed.domain {
            // Ignore a Domain attribute that does not domain-match the response host.
            guard domainMatches(host: host, domain: d) else { return }
            domain = d
            hostOnly = false
        }
        let path = parsed.path ?? defaultPath(for: url)
        entries.removeAll { $0.name == parsed.name && $0.domain == domain && $0.path == path }
        if parsed.delete || parsed.value.isEmpty && parsed.delete { return }
        if fromScript && parsed.httpOnly { return }
        entries.append(Entry(name: parsed.name, value: parsed.value, domain: domain, hostOnly: hostOnly, path: path,
                             expiresAt: parsed.expiresAt, secure: parsed.secure, httpOnly: parsed.httpOnly,
                             createdAt: Date().timeIntervalSince1970))
    }

    /// Records every Set-Cookie of an ordinary-site response.
    static func store(response: HTTPURLResponse, url: URL) {
        var raws: [String] = []
        if let all = response.allHeaderFields as? [String: Any] {
            for (k, v) in all where k.lowercased() == "set-cookie" {
                raws.append(contentsOf: splitSetCookie(String(describing: v)))
            }
        } else {
            for (k, v) in response.allHeaderFields where String(describing: k).lowercased() == "set-cookie" {
                raws.append(contentsOf: splitSetCookie(String(describing: v)))
            }
        }
        store(setCookies: raws, url: url)
    }

    static func store(setCookies: [String], url: URL) {
        guard !setCookies.isEmpty, url.host != nil else { return }
        let now = Date().timeIntervalSince1970
        lock.lock(); defer { lock.unlock() }
        loadLocked()
        for raw in setCookies {
            if let p = parse(raw, now: now) { storeLocked(p, url: url, fromScript: false) }
        }
        persistLocked()
    }

    /// Records a cookie written by page script through document.cookie.
    static func storeScriptCookie(_ raw: String, pageURL: URL) {
        lock.lock(); defer { lock.unlock() }
        loadLocked()
        guard let p = parse(raw) else { return }
        // Script cannot set HttpOnly cookies.
        var q = p
        q.httpOnly = false
        if p.secure && pageURL.scheme?.lowercased() != "https" { return }
        storeLocked(q, url: pageURL, fromScript: true)
        persistLocked()
    }

    private static func matchingLocked(url: URL, includeHttpOnly: Bool) -> [Entry] {
        guard let host = url.host?.lowercased() else { return [] }
        let now = Date().timeIntervalSince1970
        let https = url.scheme?.lowercased() == "https"
        let path = url.path
        return entries.filter { e in
            if let exp = e.expiresAt, exp <= now { return false }
            if e.secure && !https { return false }
            if !includeHttpOnly && e.httpOnly { return false }
            if e.hostOnly ? host != e.domain : !domainMatches(host: host, domain: e.domain) { return false }
            return pathMatches(requestPath: path, cookiePath: e.path)
        }.sorted { a, b in
            if a.path.count != b.path.count { return a.path.count > b.path.count }
            return a.createdAt < b.createdAt
        }
    }

    /// Cookie header for a request to url (nil when no cookie applies).
    static func cookieHeader(for url: URL) -> String? {
        lock.lock(); defer { lock.unlock() }
        loadLocked()
        let matched = matchingLocked(url: url, includeHttpOnly: true)
        guard !matched.isEmpty else { return nil }
        var seen = Set<String>()
        var parts: [String] = []
        for e in matched where !seen.contains(e.name) {
            seen.insert(e.name)
            parts.append("\(e.name)=\(e.value)")
        }
        return parts.joined(separator: "; ")
    }

    /// Merges the jar's cookies for url with a Cookie header WebKit attached (script-visible cookies), jar values
    /// winning for the same name, so neither source drops the other's cookies.
    static func mergedCookieHeader(for url: URL, incoming: String?) -> String? {
        var pairs: [(String, String)] = []
        var index: [String: Int] = [:]
        if let jar = cookieHeader(for: url) {
            for piece in jar.components(separatedBy: "; ") {
                guard let eq = piece.firstIndex(of: "=") else { continue }
                let n = String(piece[..<eq])
                index[n] = pairs.count
                pairs.append((n, String(piece[piece.index(after: eq)...])))
            }
        }
        if let incoming {
            for piece in incoming.components(separatedBy: ";") {
                let p = piece.trimmingCharacters(in: .whitespaces)
                guard let eq = p.firstIndex(of: "=") else { continue }
                let n = String(p[..<eq])
                if index[n] == nil {
                    index[n] = pairs.count
                    pairs.append((n, String(p[p.index(after: eq)...])))
                }
            }
        }
        return pairs.isEmpty ? nil : pairs.map { "\($0.0)=\($0.1)" }.joined(separator: "; ")
    }

    /// Snapshot of stored entries (tests / diagnostics; names only are not secret in tests).
    static func snapshotForTests() -> [Entry] {
        lock.lock(); defer { lock.unlock() }
        loadLocked()
        return entries
    }
}
