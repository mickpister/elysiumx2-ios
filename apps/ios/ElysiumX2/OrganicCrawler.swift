import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Network)
import Network
#endif
#if canImport(Compression)
import Compression
#endif
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - RFC 1952 GZIP Codec (Apple Compression on iOS + libz.so.1 / pure-Swift fallback on Linux)

enum GzipCodec {
    private static let crc32Table: [UInt32] = {
        (0..<256).map { i -> UInt32 in
            var c = UInt32(i)
            for _ in 0..<8 {
                c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1)
            }
            return c
        }
    }()

    static func crc32(_ data: Data) -> UInt32 {
        var c: UInt32 = 0xFFFFFFFF
        for byte in data {
            let idx = Int((c ^ UInt32(byte)) & 0xFF)
            c = crc32Table[idx] ^ (c >> 8)
        }
        return c ^ 0xFFFFFFFF
    }

    private static func wrapDeflateAsGzip(rawDeflate: Data, original: Data) -> Data {
        var out = Data([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03])
        out.append(rawDeflate)
        var crc = crc32(original).littleEndian
        var isize = UInt32(truncatingIfNeeded: original.count).littleEndian
        withUnsafeBytes(of: &crc) { out.append(contentsOf: $0) }
        withUnsafeBytes(of: &isize) { out.append(contentsOf: $0) }
        return out
    }

    private static func wrapStoredGzip(_ input: Data) -> Data {
        // Valid RFC 1952 GZIP using uncompressed DEFLATE stored blocks (fallback only)
        var raw = Data()
        var offset = 0
        let total = input.count
        if total == 0 {
            raw.append(contentsOf: [0x01, 0x00, 0x00, 0xFF, 0xFF])
        } else {
            while offset < total {
                let len = min(65535, total - offset)
                let isFinal: UInt8 = (offset + len >= total) ? 0x01 : 0x00
                raw.append(isFinal)
                let ulen = UInt16(len)
                let nlen = ~ulen
                raw.append(UInt8(ulen & 0xFF))
                raw.append(UInt8((ulen >> 8) & 0xFF))
                raw.append(UInt8(nlen & 0xFF))
                raw.append(UInt8((nlen >> 8) & 0xFF))
                raw.append(input[offset..<(offset + len)])
                offset += len
            }
        }
        return wrapDeflateAsGzip(rawDeflate: raw, original: input)
    }

    static func compress(_ input: Data) -> Data {
        #if canImport(Compression)
        if !input.isEmpty {
            let cap = max(input.count + 64, 128)
            var dst = [UInt8](repeating: 0, count: cap)
            let written: Int = input.withUnsafeBytes { srcBuf in
                guard let base = srcBuf.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                return compression_encode_buffer(&dst, cap, base, input.count, nil, COMPRESSION_ZLIB)
            }
            if written > 0 {
                return wrapDeflateAsGzip(rawDeflate: Data(dst.prefix(written)), original: input)
            }
        }
        return wrapStoredGzip(input)
        #elseif canImport(Glibc)
        if let deflate = linuxZlibRawDeflate(input) {
            return wrapDeflateAsGzip(rawDeflate: deflate, original: input)
        }
        return wrapStoredGzip(input)
        #else
        return wrapStoredGzip(input)
        #endif
    }

    static func decompress(_ data: Data) -> Data? {
        guard data.count >= 18, data[0] == 0x1f, data[1] == 0x8b, data[2] == 0x08 else { return nil }
        let flg = data[3]
        var idx = 10
        if (flg & 0x04) != 0 { // FEXTRA
            guard idx + 2 <= data.count - 8 else { return nil }
            let xlen = Int(data[idx]) | (Int(data[idx + 1]) << 8)
            idx += 2 + xlen
        }
        if (flg & 0x08) != 0 { // FNAME
            while idx < data.count - 8 && data[idx] != 0 { idx += 1 }
            idx += 1
        }
        if (flg & 0x10) != 0 { // FCOMMENT
            while idx < data.count - 8 && data[idx] != 0 { idx += 1 }
            idx += 1
        }
        if (flg & 0x02) != 0 { // FHCRC
            idx += 2
        }
        guard idx < data.count - 8 else { return nil }

        let expectedCrc = UInt32(data[data.count - 8])
            | (UInt32(data[data.count - 7]) << 8)
            | (UInt32(data[data.count - 6]) << 16)
            | (UInt32(data[data.count - 5]) << 24)
        let expectedSize = Int(
            UInt32(data[data.count - 4])
            | (UInt32(data[data.count - 3]) << 8)
            | (UInt32(data[data.count - 2]) << 16)
            | (UInt32(data[data.count - 1]) << 24)
        )
        let rawDeflate = data[idx..<(data.count - 8)]

        #if canImport(Compression)
        if expectedSize == 0 && rawDeflate.count <= 5 { return Data() }
        var dstCap = min(33_554_432, max(expectedSize + 64, rawDeflate.count * 6, 4096))
        for _ in 0..<4 {
            var dst = [UInt8](repeating: 0, count: dstCap)
            let written: Int = rawDeflate.withUnsafeBytes { srcBuf in
                guard let base = srcBuf.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                return compression_decode_buffer(&dst, dstCap, base, rawDeflate.count, nil, COMPRESSION_ZLIB)
            }
            if written > 0 && written < dstCap {
                let result = Data(dst.prefix(written))
                if crc32(result) == expectedCrc { return result }
            }
            dstCap = min(33_554_432, dstCap * 4)
        }
        return decodeStoredBlocks(Data(rawDeflate), expectedCrc: expectedCrc)
        #elseif canImport(Glibc)
        if let res = linuxGunzipViaLibz(data), crc32(res) == expectedCrc {
            return res
        }
        return decodeStoredBlocks(Data(rawDeflate), expectedCrc: expectedCrc)
        #else
        return decodeStoredBlocks(Data(rawDeflate), expectedCrc: expectedCrc)
        #endif
    }

    private static func decodeStoredBlocks(_ raw: Data, expectedCrc: UInt32) -> Data? {
        var out = Data()
        var pos = 0
        while pos < raw.count {
            let header = raw[pos]
            let isFinal = (header & 0x01) != 0
            let btype = (header >> 1) & 0x03
            guard btype == 0, pos + 5 <= raw.count else { return nil }
            let len = Int(raw[pos + 1]) | (Int(raw[pos + 2]) << 8)
            pos += 5
            guard pos + len <= raw.count else { return nil }
            out.append(raw[pos..<(pos + len)])
            pos += len
            if isFinal { break }
        }
        return crc32(out) == expectedCrc ? out : nil
    }

    #if canImport(Glibc) && !canImport(Compression)
    private typealias Compress2Fn = @convention(c) (UnsafeMutablePointer<UInt8>, UnsafeMutablePointer<UInt>, UnsafePointer<UInt8>, UInt, Int32) -> Int32
    private typealias GzOpenFn = @convention(c) (UnsafePointer<CChar>, UnsafePointer<CChar>) -> UnsafeMutableRawPointer?
    private typealias GzReadFn = @convention(c) (UnsafeMutableRawPointer?, UnsafeMutableRawPointer?, UInt32) -> Int32
    private typealias GzCloseFn = @convention(c) (UnsafeMutableRawPointer?) -> Int32

    private static let libzHandle: UnsafeMutableRawPointer? = {
        dlopen("libz.so.1", RTLD_NOW) ?? dlopen("libz.so", RTLD_NOW)
    }()

    private static func linuxZlibRawDeflate(_ input: Data) -> Data? {
        guard let handle = libzHandle,
              let sym = dlsym(handle, "compress2") else { return nil }
        let compress2 = unsafeBitCast(sym, to: Compress2Fn.self)
        var dstLen = UInt(input.count + input.count / 100 + 64)
        var dst = [UInt8](repeating: 0, count: Int(dstLen))
        let rc: Int32 = input.withUnsafeBytes { srcBuf in
            let ptr = srcBuf.bindMemory(to: UInt8.self).baseAddress ?? UnsafePointer<UInt8>(bitPattern: 1)!
            return compress2(&dst, &dstLen, ptr, UInt(input.count), 6)
        }
        // zlib format = 2-byte header + raw DEFLATE + 4-byte Adler32 trailer
        guard rc == 0, dstLen >= 6 else { return nil }
        return Data(dst[2..<Int(dstLen - 4)])
    }

    private static func linuxGunzipViaLibz(_ gzData: Data) -> Data? {
        guard let handle = libzHandle,
              let openSym = dlsym(handle, "gzopen"),
              let readSym = dlsym(handle, "gzread"),
              let closeSym = dlsym(handle, "gzclose") else { return nil }
        let gzopen = unsafeBitCast(openSym, to: GzOpenFn.self)
        let gzread = unsafeBitCast(readSym, to: GzReadFn.self)
        let gzclose = unsafeBitCast(closeSym, to: GzCloseFn.self)

        let tmpURL = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("elysium-gz-\(UUID().uuidString).gz")
        do {
            try gzData.write(to: tmpURL)
        } catch {
            return nil
        }
        defer { try? FileManager.default.removeItem(at: tmpURL) }

        guard let gz = tmpURL.path.withCString({ p in "rb".withCString { m in gzopen(p, m) } }) else {
            return nil
        }
        defer { _ = gzclose(gz) }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 16384)
        while true {
            let n = buf.withUnsafeMutableBytes { rawBuf -> Int32 in
                gzread(gz, rawBuf.baseAddress, UInt32(rawBuf.count))
            }
            if n < 0 { return nil }
            if n == 0 { break }
            out.append(buf, count: Int(n))
            if out.count > 33_554_432 { return nil }
        }
        return out
    }
    #endif
}

final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ value: T) { self.value = value }
    func withLock<R>(_ body: (inout T) -> R) -> R {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
    func get() -> T {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
    func set(_ next: T) {
        lock.lock()
        value = next
        lock.unlock()
    }
}

struct GopherMenuItem: Codable, Equatable {
    let type: String
    let display: String
    let selector: String
    let host: String
    let port: Int

    var gopherURL: String? {
        if type == "h", selector.hasPrefix("URL:") {
            return String(selector.dropFirst(4))
        }
        guard !host.isEmpty, host != "error.host", type != "i" else { return nil }
        let cleanSelector = selector.hasPrefix("/") ? selector : "/\(selector)"
        let portPart = port == 70 ? "" : ":\(port)"
        return "gopher://\(host)\(portPart)/\(type)\(cleanSelector)"
    }
}

struct GopherResponse {
    let host: String
    let port: Int
    let selector: String
    let rawText: String
    let items: [GopherMenuItem]
    let isMenu: Bool
    let elapsedMs: Int
}

struct OrganicMetadata {
    let title: String?
    let description: String?
    let publishedAt: String?
    let canonicalURL: String?
    let headings: String
}

struct OrganicDocument: Codable, Equatable {
    let id: String
    let url: String
    let title: String
    let text: String
    let snippet: String
    let path: String
    let field: String
    let source: String
    let links: [String]
    let crawledAt: TimeInterval
    var visitedCount: Int
    var publishedAt: String?
    var headings: String?

    init(
        id: String,
        url: String,
        title: String,
        text: String,
        snippet: String,
        path: String,
        field: String,
        source: String,
        links: [String],
        crawledAt: TimeInterval,
        visitedCount: Int,
        publishedAt: String? = nil,
        headings: String? = nil
    ) {
        self.id = id
        self.url = url
        self.title = title
        self.text = text
        self.snippet = snippet
        self.path = path
        self.field = field
        self.source = source
        self.links = links
        self.crawledAt = crawledAt
        self.visitedCount = visitedCount
        self.publishedAt = publishedAt
        self.headings = headings
    }

    func toCoreDoc() -> CoreDoc {
        CoreDoc(
            id: id,
            title: title,
            path: path,
            url: url,
            field: field,
            source: source,
            authority: min(0.95, 0.58 + Double(min(visitedCount, 10)) * 0.03 + Double(min(links.count, 12)) * 0.01),
            citations: links,
            text: text,
            crawledAt: crawledAt,
            isOrganic: true,
            headings: headings ?? ""
        )
    }
}

struct OrganicIndexSnapshot: Codable {
    var version: Int
    var updatedAt: TimeInterval
    var documents: [OrganicDocument]
    var edgeCount: Int
}

struct OrganicShardManifest: Codable {
    var version: Int
    var updatedAt: TimeInterval
    var shardCount: Int
    var totalDocuments: Int
    var totalEdges: Int
    var shards: [String: Int]
}

struct OrganicShardFile: Codable {
    var shard: Int
    var updatedAt: TimeInterval
    var documents: [OrganicDocument]
}

/// #14 Persistent compressed learned Capstone 56/57 weight ledger
struct RankingWeightLedger: Codable {
    var version: Int = 1
    var updatedAt: TimeInterval = 0
    var hostAuthority: [String: Double] = [:]
    var queryQuality: [String: Double] = [:]
    var hostObservations: [String: Int] = [:]
}

struct RobotsRules {
    let disallowed: [String]
    let sitemaps: [String]
    let fetchedAt: TimeInterval

    init(disallowed: [String], sitemaps: [String] = [], fetchedAt: TimeInterval) {
        self.disallowed = disallowed
        self.sitemaps = sitemaps
        self.fetchedAt = fetchedAt
    }

    func allows(_ path: String) -> Bool {
        let normalized = path.isEmpty ? "/" : path
        for rule in disallowed where !rule.isEmpty {
            if normalized.hasPrefix(rule) { return false }
        }
        return true
    }
}

final class OrganicCrawler {
    static let userAgent = "ElysiumX2-OrganicCrawler/1.0 (+elysium://wiki)"
    static let shardCount = 16
    static let maxIndexedDocuments = 4_000
    static let maxResponseBytes = 262_144

    static let defaultSeeds: [(url: String, field: String, path: String)] = [
        ("https://www.rfc-editor.org/rfc/rfc9110.html", "web", "ElysiumX2/HTTP"),
        ("https://www.rfc-editor.org/rfc/rfc1035.html", "networking", "ElysiumX2/DNS"),
        ("https://www.rfc-editor.org/rfc/rfc8446.html", "security", "ElysiumX2/TLS"),
        ("https://www.rfc-editor.org/rfc/rfc1436.html", "networking", "ElysiumX2/Directory"),
        ("https://www.w3.org/TR/", "web", "ElysiumX2/Standards"),
        ("https://developer.mozilla.org/en-US/docs/Web", "web", "ElysiumX2/WebDocs"),
        ("https://en.wikipedia.org/wiki/Information_retrieval", "computer-science", "ElysiumX2/IR"),
        ("https://en.wikipedia.org/wiki/Okapi_BM25", "computer-science", "ElysiumX2/IR"),
        ("https://en.wikipedia.org/wiki/PageRank", "computer-science", "ElysiumX2/Graph"),
        ("https://hnrss.org/frontpage", "technology", "ElysiumX2/Feeds"),
        ("gopher://gopher.floodgap.com:70/", "networking", "ElysiumX2/Directory"),
        ("gopher://gopherpedia.com:70/", "reference", "ElysiumX2/Reference"),
        ("gopher://sdf.org:70/", "networking", "ElysiumX2/Directory")
    ]

    private static let blockedBinaryPrefixes = [
        "image/", "video/", "audio/", "font/",
        "application/pdf", "application/zip", "application/gzip",
        "application/x-tar", "application/octet-stream", "application/wasm",
        "application/vnd.", "multipart/"
    ]

    private static let directoryOrSocialHosts: Set<String> = [
        "wikipedia.org", "wikimedia.org", "wikidata.org", "wiktionary.org",
        "wikibooks.org", "wikiquote.org", "wikisource.org", "mediawiki.org",
        "facebook.com", "twitter.com", "x.com", "instagram.com", "tiktok.com",
        "linkedin.com", "pinterest.com", "youtube.com", "youtu.be",
        "archive.org", "web.archive.org", "reddit.com", "news.ycombinator.com"
    ]

    struct ProxyRelayConfig: Equatable {
        let raw: String
        let scheme: String
        let host: String
        let port: Int
    }

    static let normalizedUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
    static let normalizedAcceptLanguage = "en-US,en;q=0.9"
    static let strippedClientHintHeaders = [
        "Sec-CH-UA", "Sec-CH-UA-Mobile", "Sec-CH-UA-Platform",
        "Sec-CH-UA-Model", "Sec-CH-UA-Arch", "Sec-CH-UA-Bitness",
        "Sec-CH-UA-Full-Version", "Sec-CH-UA-Full-Version-List"
    ]

    private static let proxyLock = NSLock()
    private static var _proxyRelayRaw: String = ""
    /// Shared ephemeral cookie-free session (prevents Linux FoundationNetworking _MultiHandle dealloc races)
    private static var _sharedCrawlSession: URLSession = OrganicCrawler.makeEphemeralSession(timeout: 4.5, proxyRelay: "")
    /// Long-lived shared crawl session (also reused by metadata harvesting so Linux never
    /// deallocates short-lived URLSession instances).
    static var sharedCrawlSession: URLSession {
        proxyLock.lock()
        defer { proxyLock.unlock() }
        return _sharedCrawlSession
    }

    static var currentProxyRelay: String {
        proxyLock.lock()
        defer { proxyLock.unlock() }
        return _proxyRelayRaw
    }

    static func parseProxyRelay(_ raw: String) -> ProxyRelayConfig? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let withScheme = trimmed.contains("://") ? trimmed : "socks5://\(trimmed)"
        guard let comps = URLComponents(string: withScheme),
              let scheme = comps.scheme?.lowercased(),
              scheme == "socks5" || scheme == "socks5h" || scheme == "http" || scheme == "https",
              let host = comps.host?.lowercased(), !host.isEmpty,
              let port = comps.port, port >= 1, port <= 65535 else {
            return nil
        }
        return ProxyRelayConfig(raw: withScheme, scheme: scheme, host: host, port: port)
    }

    static func applyProxyRelay(_ raw: String, to cfg: URLSessionConfiguration) {
        #if !os(Linux)
        guard let parsed = parseProxyRelay(raw) else {
            cfg.connectionProxyDictionary = nil
            return
        }
        if parsed.scheme == "socks5" || parsed.scheme == "socks5h" {
            cfg.connectionProxyDictionary = [
                kCFNetworkProxiesSOCKSEnable as String: 1,
                kCFNetworkProxiesSOCKSProxy as String: parsed.host,
                kCFNetworkProxiesSOCKSPort as String: parsed.port,
            ]
        } else {
            cfg.connectionProxyDictionary = [
                kCFNetworkProxiesHTTPEnable as String: 1,
                kCFNetworkProxiesHTTPProxy as String: parsed.host,
                kCFNetworkProxiesHTTPPort as String: parsed.port,
                kCFNetworkProxiesHTTPSEnable as String: 1,
                kCFNetworkProxiesHTTPSProxy as String: parsed.host,
                kCFNetworkProxiesHTTPSPort as String: parsed.port,
            ]
        }
        #else
        _ = raw
        _ = cfg
        #endif
    }

    static func setProxyRelay(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        proxyLock.lock()
        let changed = _proxyRelayRaw != trimmed
        _proxyRelayRaw = trimmed
        if changed {
            _sharedCrawlSession = makeEphemeralSession(timeout: 4.5, proxyRelay: trimmed)
        }
        proxyLock.unlock()
    }

    /// Applies anti-metadata privacy headers: normalized User-Agent & Accept-Language,
    /// gzip transfer encoding, zero-cache no-store, and strips Cookie, Referer, and Sec-CH-UA* Client-Hints.
    static func applyAntiMetadataHeaders(to req: inout URLRequest, userAgent: String = normalizedUserAgent) {
        req.httpShouldHandleCookies = false
        req.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        req.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        req.setValue(normalizedAcceptLanguage, forHTTPHeaderField: "Accept-Language")
        req.setValue("gzip", forHTTPHeaderField: "Accept-Encoding")
        req.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        req.setValue("no-cache", forHTTPHeaderField: "Pragma")
        req.setValue(nil, forHTTPHeaderField: "Cookie")
        req.setValue(nil, forHTTPHeaderField: "Referer")
        for ch in strippedClientHintHeaders {
            req.setValue(nil, forHTTPHeaderField: ch)
        }
    }

    let storageURL: URL
    let shardDirectory: URL
    private let lock = NSLock()
    private var documentsById: [String: OrganicDocument] = [:]
    private var titleDedupIndex: [String: String] = [:] // (host|normTitle) -> docId
    private var contentDedupIndex: [String: String] = [:] // contentFingerprint -> docId
    private var dirtyShards: Set<Int> = []
    private var ledger = RankingWeightLedger()
    private var ledgerDirty = false
    private var robotsCache: [String: RobotsRules] = [:]
    private var hostLastFetchAt: [String: TimeInterval] = [:]
    private let rateLimitLock = NSLock()
    var politeHostIntervalSeconds: TimeInterval = 0.30
    private var idleSpiderTimer: DispatchSourceTimer?
    private var lastCrawlStats: (crawled: Int, gopherDocs: Int, webDocs: Int, edges: Int) = (0, 0, 0, 0)

    init(storageURL: URL = OrganicCrawler.defaultIndexURL()) {
        self.storageURL = storageURL
        if storageURL.lastPathComponent == "organic-index.json" {
            self.shardDirectory = storageURL.deletingLastPathComponent()
        } else {
            self.shardDirectory = storageURL.deletingPathExtension()
        }
        loadFromDisk()
    }

    var manifestURL: URL {
        shardDirectory.appendingPathComponent("organic-manifest.json")
    }

    var ledgerURL: URL {
        shardDirectory.appendingPathComponent("ranking-ledger.json.gz")
    }

    func shardURL(for index: Int) -> URL {
        let clamped = abs(index) % Self.shardCount
        return shardDirectory.appendingPathComponent(String(format: "organic-shard-%02d.json.gz", clamped))
    }

    static func shardIndex(for docId: String) -> Int {
        var h: UInt64 = 14695981039346656037
        for b in docId.utf8 {
            h ^= UInt64(b)
            h &*= 1099511628211
        }
        return Int(h % UInt64(shardCount))
    }

    static func defaultIndexURL() -> URL {
        let fm = FileManager.default
        if let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            let dir = appSupport.appendingPathComponent("ElysiumX2", isDirectory: true)
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir.appendingPathComponent("organic-index.json")
        }
        if let docs = fm.urls(for: .documentDirectory, in: .userDomainMask).first {
            return docs.appendingPathComponent("elysium-organic-index.json")
        }
        return URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("elysium-organic-index.json")
    }

    static func makeEphemeralSession(timeout: TimeInterval = 5.0, proxyRelay: String? = nil) -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.httpShouldSetCookies = false
        cfg.httpCookieStorage = nil
        cfg.httpCookieAcceptPolicy = .never
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout + 2.0
        applyProxyRelay(proxyRelay ?? currentProxyRelay, to: cfg)
        return URLSession(configuration: cfg)
    }

    static func canonicalizeURL(_ raw: String) -> String? {
        ElysiumCore.sanitizeExternalURL(raw)
    }

    static func normalizedTitleKey(_ title: String) -> String {
        var t = cleanWhitespace(title).lowercased()
        for sep in [" | ", " — ", " - ", " :: "] {
            if let range = t.range(of: sep, options: .backwards),
               t.distance(from: t.startIndex, to: range.lowerBound) >= 12 {
                t = String(t[..<range.lowerBound])
                break
            }
        }
        let tokens = t.components(separatedBy: CharacterSet.alphanumerics.inverted).filter { !$0.isEmpty }
        return tokens.prefix(14).joined(separator: " ")
    }

    static func contentFingerprint(_ text: String) -> String {
        let trimmed = cleanWhitespace(text)
        guard trimmed.count >= 160 else { return "" }
        let tokens = trimmed.lowercased()
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
        guard tokens.count >= 24 else { return "" }
        let sample = tokens.prefix(64).joined(separator: " ")
        var h: UInt64 = 14695981039346656037
        for b in sample.utf8 {
            h ^= UInt64(b)
            h &*= 1099511628211
        }
        return String(format: "%016llx", h)
    }

    var documentCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return documentsById.count
    }

    var edgeCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return documentsById.values.reduce(0) { $0 + $1.links.count }
    }

    func allDocuments() -> [OrganicDocument] {
        lock.lock()
        defer { lock.unlock() }
        return Array(documentsById.values)
    }

    func statusSummary() -> String {
        lock.lock()
        let count = documentsById.count
        let edges = documentsById.values.reduce(0) { $0 + $1.links.count }
        let stats = lastCrawlStats
        let learnedHosts = ledger.hostAuthority.count
        lock.unlock()
        return "\(count) indexed organic docs (16 .gz shards), \(edges) link edges, \(learnedHosts) learned host weights (last pass: \(stats.crawled) fetched, \(stats.gopherDocs) TCP/70, \(stats.webDocs) HTTPS)"
    }

    func loadInto(_ core: ElysiumCore) {
        let docs = allDocuments()
        for doc in docs {
            core.ingest(doc.toCoreDoc())
        }
    }

    // MARK: - #14 Persistent Learned Capstone 56/57 Weight Ledger (Strict Private Mode Firewall #18)

    func learnedWeight(forHost host: String) -> Double {
        let key = host.lowercased().hasPrefix("www.") ? String(host.lowercased().dropFirst(4)) : host.lowercased()
        guard !key.isEmpty else { return 1.0 }
        lock.lock()
        defer { lock.unlock() }
        let auth = ledger.hostAuthority[key] ?? 1.0
        let qual = ledger.queryQuality[key] ?? 1.0
        return max(0.5, min(1.6, 0.65 * auth + 0.35 * qual))
    }

    func recordRankingOutcome(query: String, topCards: [SearchCard], isPrivate: Bool) {
        guard !isPrivate, !topCards.isEmpty else { return }
        lock.lock()
        for (idx, card) in topCards.prefix(12).enumerated() {
            let host = ElysiumCore.normalizedHost(card.url)
            guard !host.isEmpty else { continue }
            let obs = (ledger.hostObservations[host] ?? 0) + 1
            ledger.hostObservations[host] = obs
            let rankSignal = max(0.95, 1.12 - Double(idx) * 0.012)
            let prevAuth = ledger.hostAuthority[host] ?? 1.0
            let nextAuth = max(0.6, min(1.45, prevAuth * 0.88 + rankSignal * 0.12))
            ledger.hostAuthority[host] = nextAuth

            let prevQual = ledger.queryQuality[host] ?? 1.0
            let c56Signal = max(0.85, min(1.25, card.compressionFactor))
            ledger.queryQuality[host] = max(0.6, min(1.45, prevQual * 0.90 + c56Signal * 0.10))
        }
        ledger.updatedAt = Date().timeIntervalSince1970
        ledgerDirty = true
        lock.unlock()
        saveLedgerToDisk()
    }

    func recordFeedbackWeight(forHost host: String, useful: Bool, isPrivate: Bool) {
        guard !isPrivate, !host.isEmpty else { return }
        let key = host.lowercased().hasPrefix("www.") ? String(host.lowercased().dropFirst(4)) : host.lowercased()
        lock.lock()
        let prev = ledger.hostAuthority[key] ?? 1.0
        ledger.hostAuthority[key] = max(0.5, min(1.55, prev + (useful ? 0.06 : -0.06)))
        ledger.updatedAt = Date().timeIntervalSince1970
        ledgerDirty = true
        lock.unlock()
        saveLedgerToDisk()
    }

    // MARK: - #5 Near-Duplicate Deduplication + #15 LRU & Quality-Weighted Eviction

    private func upsertDocumentLocked(_ doc: OrganicDocument) -> OrganicDocument {
        let host = ElysiumCore.normalizedHost(doc.url)
        let titleKey = Self.normalizedTitleKey(doc.title)
        let hostTitleKey = titleKey.isEmpty ? "" : "\(host)|\(titleKey)"
        let fp = Self.contentFingerprint(doc.text)

        if let existing = documentsById[doc.id] {
            let merged = mergeDocs(existing: existing, incoming: doc)
            documentsById[doc.id] = merged
            dirtyShards.insert(Self.shardIndex(for: doc.id))
            if !hostTitleKey.isEmpty { titleDedupIndex[hostTitleKey] = doc.id }
            if !fp.isEmpty { contentDedupIndex[fp] = doc.id }
            return merged
        }

        // Collapse near-duplicate by (host, normalizedTitle) or content fingerprint
        if !hostTitleKey.isEmpty, let dupId = titleDedupIndex[hostTitleKey], let existing = documentsById[dupId] {
            let merged = mergeDocs(existing: existing, incoming: doc)
            documentsById[dupId] = merged
            dirtyShards.insert(Self.shardIndex(for: dupId))
            return merged
        }
        if !fp.isEmpty, let dupId = contentDedupIndex[fp], let existing = documentsById[dupId] {
            let merged = mergeDocs(existing: existing, incoming: doc)
            documentsById[dupId] = merged
            dirtyShards.insert(Self.shardIndex(for: dupId))
            return merged
        }

        documentsById[doc.id] = doc
        dirtyShards.insert(Self.shardIndex(for: doc.id))
        if !hostTitleKey.isEmpty { titleDedupIndex[hostTitleKey] = doc.id }
        if !fp.isEmpty { contentDedupIndex[fp] = doc.id }
        return doc
    }

    private func mergeDocs(existing: OrganicDocument, incoming: OrganicDocument) -> OrganicDocument {
        let keepIncomingBody = incoming.text.count >= existing.text.count
        var mergedLinks = existing.links
        for l in incoming.links where !mergedLinks.contains(l) && mergedLinks.count < 30 {
            mergedLinks.append(l)
        }
        return OrganicDocument(
            id: existing.id,
            url: existing.url,
            title: incoming.title.count > existing.title.count ? incoming.title : existing.title,
            text: keepIncomingBody ? incoming.text : existing.text,
            snippet: keepIncomingBody ? incoming.snippet : existing.snippet,
            path: existing.path,
            field: existing.field,
            source: existing.source,
            links: mergedLinks,
            crawledAt: max(existing.crawledAt, incoming.crawledAt),
            visitedCount: max(existing.visitedCount, incoming.visitedCount),
            publishedAt: incoming.publishedAt ?? existing.publishedAt,
            headings: (incoming.headings?.count ?? 0) > (existing.headings?.count ?? 0) ? incoming.headings : existing.headings
        )
    }

    private func evictIfNeededLocked() {
        guard documentsById.count > Self.maxIndexedDocuments else { return }
        let now = Date().timeIntervalSince1970
        let scored = documentsById.values.map { doc -> (String, Double) in
            let ageDays = max(0, (now - doc.crawledAt) / 86400.0)
            let recency = exp(-ageDays / 45.0)
            let visits = Double(min(doc.visitedCount, 12)) * 0.14
            let graph = Double(min(doc.links.count, 12)) * 0.025
            let depth = doc.text.count >= 300 ? 0.15 : 0.0
            return (doc.id, recency + visits + graph + depth)
        }.sorted { $0.1 < $1.1 }

        let excess = documentsById.count - Self.maxIndexedDocuments
        for (evictId, _) in scored.prefix(excess) {
            documentsById.removeValue(forKey: evictId)
            dirtyShards.insert(Self.shardIndex(for: evictId))
        }
        // Rebuild dedup indices after eviction
        titleDedupIndex.removeAll(keepingCapacity: true)
        contentDedupIndex.removeAll(keepingCapacity: true)
        for doc in documentsById.values {
            let host = ElysiumCore.normalizedHost(doc.url)
            let tk = Self.normalizedTitleKey(doc.title)
            if !tk.isEmpty { titleDedupIndex["\(host)|\(tk)"] = doc.id }
            let fp = Self.contentFingerprint(doc.text)
            if !fp.isEmpty { contentDedupIndex[fp] = doc.id }
        }
    }

    // MARK: - Passive Indexing of Visited Non-Private Pages (#18 Private Mode Firewall)

    // MARK: - Web-to-Organic Metadata Harvesting persistence into the compressed 16-shard index

    /// Persist harvested metadata documents into the compressed 16-shard `.json.gz` organic index.
    /// Callers enforce the Private Mode firewall; this is never invoked for Private Mode harvests.
    @discardableResult
    func ingestHarvestedMetadata(_ metas: [HarvestedMetadata], into core: ElysiumCore?, persist: Bool = true) -> Int {
        var persisted = 0
        for m in metas {
            lock.lock()
            let existing = documentsById[Self.docId(for: m.canonicalUrl)]
                ?? documentsById.values.first { $0.url == m.canonicalUrl }
            var stored: OrganicDocument
            if let existing, existing.source != "metadata-harvest" {
                // Enrich: keep the richer crawled document but fold metadata text in when missing.
                let extra = m.allText
                if !extra.isEmpty && (m.metaDescription.isEmpty || !existing.text.contains(m.metaDescription)) {
                    let headingsText = (m.h1 + m.h2).joined(separator: " ")
                    let enriched = OrganicDocument(
                        id: existing.id, url: existing.url, title: existing.title,
                        text: String((existing.text + " " + m.descriptionText + " " + m.headingsAndKeywords).trimmingCharacters(in: .whitespacesAndNewlines).prefix(8000)),
                        snippet: existing.snippet, path: existing.path, field: existing.field, source: existing.source,
                        links: existing.links, crawledAt: existing.crawledAt, visitedCount: existing.visitedCount,
                        publishedAt: existing.publishedAt,
                        headings: (existing.headings?.isEmpty == false) ? existing.headings : (headingsText.isEmpty ? nil : headingsText)
                    )
                    stored = upsertDocumentLocked(enriched)
                } else {
                    stored = existing
                }
                lock.unlock()
            } else {
                stored = upsertDocumentLocked(m.toOrganicDocument(existing: existing))
                lock.unlock()
                persisted += 1
            }
            core?.ingest(stored.toCoreDoc())
        }
        if persist && !metas.isEmpty { saveToDisk() }
        return persisted
    }

    @discardableResult
    func recordVisitedPage(
        url: String,
        title: String,
        text: String,
        links: [String] = [],
        isPrivate: Bool = false,
        into core: ElysiumCore? = nil
    ) -> OrganicDocument? {
        guard !isPrivate else { return nil }
        guard let canonical = Self.canonicalizeURL(url),
              let parsed = URL(string: canonical),
              let host = parsed.host?.lowercased(),
              host != "elysium.local" else { return nil }

        let cleanedTitle = Self.cleanWhitespace(title.isEmpty ? host : title)
        let cleanedText = Self.cleanWhitespace(text)
        guard !cleanedText.isEmpty else { return nil }

        let docId = Self.docId(for: canonical)
        let snippet = String(cleanedText.prefix(260))
        let normalizedLinks = Self.normalizeLinks(links, baseURL: parsed)
        let field = Self.inferField(url: canonical, title: cleanedTitle, text: cleanedText)
        let path = "ElysiumX2/Visited/\(host)"

        lock.lock()
        let priorVisits = documentsById[docId]?.visitedCount ?? 0
        let rawDoc = OrganicDocument(
            id: docId,
            url: canonical,
            title: cleanedTitle,
            text: String(cleanedText.prefix(8000)),
            snippet: snippet,
            path: path,
            field: field,
            source: "elysiumx2-visited",
            links: normalizedLinks,
            crawledAt: Date().timeIntervalSince1970,
            visitedCount: priorVisits + 1
        )
        let stored = upsertDocumentLocked(rawDoc)
        lock.unlock()

        core?.ingest(stored.toCoreDoc())
        saveToDisk()
        return stored
    }

    // MARK: - #11 Sharded Compressed On-Disk Persistence + #16 Atomic Writes + Legacy Migration

    func loadFromDisk() {
        let fm = FileManager.default
        var loadedDocs: [OrganicDocument] = []

        // 1. Load sharded compressed .json.gz files if manifest or shards exist
        let hasManifest = fm.fileExists(atPath: manifestURL.path)
        var loadedFromShards = false
        for i in 0..<Self.shardCount {
            let sURL = shardURL(for: i)
            guard fm.fileExists(atPath: sURL.path),
                  let gz = try? Data(contentsOf: sURL),
                  let plain = GzipCodec.decompress(gz),
                  let shardFile = try? JSONDecoder().decode(OrganicShardFile.self, from: plain) else {
                continue
            }
            loadedDocs.append(contentsOf: shardFile.documents)
            loadedFromShards = true
        }

        // 2. Backward-compatible migration from legacy plain organic-index.json
        var needsMigrationSave = false
        if !loadedFromShards && !hasManifest,
           fm.fileExists(atPath: storageURL.path),
           let data = try? Data(contentsOf: storageURL),
           let snap = try? JSONDecoder().decode(OrganicIndexSnapshot.self, from: data) {
            loadedDocs = snap.documents
            needsMigrationSave = true
        }

        // 3. Load learned Capstone 56/57 weight ledger (ranking-ledger.json.gz)
        if fm.fileExists(atPath: ledgerURL.path),
           let gz = try? Data(contentsOf: ledgerURL),
           let plain = GzipCodec.decompress(gz),
           let decoded = try? JSONDecoder().decode(RankingWeightLedger.self, from: plain) {
            lock.lock()
            ledger = decoded
            lock.unlock()
        }

        lock.lock()
        for doc in loadedDocs {
            if let canonical = Self.canonicalizeURL(doc.url) {
                let normalizedDoc = canonical == doc.url ? doc : OrganicDocument(
                    id: Self.docId(for: canonical),
                    url: canonical,
                    title: doc.title,
                    text: doc.text,
                    snippet: doc.snippet,
                    path: doc.path,
                    field: doc.field,
                    source: doc.source,
                    links: doc.links,
                    crawledAt: doc.crawledAt,
                    visitedCount: doc.visitedCount,
                    publishedAt: doc.publishedAt,
                    headings: doc.headings
                )
                _ = upsertDocumentLocked(normalizedDoc)
            }
        }
        if !needsMigrationSave {
            dirtyShards.removeAll()
        }
        lock.unlock()

        if needsMigrationSave {
            saveToDisk()
        }
    }

    func saveToDisk() {
        lock.lock()
        evictIfNeededLocked()
        let shardsToWrite = dirtyShards.isEmpty ? Set(0..<Self.shardCount) : dirtyShards
        let allDocs = Array(documentsById.values)
        dirtyShards.removeAll()
        let shouldWriteLedger = ledgerDirty
        lock.unlock()

        try? FileManager.default.createDirectory(at: shardDirectory, withIntermediateDirectories: true)

        var grouped: [Int: [OrganicDocument]] = [:]
        var totalEdges = 0
        for doc in allDocs {
            grouped[Self.shardIndex(for: doc.id), default: []].append(doc)
            totalEdges += doc.links.count
        }

        let now = Date().timeIntervalSince1970
        let encoder = JSONEncoder()
        for shardIdx in shardsToWrite {
            let shardDocs = grouped[shardIdx] ?? []
            let fileObj = OrganicShardFile(shard: shardIdx, updatedAt: now, documents: shardDocs)
            if let plain = try? encoder.encode(fileObj) {
                let gz = GzipCodec.compress(plain)
                try? gz.write(to: shardURL(for: shardIdx), options: .atomic)
            }
        }

        var shardCounts: [String: Int] = [:]
        for i in 0..<Self.shardCount {
            let count = grouped[i]?.count ?? 0
            if count > 0 {
                shardCounts[String(format: "organic-shard-%02d.json.gz", i)] = count
            }
        }
        let manifest = OrganicShardManifest(
            version: 2,
            updatedAt: now,
            shardCount: Self.shardCount,
            totalDocuments: allDocs.count,
            totalEdges: totalEdges,
            shards: shardCounts
        )
        if let manifestData = try? encoder.encode(manifest) {
            try? manifestData.write(to: manifestURL, options: .atomic)
        }

        if shouldWriteLedger {
            saveLedgerToDisk()
        }
    }

    func saveLedgerToDisk() {
        lock.lock()
        let snapshot = ledger
        ledgerDirty = false
        lock.unlock()
        try? FileManager.default.createDirectory(at: shardDirectory, withIntermediateDirectories: true)
        if let plain = try? JSONEncoder().encode(snapshot) {
            let gz = GzipCodec.compress(plain)
            try? gz.write(to: ledgerURL, options: .atomic)
        }
    }

    // MARK: - RFC 1436 Gopher TCP/70 Client

    static func parseGopherURL(_ raw: String) -> (host: String, port: Int, itemType: String, selector: String)? {
        guard let url = URL(string: raw), url.scheme?.lowercased() == "gopher", let host = url.host, !host.isEmpty else {
            return nil
        }
        let port = url.port ?? 70
        var path = url.path
        var itemType = "1"
        if path.hasPrefix("/") { path.removeFirst() }
        if path.count >= 2, let first = path.first, path.dropFirst().first == "/" {
            itemType = String(first)
            path = String(path.dropFirst())
        } else if path.count == 1, let first = path.first, "01379ghI".contains(first) {
            itemType = String(first)
            path = ""
        }
        return (host, port, itemType, path)
    }

    static func parseGopherMenu(_ raw: String) -> [GopherMenuItem] {
        var items: [GopherMenuItem] = []
        let lines = raw.replacingOccurrences(of: "\r\n", with: "\n").split(separator: "\n", omittingEmptySubsequences: false)
        for line in lines {
            if line == "." { break }
            guard let first = line.first else { continue }
            let rest = line.dropFirst()
            let fields = rest.split(separator: "\t", omittingEmptySubsequences: false)
            guard fields.count >= 4 else { continue }
            let typeStr = String(first)
            let display = String(fields[0])
            let selector = String(fields[1])
            let host = String(fields[2])
            let port = Int(String(fields[3]).trimmingCharacters(in: .whitespacesAndNewlines)) ?? 70
            items.append(GopherMenuItem(type: typeStr, display: display, selector: selector, host: host, port: port))
        }
        return items
    }

    static func fetchGopherURL(_ raw: String, timeout: TimeInterval = 4.0) -> GopherResponse? {
        guard let parsed = parseGopherURL(raw) else { return nil }
        return fetchGopher(host: parsed.host, port: parsed.port, selector: parsed.selector, timeout: timeout)
    }

    static func fetchGopher(host: String, port: Int = 70, selector: String = "", timeout: TimeInterval = 4.0, maxBytes: Int = 131_072) -> GopherResponse? {
        let started = Date()
        var data: Data?

        #if canImport(Network)
        data = fetchGopherViaNWConnection(host: host, port: port, selector: selector, timeout: timeout, maxBytes: maxBytes)
        #endif
        if data == nil {
            data = fetchGopherViaBSDSocket(host: host, port: port, selector: selector, timeout: timeout, maxBytes: maxBytes)
        }
        guard let payload = data, !payload.isEmpty else { return nil }
        let rawText = String(data: payload, encoding: .utf8) ?? String(decoding: payload, as: UTF8.self)
        let items = parseGopherMenu(rawText)
        let isMenu = items.count >= 2
        let elapsed = Int(Date().timeIntervalSince(started) * 1000)
        return GopherResponse(host: host, port: port, selector: selector, rawText: rawText, items: items, isMenu: isMenu, elapsedMs: elapsed)
    }

    #if canImport(Network)
    private static func fetchGopherViaNWConnection(host: String, port: Int, selector: String, timeout: TimeInterval, maxBytes: Int) -> Data? {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else { return nil }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        let queue = DispatchQueue(label: "elysium.gopher.tcp70")
        let sem = DispatchSemaphore(value: 0)
        let state = LockedBox<(buffer: Data, finished: Bool)>((Data(), false))

        func finish() {
            let already = state.withLock { s -> Bool in
                let prev = s.finished
                s.finished = true
                return prev
            }
            if !already {
                connection.cancel()
                sem.signal()
            }
        }

        func receiveLoop() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { chunk, _, isComplete, error in
                if let chunk, !chunk.isEmpty {
                    let over = state.withLock { s -> Bool in
                        s.buffer.append(chunk)
                        return s.buffer.count >= maxBytes
                    }
                    if over {
                        finish()
                        return
                    }
                }
                if isComplete || error != nil {
                    finish()
                } else {
                    receiveLoop()
                }
            }
        }

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let req = Data("\(selector)\r\n".utf8)
                connection.send(content: req, completion: .contentProcessed { err in
                    if err != nil {
                        finish()
                    } else {
                        receiveLoop()
                    }
                })
            case .failed, .cancelled:
                finish()
            default:
                break
            }
        }
        connection.start(queue: queue)
        _ = sem.wait(timeout: .now() + timeout)
        finish()
        let out = state.get().buffer
        return out.isEmpty ? nil : out
    }
    #endif

    private static func fetchGopherViaBSDSocket(host: String, port: Int, selector: String, timeout: TimeInterval, maxBytes: Int) -> Data? {
        var hints = addrinfo()
        #if canImport(Glibc)
        hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
        #else
        hints.ai_socktype = SOCK_STREAM
        #endif
        hints.ai_family = AF_UNSPEC

        var res: UnsafeMutablePointer<addrinfo>?
        let portStr = String(port)
        guard getaddrinfo(host, portStr, &hints, &res) == 0, let firstAddr = res else {
            return nil
        }
        defer { freeaddrinfo(res) }

        var sockFd: Int32 = -1
        var ptr: UnsafeMutablePointer<addrinfo>? = firstAddr
        while let current = ptr {
            let fd = socket(current.pointee.ai_family, current.pointee.ai_socktype, current.pointee.ai_protocol)
            if fd >= 0 {
                var tv = timeval(tv_sec: Int(max(1, timeout)), tv_usec: 0)
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                if connect(fd, current.pointee.ai_addr, current.pointee.ai_addrlen) == 0 {
                    sockFd = fd
                    break
                }
                close(fd)
            }
            ptr = current.pointee.ai_next
        }
        guard sockFd >= 0 else { return nil }
        defer { close(sockFd) }

        let reqBytes = Array("\(selector)\r\n".utf8)
        let sent = reqBytes.withUnsafeBytes { buf -> Int in
            guard let base = buf.baseAddress else { return -1 }
            return send(sockFd, base, buf.count, 0)
        }
        guard sent > 0 else { return nil }

        var data = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while data.count < maxBytes {
            let n = recv(sockFd, &chunk, chunk.count, 0)
            if n <= 0 { break }
            data.append(chunk, count: n)
        }
        return data.isEmpty ? nil : data
    }


    // MARK: - Robots.txt, Sitemap.xml (#3) & Direct Organic Web/Feed/Gopher Crawl

    static func parseRobotsTxt(_ body: String, agent: String = "ElysiumX2") -> RobotsRules {
        var disallowed: [String] = []
        var sitemaps: [String] = []
        var active = false
        let lines = body.replacingOccurrences(of: "\r\n", with: "\n").split(separator: "\n")
        for rawLine in lines {
            let stripped = rawLine.split(separator: "#", maxSplits: 1).first.map(String.init) ?? ""
            let parts = stripped.split(separator: ":", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces).lowercased()
            let val = parts[1].trimmingCharacters(in: .whitespaces)
            if key == "user-agent" {
                let ua = val.lowercased()
                active = (ua == "*" || ua.contains(agent.lowercased()))
            } else if key == "disallow", active, !val.isEmpty {
                disallowed.append(val)
            } else if key == "sitemap", !val.isEmpty {
                if let clean = canonicalizeURL(val) {
                    sitemaps.append(clean)
                }
            }
        }
        return RobotsRules(disallowed: disallowed, sitemaps: sitemaps, fetchedAt: Date().timeIntervalSince1970)
    }

    private func fetchRobotsRules(for url: URL) -> RobotsRules {
        guard let host = url.host?.lowercased(), let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http" else {
            return RobotsRules(disallowed: [], sitemaps: [], fetchedAt: Date().timeIntervalSince1970)
        }
        lock.lock()
        let cached = robotsCache[host]
        lock.unlock()
        if let cached, Date().timeIntervalSince1970 - cached.fetchedAt < 3600 {
            return cached
        }
        guard let robotsURL = URL(string: "\(scheme)://\(host)/robots.txt") else {
            return RobotsRules(disallowed: [], sitemaps: [], fetchedAt: Date().timeIntervalSince1970)
        }
        let body = fetchHTTPText(robotsURL, timeout: 2.0) ?? ""
        let rules = Self.parseRobotsTxt(body)
        lock.lock()
        robotsCache[host] = rules
        lock.unlock()
        return rules
    }

    func robotsAllows(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http" else { return true }
        return fetchRobotsRules(for: url).allows(url.path)
    }

    /// #3 Robots-compliant sitemap.xml discovery (capped & timeout-guarded)
    static func parseSitemapLocs(_ xml: String, maxEntries: Int = 200) -> [String] {
        let pattern = "<loc[^>]*>([\\s\\S]*?)</loc>"
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return [] }
        let ns = xml as NSString
        var out: [String] = []
        var seen = Set<String>()
        for m in re.matches(in: xml, range: NSRange(location: 0, length: ns.length)).prefix(maxEntries) {
            let raw = decodeEntities(ns.substring(with: m.range(at: 1))).trimmingCharacters(in: .whitespacesAndNewlines)
            if let clean = canonicalizeURL(raw), !clean.lowercased().hasSuffix(".xml"), !clean.lowercased().hasSuffix(".gz") {
                if seen.insert(clean).inserted {
                    out.append(clean)
                }
            }
        }
        return out
    }

    func discoverSitemapURLs(for hostURL: URL, queryTerms: Set<String>, maxURLs: Int = 4, timeout: TimeInterval = 2.0) -> [URL] {
        guard let scheme = hostURL.scheme?.lowercased(), scheme == "https" || scheme == "http",
              let host = hostURL.host?.lowercased(), !host.isEmpty else { return [] }
        let rules = fetchRobotsRules(for: hostURL)
        let candidateSitemaps = rules.sitemaps.isEmpty ? ["\(scheme)://\(host)/sitemap.xml"] : Array(rules.sitemaps.prefix(2))
        var matches: [(URL, Int)] = []
        for smStr in candidateSitemaps {
            guard let smURL = URL(string: smStr), rules.allows(smURL.path),
                  let xml = fetchHTTPText(smURL, timeout: timeout) else { continue }
            let locs = Self.parseSitemapLocs(xml, maxEntries: 150)
            for loc in locs {
                guard let u = URL(string: loc), rules.allows(u.path) else { continue }
                let low = loc.lowercased()
                let hits = queryTerms.filter { low.contains($0) }.count
                if hits > 0 {
                    matches.append((u, hits))
                }
            }
            if matches.count >= maxURLs { break }
        }
        return matches.sorted { $0.1 > $1.1 }.prefix(maxURLs).map(\.0)
    }

    @discardableResult
    func crawlSeeds(
        seeds: [(url: String, field: String, path: String)] = OrganicCrawler.defaultSeeds,
        into core: ElysiumCore,
        maxPages: Int = 8,
        timeoutPerFetch: TimeInterval = 3.0
    ) -> [OrganicDocument] {
        let state = LockedBox<(docs: [OrganicDocument], gopher: Int, web: Int)>(([], 0, 0))
        let queue = seeds.prefix(maxPages)
        let group = DispatchGroup()

        for seed in queue {
            group.enter()
            DispatchQueue.global(qos: .utility).async {
                defer { group.leave() }
                if seed.url.lowercased().hasPrefix("gopher://") {
                    if let resp = Self.fetchGopherURL(seed.url, timeout: timeoutPerFetch) {
                        let docs = self.ingestGopherResponse(url: seed.url, resp: resp, field: seed.field, path: seed.path, into: core)
                        state.withLock {
                            $0.docs.append(contentsOf: docs)
                            $0.gopher += docs.count
                        }
                    }
                } else if let url = URL(string: seed.url), self.robotsAllows(url) {
                    if let html = self.fetchHTTPText(url, timeout: timeoutPerFetch) {
                        let docs = self.ingestWebPayload(url: url, payload: html, field: seed.field, path: seed.path, into: core)
                        state.withLock {
                            $0.docs.append(contentsOf: docs)
                            $0.web += docs.count
                        }
                    }
                }
            }
        }
        _ = group.wait(timeout: .now() + timeoutPerFetch + 2.5)
        let finalState = state.get()
        if !finalState.docs.isEmpty {
            saveToDisk()
        }
        lock.lock()
        let edges = documentsById.values.reduce(0) { $0 + $1.links.count }
        lastCrawlStats = (finalState.docs.count, finalState.gopher, finalState.web, edges)
        lock.unlock()
        return finalState.docs
    }

    func ingestGopherResponse(url: String, resp: GopherResponse, field: String, path: String, into core: ElysiumCore) -> [OrganicDocument] {
        guard let canonical = Self.canonicalizeURL(url) else { return [] }
        let displayLines = resp.isMenu
            ? resp.items.map(\.display).filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
            : [resp.rawText]
        let combined = Self.cleanWhitespace(displayLines.joined(separator: " · "))
        guard !combined.isEmpty else { return [] }
        let links = resp.items.compactMap(\.gopherURL).compactMap { Self.canonicalizeURL($0) }
        let title = resp.items.first(where: { $0.type == "i" && !$0.display.trimmingCharacters(in: .whitespaces).isEmpty })?.display
            ?? "\(resp.host)\(resp.selector.isEmpty ? "" : resp.selector)"
        let doc = OrganicDocument(
            id: Self.docId(for: canonical),
            url: canonical,
            title: Self.cleanWhitespace(title),
            text: String(combined.prefix(8000)),
            snippet: String(combined.prefix(260)),
            path: path,
            field: field,
            source: "elysiumx2-organic",
            links: Array(links.prefix(24)),
            crawledAt: Date().timeIntervalSince1970,
            visitedCount: 0
        )
        lock.lock()
        let stored = upsertDocumentLocked(doc)
        lock.unlock()
        core.ingest(stored.toCoreDoc())
        return [stored]
    }

    func ingestWebPayload(url: URL, payload: String, field: String, path: String, into core: ElysiumCore, isPrivate: Bool = false) -> [OrganicDocument] {
        let lower = payload.lowercased()
        if lower.contains("<rss") || lower.contains("<feed") {
            let feedDocs = Self.parseFeed(payload, baseURL: url, field: field, path: path)
            var out: [OrganicDocument] = []
            for doc in feedDocs {
                if isPrivate {
                    core.ingest(doc.toCoreDoc())
                    out.append(doc)
                } else {
                    lock.lock()
                    let stored = upsertDocumentLocked(doc)
                    lock.unlock()
                    core.ingest(stored.toCoreDoc())
                    out.append(stored)
                }
            }
            return out
        }
        let meta = Self.extractMetadata(in: payload, baseURL: url)
        let targetURLString = meta.canonicalURL ?? Self.canonicalizeURL(url.absoluteString) ?? url.absoluteString
        guard let canonical = Self.canonicalizeURL(targetURLString) else { return [] }
        let rawTitle = meta.title ?? Self.extractTag("title", in: payload) ?? (url.host ?? canonical)
        let desc = meta.description ?? ""
        let body = Self.stripHTML(payload)
        let fullText = Self.cleanWhitespace([desc, body].filter { !$0.isEmpty }.joined(separator: " "))
        guard !fullText.isEmpty else { return [] }
        let links = Self.extractLinks(in: payload, baseURL: url)
        let doc = OrganicDocument(
            id: Self.docId(for: canonical),
            url: canonical,
            title: Self.cleanWhitespace(rawTitle),
            text: String(fullText.prefix(8000)),
            snippet: String((desc.isEmpty ? fullText : desc).prefix(260)),
            path: path,
            field: field,
            source: "elysiumx2-organic",
            links: Array(links.prefix(24)),
            crawledAt: Date().timeIntervalSince1970,
            visitedCount: 0,
            publishedAt: meta.publishedAt,
            headings: meta.headings.isEmpty ? nil : meta.headings
        )
        if isPrivate {
            core.ingest(doc.toCoreDoc())
            return [doc]
        }
        lock.lock()
        let stored = upsertDocumentLocked(doc)
        lock.unlock()
        core.ingest(stored.toCoreDoc())
        return [stored]
    }

    /// #8 Content-type & byte-cap guard (skips non-text/binary responses and caps reads at 256 KB)
    static func isAllowedTextContentType(_ contentType: String?) -> Bool {
        guard let ct = contentType?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !ct.isEmpty else {
            return true
        }
        for bad in blockedBinaryPrefixes {
            if ct.hasPrefix(bad) { return false }
        }
        return ct.hasPrefix("text/")
            || ct.contains("json")
            || ct.contains("xml")
            || ct.contains("html")
            || ct.contains("rss")
            || ct.contains("atom")
    }

    /// Per-domain polite rate limiter so no origin host is hammered during organic crawling.
    func enforcePoliteRateLimit(forHost host: String) {
        let low = host.lowercased()
        guard !low.isEmpty, politeHostIntervalSeconds > 0 else { return }
        var sleepFor: TimeInterval = 0
        rateLimitLock.lock()
        let now = Date().timeIntervalSince1970
        if let prev = hostLastFetchAt[low] {
            let elapsed = now - prev
            if elapsed < politeHostIntervalSeconds {
                sleepFor = politeHostIntervalSeconds - elapsed
            }
        }
        hostLastFetchAt[low] = now + sleepFor
        rateLimitLock.unlock()
        if sleepFor > 0.005 {
            Thread.sleep(forTimeInterval: min(sleepFor, 1.5))
        }
    }

    /// Adaptive recrawl interval based on host stability and visit frequency.
    func adaptiveRecrawlInterval(for doc: OrganicDocument) -> TimeInterval {
        let host = ElysiumCore.normalizedHost(doc.url)
        if host.contains("rfc-editor.org") || host.contains("w3.org") || host.contains("ietf.org") {
            return 72 * 3600
        }
        if doc.visitedCount >= 3 {
            return 6 * 3600
        }
        return 24 * 3600
    }

    /// Returns true when the URL is not yet indexed or its adaptive recrawl window has elapsed.
    func shouldRecrawl(url: String, now: TimeInterval = Date().timeIntervalSince1970) -> Bool {
        guard let canonical = Self.canonicalizeURL(url) else { return false }
        let id = Self.docId(for: canonical)
        lock.lock()
        let existing = documentsById[id]
        lock.unlock()
        guard let doc = existing else { return true }
        return (now - doc.crawledAt) >= adaptiveRecrawlInterval(for: doc)
    }

    /// Background idle spidering: politely fetches unvisited outbound primary-source links
    /// from already-indexed documents. Strictly skipped in Private Mode.
    @discardableResult
    func runIdleSpiderPass(into core: ElysiumCore, maxPages: Int = 4, timeoutPerFetch: TimeInterval = 3.0, isPrivate: Bool = false) -> Int {
        guard !isPrivate, maxPages > 0 else { return 0 }
        let candidates: [String]
        lock.lock()
        var out: [String] = []
        var seen = Set<String>()
        for doc in documentsById.values.sorted(by: { $0.crawledAt > $1.crawledAt }).prefix(25) {
            for link in doc.links {
                guard let canon = Self.canonicalizeURL(link),
                      let host = URL(string: canon)?.host,
                      Self.isPrimarySourceHost(host),
                      documentsById[Self.docId(for: canon)] == nil,
                      seen.insert(canon).inserted else { continue }
                out.append(canon)
                if out.count >= maxPages * 2 { break }
            }
            if out.count >= maxPages * 2 { break }
        }
        candidates = out
        lock.unlock()

        var crawled = 0
        for candidate in candidates.prefix(maxPages) {
            if !shouldRecrawl(url: candidate) { continue }
            guard let url = URL(string: candidate),
                  let host = url.host?.lowercased(),
                  fetchRobotsRules(for: url).allows(url.path) else { continue }
            guard let html = fetchHTTPText(url, timeout: timeoutPerFetch) else { continue }
            let meta = Self.extractMetadata(in: html, baseURL: url)
            let text = Self.cleanWhitespace(Self.stripHTML(html))
            guard text.count >= 120 else { continue }
            let title = (meta.title?.isEmpty == false) ? (meta.title ?? host) : host
            let links = Self.extractLinks(in: html, baseURL: url)
            let doc = OrganicDocument(
                id: Self.docId(for: candidate),
                url: candidate,
                title: title,
                text: String(text.prefix(12_000)),
                snippet: String(((meta.description?.isEmpty == false) ? (meta.description ?? text) : text).prefix(260)),
                path: "ElysiumX2/IdleSpider/\(host)",
                field: Self.inferField(url: candidate, title: title, text: text),
                source: "elysiumx2-idle-spider",
                links: Array(links.prefix(24)),
                crawledAt: Date().timeIntervalSince1970,
                visitedCount: 0,
                publishedAt: meta.publishedAt,
                headings: meta.headings.isEmpty ? nil : meta.headings
            )
            lock.lock()
            let stored = upsertDocumentLocked(doc)
            lock.unlock()
            core.ingest(stored.toCoreDoc())
            crawled += 1
            MetadataCorrelationEngine.shared.shardOwner = self
            MetadataCorrelationEngine.shared.attachStorage(shardDirectory)
            MetadataCorrelationEngine.shared.harvest(query: stored.title, urls: [candidate], core: core, crawler: self, privateMode: false, maxUrls: 1, bodies: [candidate: html])
        }
        if crawled > 0 {
            saveToDisk()
        }
        return crawled
    }

    func startIdleSpider(into core: ElysiumCore, intervalSeconds: TimeInterval = 240, isPrivateProvider: @escaping () -> Bool = { false }) {
        stopIdleSpider()
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .background))
        let secs = max(30, Int(intervalSeconds))
        timer.schedule(deadline: .now() + .seconds(secs), repeating: .seconds(secs))
        timer.setEventHandler { [weak self, weak core] in
            guard let self, let core else { return }
            if isPrivateProvider() { return }
            _ = self.runIdleSpiderPass(into: core, maxPages: 3, timeoutPerFetch: 3.0, isPrivate: false)
        }
        idleSpiderTimer = timer
        timer.resume()
    }

    func stopIdleSpider() {
        idleSpiderTimer?.cancel()
        idleSpiderTimer = nil
    }

    private func fetchHTTPText(_ url: URL, timeout: TimeInterval) -> String? {
        if let host = url.host {
            enforcePoliteRateLimit(forHost: host)
        }
        let session = Self.sharedCrawlSession
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: timeout)
        Self.applyAntiMetadataHeaders(to: &req, userAgent: Self.normalizedUserAgent)
        req.setValue("text/html,application/xhtml+xml,application/xml,application/json,text/plain;q=0.9", forHTTPHeaderField: "Accept")

        let sem = DispatchSemaphore(value: 0)
        let bodyBox = LockedBox<String?>(nil)
        let task = session.dataTask(with: req) { data, response, _ in
            defer { sem.signal() }
            guard let http = response as? HTTPURLResponse,
                  (200..<300).contains(http.statusCode),
                  let data else { return }
            let ct = http.value(forHTTPHeaderField: "Content-Type")
            guard Self.isAllowedTextContentType(ct) else { return }
            if let lenStr = http.value(forHTTPHeaderField: "Content-Length"),
               let len = Int(lenStr), len > 2_097_152 {
                return
            }
            let rawBytes: Data = (data.count >= 2 && data[data.startIndex] == 0x1f && data[data.index(after: data.startIndex)] == 0x8b) ? (GzipCodec.decompress(data) ?? data) : data
            let capped = rawBytes.count > Self.maxResponseBytes ? rawBytes.prefix(Self.maxResponseBytes) : rawBytes
            bodyBox.set(String(data: capped, encoding: .utf8) ?? String(decoding: capped, as: UTF8.self))
        }
        task.resume()
        if sem.wait(timeout: .now() + timeout + 0.4) == .timedOut {
            task.cancel()
        }
        return bodyBox.get()
    }

    // MARK: - Query-Driven Hybrid Multi-Source + Common Crawl CDX + Primary-Source + Sitemap Crawler

    static func isExternalWebURL(_ raw: String) -> Bool {
        ElysiumCore.isExternalWebURL(raw)
    }

    static func isPrimarySourceHost(_ host: String) -> Bool {
        let low = host.lowercased()
        for noise in directoryOrSocialHosts {
            if low == noise || low.hasSuffix(".\(noise)") { return false }
        }
        return !low.isEmpty && low != "elysium.local"
    }

    private static let ccIndexLock = NSLock()
    private static var _cachedCCEndpoint: String?

    /// Dynamically resolves the latest Common Crawl CDX API endpoint via collinfo.json.
    func resolveCommonCrawlCDXEndpoint(timeout: TimeInterval = 2.0) -> String {
        Self.ccIndexLock.lock()
        if let cached = Self._cachedCCEndpoint {
            Self.ccIndexLock.unlock()
            return cached
        }
        Self.ccIndexLock.unlock()

        let fallback = "https://index.commoncrawl.org/CC-MAIN-2025-13-index"
        guard let url = URL(string: "https://index.commoncrawl.org/collinfo.json"),
              let body = fetchHTTPText(url, timeout: timeout),
              let data = body.data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]],
              let api = arr.first?["cdx-api"] as? String,
              api.hasPrefix("https://") else {
            return fallback
        }
        Self.ccIndexLock.lock()
        Self._cachedCCEndpoint = api
        Self.ccIndexLock.unlock()
        return api
    }

    static func parseOpenLibraryOrganic(_ body: String, query: String) -> [OrganicDocument] {
        guard let data = body.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let docs = json["docs"] as? [[String: Any]] else { return [] }
        let now = Date().timeIntervalSince1970
        var out: [OrganicDocument] = []
        for item in docs.prefix(8) {
            guard let key = item["key"] as? String, !key.isEmpty,
                  let title = item["title"] as? String, !title.isEmpty,
                  let url = canonicalizeURL("https://openlibrary.org\(key)") else { continue }
            let authors = (item["author_name"] as? [String])?.prefix(2).joined(separator: ", ") ?? ""
            let subjects = (item["subject"] as? [String])?.prefix(5).joined(separator: ", ") ?? ""
            let text = cleanWhitespace("\(title). \(authors.isEmpty ? "" : "By \(authors). ")\(subjects.isEmpty ? "OpenLibrary resource for \(query)." : "Topics: \(subjects).")")
            out.append(OrganicDocument(
                id: docId(for: url), url: url, title: cleanWhitespace(title),
                text: text, snippet: String(text.prefix(240)),
                path: "ElysiumX2/OpenLibrary", field: inferField(url: url, title: title, text: text),
                source: "elysiumx2-openlibrary", links: [], crawledAt: now, visitedCount: 0
            ))
        }
        return out
    }

    static func parseDOAJOrganic(_ body: String, query: String) -> [OrganicDocument] {
        guard let data = body.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let results = json["results"] as? [[String: Any]] else { return [] }
        let now = Date().timeIntervalSince1970
        var out: [OrganicDocument] = []
        for item in results.prefix(8) {
            guard let bib = item["bibjson"] as? [String: Any],
                  let title = bib["title"] as? String, !title.isEmpty else { continue }
            let linksArr = bib["link"] as? [[String: Any]] ?? []
            guard let rawURL = linksArr.compactMap({ $0["url"] as? String }).first,
                  let url = canonicalizeURL(rawURL) else { continue }
            let abstractText = (bib["abstract"] as? String) ?? "Open-access scholarly article for \(query)."
            let text = cleanWhitespace("\(title). \(abstractText)")
            out.append(OrganicDocument(
                id: docId(for: url), url: url, title: cleanWhitespace(title),
                text: String(text.prefix(4000)), snippet: String(text.prefix(240)),
                path: "ElysiumX2/DOAJ", field: inferField(url: url, title: title, text: text),
                source: "elysiumx2-doaj", links: [], crawledAt: now, visitedCount: 0
            ))
        }
        return out
    }

    /// #1 Common Crawl CDX open-web discovery (timeout <= 3.5s, ephemeral cookie-free URLSession)
    static func parseCommonCrawlCDX(_ body: String, query: String) -> [OrganicDocument] {
        let now = Date().timeIntervalSince1970
        var out: [OrganicDocument] = []
        var seenHosts = Set<String>()
        for line in body.split(separator: "\n").prefix(20) {
            guard let data = String(line).data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let rawURL = obj["url"] as? String,
                  let canonical = canonicalizeURL(rawURL),
                  let parsed = URL(string: canonical),
                  let host = parsed.host?.lowercased(),
                  isPrimarySourceHost(host) else { continue }
            if !seenHosts.insert(host).inserted { continue }
            let slug = parsed.path
                .replacingOccurrences(of: "/", with: " ")
                .replacingOccurrences(of: "-", with: " ")
                .replacingOccurrences(of: "_", with: " ")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let title = slug.isEmpty ? host : cleanWhitespace("\(slug.capitalized) — \(host)")
            let text = cleanWhitespace("\(title). Open-web document on \(host) discovered via Common Crawl for \(query).")
            out.append(OrganicDocument(
                id: docId(for: canonical),
                url: canonical,
                title: title,
                text: text,
                snippet: String(text.prefix(240)),
                path: "ElysiumX2/CommonCrawl/\(host)",
                field: inferField(url: canonical, title: title, text: query),
                source: "elysiumx2-commoncrawl",
                links: [],
                crawledAt: now,
                visitedCount: 0
            ))
        }
        return out
    }

    private static func commonCrawlPattern(for query: String) -> String? {
        let stop: Set<String> = ["how", "what", "when", "where", "which", "with", "from", "that", "this", "make", "best", "good", "about", "into", "your", "have", "will"]
        let words = query.lowercased()
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { $0.count >= 4 && !stop.contains($0) }
        guard let keyword = words.max(by: { $0.count < $1.count })
            ?? query.lowercased().components(separatedBy: CharacterSet.alphanumerics.inverted).first(where: { $0.count >= 3 }) else {
            return nil
        }
        return "*\(keyword)*"
    }

    @discardableResult
    func crawlForQuery(
        _ query: String,
        into core: ElysiumCore,
        maxHops: Int = 2,
        maxPages: Int = 24,
        timeoutPerFetch: TimeInterval = 3.5,
        isPrivate: Bool = false
    ) -> [OrganicDocument] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }

        // Web-to-Organic correlation: seed/expand the open-web crawl with correlated URLs, primary domains
        // and related keywords discovered from previously harvested website metadata (same or related keywords).
        let metadataEngine = MetadataCorrelationEngine.shared
        metadataEngine.shardOwner = self
        metadataEngine.attachStorage(shardDirectory)
        let correlationExpansion = metadataEngine.expansionFor(trimmed)
        let correlatedSeedBox = LockedBox<[String: String]>([:])
        let correlatedDocsBox = LockedBox<[OrganicDocument]>([])
        let correlatedGroup = DispatchGroup()
        if !correlationExpansion.isEmpty {
            for seed in correlationExpansion.seedUrls.prefix(6) {
                guard let seedURL = URL(string: seed), seedURL.scheme?.lowercased() == "https" else { continue }
                correlatedGroup.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    defer { correlatedGroup.leave() }
                    guard self.robotsAllows(seedURL),
                          let html = self.fetchHTTPText(seedURL, timeout: 2.5) else { return }
                    let host = seedURL.host ?? "web"
                    let docs = self.ingestWebPayload(url: seedURL, payload: html, field: Self.inferField(url: seed, title: trimmed, text: html), path: "Organic/\(host)", into: core, isPrivate: isPrivate)
                    correlatedDocsBox.withLock { $0.append(contentsOf: docs) }
                    if let canon = Self.canonicalizeURL(seed) {
                        correlatedSeedBox.withLock { $0[canon] = html }
                    }
                }
            }
            // Related keywords discovered from prior scraped metadata broaden open-web discovery.
            for related in correlationExpansion.relatedKeywords.prefix(2) {
                let relatedQuery = "\(trimmed) \(related)"
                guard let enc = relatedQuery.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) else { continue }
                correlatedGroup.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    defer { correlatedGroup.leave() }
                    guard let url = URL(string: "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=\(enc)&utf8=&format=json&srlimit=6"),
                          let body = self.fetchHTTPText(url, timeout: 2.5) else { return }
                    let docs = Self.parseWikipediaOrganic(body, query: relatedQuery).filter { Self.isExternalWebURL($0.url) }
                    correlatedDocsBox.withLock { $0.append(contentsOf: docs) }
                }
            }
        }

        var allowed = CharacterSet.urlQueryAllowed
        allowed.remove(charactersIn: "&+=?")
        let encoded = trimmed.addingPercentEncoding(withAllowedCharacters: allowed) ?? trimmed
        let queryTerms = Set(trimmed.lowercased().components(separatedBy: CharacterSet.alphanumerics.inverted).filter { $0.count >= 3 })

        let hop1Box = LockedBox<(docs: [OrganicDocument], gopher: Int, web: Int)>(([], 0, 0))
        let group = DispatchGroup()

        var httpSources: [(String, String, (String) -> [OrganicDocument])] = [
            ("wikipedia", "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=\(encoded)&utf8=&format=json&srlimit=12", { Self.parseWikipediaOrganic($0, query: trimmed) }),
            ("wikidata", "https://www.wikidata.org/w/api.php?action=wbsearchentities&search=\(encoded)&language=en&format=json&limit=8", { Self.parseWikidataOrganic($0, query: trimmed) }),
            ("archive", "https://archive.org/advancedsearch.php?q=\(encoded)&fl%5B%5D=identifier&fl%5B%5D=title&fl%5B%5D=description&rows=10&output=json", { Self.parseArchiveOrganic($0, query: trimmed) }),
            ("stackexchange", "https://api.stackexchange.com/2.3/search/advanced?order=desc&sort=relevance&q=\(encoded)&site=stackoverflow&pagesize=8", { Self.parseStackExchangeOrganic($0, query: trimmed) }),
            ("hn-open", "https://hn.algolia.com/api/v1/search?query=\(encoded)&hitsPerPage=12", { Self.parseHNOrganic($0, query: trimmed) }),
            ("reddit-json", "https://www.reddit.com/search.json?q=\(encoded)&limit=8&sort=relevance", { Self.parseRedditOrganic($0, query: trimmed) }),
        ]

        // Broad open-web knowledge APIs (OpenLibrary + DOAJ)
        httpSources.append(("openlibrary", "https://openlibrary.org/search.json?q=\(encoded)&limit=8", { Self.parseOpenLibraryOrganic($0, query: trimmed) }))
        httpSources.append(("doaj", "https://doaj.org/api/search/articles/\(encoded)?pageSize=8", { Self.parseDOAJOrganic($0, query: trimmed) }))

        // #1 Dynamic Common Crawl CDX open-web discovery via collinfo.json (timeout <= 3.5s)
        if let ccPattern = Self.commonCrawlPattern(for: trimmed),
           let ccEncoded = ccPattern.addingPercentEncoding(withAllowedCharacters: allowed) {
            let cdxBase = self.resolveCommonCrawlCDXEndpoint(timeout: 2.0)
            let ccURL = "\(cdxBase)?url=\(ccEncoded)&output=json&limit=12&filter=status:200&filter=mime:text/html"
            httpSources.append(("commoncrawl-cdx", ccURL, { Self.parseCommonCrawlCDX($0, query: trimmed) }))
        }

        // Hop 1A: Open-web APIs, Common Crawl CDX & feeds (ephemeral, cookie-free)
        for (_, urlStr, parser) in httpSources {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                guard let url = URL(string: urlStr),
                      let body = self.fetchHTTPText(url, timeout: min(timeoutPerFetch, 3.5)) else { return }
                let docs = parser(body).filter { Self.isExternalWebURL($0.url) }
                if !docs.isEmpty {
                    hop1Box.withLock {
                        $0.docs.append(contentsOf: docs)
                        $0.web += docs.count
                    }
                }
            }
        }

        // Hop 1B: Live RFC 1436 Gopher TCP/70 query (Veronica-2)
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            defer { group.leave() }
            if let resp = Self.fetchGopher(host: "gopher.floodgap.com", port: 70, selector: "/v2/vs\t\(trimmed)", timeout: min(timeoutPerFetch, 3.0)) {
                let gDocs = self.extractGopherQueryDocs(resp: resp, query: trimmed)
                if !gDocs.isEmpty {
                    hop1Box.withLock {
                        $0.docs.append(contentsOf: gDocs)
                        $0.gopher += gDocs.count
                    }
                }
            }
        }

        _ = group.wait(timeout: .now() + min(timeoutPerFetch, 3.5) + 1.2)

        var seenURLs = Set<String>()
        var allDocs: [OrganicDocument] = []
        let hop1 = hop1Box.get()
        for doc in hop1.docs where seenURLs.insert(doc.url).inserted {
            if isPrivate {
                allDocs.append(doc)
                core.ingest(doc.toCoreDoc())
            } else {
                lock.lock()
                let stored = upsertDocumentLocked(doc)
                lock.unlock()
                allDocs.append(stored)
                core.ingest(stored.toCoreDoc())
            }
        }

        // Hop 2: #2 Primary-source external link extraction + #3 Robots-compliant sitemap.xml discovery
        if maxHops >= 2, !allDocs.isEmpty {
            let wikiOrDirTargets = allDocs
                .filter { $0.url.hasPrefix("https://") && ($0.url.contains("wikipedia.org") || $0.url.contains("archive.org")) }
                .prefix(2)
                .compactMap { URL(string: $0.url) }

            let primaryTargets = allDocs
                .filter { $0.url.hasPrefix("https://") && Self.isPrimarySourceHost(URL(string: $0.url)?.host ?? "") }
                .prefix(2)
                .compactMap { URL(string: $0.url) }

            let hop2URLBox = LockedBox<[URL]>([])
            let hop2Group = DispatchGroup()

            // #2 Extract external primary-source reference URLs from Wikipedia/directory pages
            for target in wikiOrDirTargets {
                hop2Group.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer { hop2Group.leave() }
                    guard self.robotsAllows(target),
                          let html = self.fetchHTTPText(target, timeout: min(timeoutPerFetch, 2.5)) else { return }
                    let fetched = self.ingestWebPayload(url: target, payload: html, field: Self.inferField(url: target.absoluteString, title: trimmed, text: html), path: "ElysiumX2/Web/\(target.host ?? "web")", into: core, isPrivate: isPrivate)
                    var outbound: [URL] = []
                    for doc in fetched {
                        for link in doc.links {
                            guard let u = URL(string: link),
                                  let scheme = u.scheme?.lowercased(), scheme == "https",
                                  let h = u.host?.lowercased(),
                                  Self.isPrimarySourceHost(h) else { continue }
                            outbound.append(u)
                        }
                    }
                    hop2URLBox.withLock { $0.append(contentsOf: outbound.prefix(4)) }
                }
            }

            // #3 Robots-compliant sitemap.xml discovery on newly encountered primary domains
            for primary in primaryTargets {
                hop2Group.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer { hop2Group.leave() }
                    let smURLs = self.discoverSitemapURLs(for: primary, queryTerms: queryTerms, maxURLs: 2, timeout: 1.8)
                    if !smURLs.isEmpty {
                        hop2URLBox.withLock { $0.append(contentsOf: smURLs) }
                    }
                }
            }

            _ = hop2Group.wait(timeout: .now() + 2.8)

            let hop2Links = Array(hop2URLBox.get().filter { seenURLs.insert($0.absoluteString).inserted }.prefix(min(5, max(0, maxPages))))
            let hop2DocsBox = LockedBox<[OrganicDocument]>([])
            let fetchGroup = DispatchGroup()
            for linkURL in hop2Links {
                fetchGroup.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer { fetchGroup.leave() }
                    guard self.robotsAllows(linkURL),
                          let html = self.fetchHTTPText(linkURL, timeout: min(timeoutPerFetch, 2.5)) else { return }
                    let docs = self.ingestWebPayload(url: linkURL, payload: html, field: Self.inferField(url: linkURL.absoluteString, title: trimmed, text: html), path: "ElysiumX2/Primary/\(linkURL.host ?? "web")", into: core, isPrivate: isPrivate)
                    hop2DocsBox.withLock { $0.append(contentsOf: docs) }
                }
            }
            _ = fetchGroup.wait(timeout: .now() + 2.8)
            allDocs.append(contentsOf: hop2DocsBox.get())
        }

        if !correlationExpansion.isEmpty {
            _ = correlatedGroup.wait(timeout: .now() + 3.2)
            for doc in correlatedDocsBox.get() where seenURLs.insert(doc.url).inserted {
                if isPrivate {
                    allDocs.append(doc)
                    core.ingest(doc.toCoreDoc())
                } else {
                    lock.lock()
                    let stored = upsertDocumentLocked(doc)
                    lock.unlock()
                    allDocs.append(stored)
                    core.ingest(stored.toCoreDoc())
                }
            }
        }

        if !isPrivate && !allDocs.isEmpty {
            saveToDisk()
        }

        // Harvest structured metadata from the external URLs this open-web crawl surfaced
        // (stateless, cookie-free, 2.5 s per-host timeout, 256 KB cap). Private Mode never persists.
        let harvestUrls = allDocs.map(\.url).filter { $0.hasPrefix("http") }
        if !harvestUrls.isEmpty {
            metadataEngine.harvest(
                query: trimmed,
                urls: harvestUrls,
                core: core,
                crawler: self,
                privateMode: isPrivate,
                maxUrls: 12,
                overallBudget: 4.0,
                bodies: correlatedSeedBox.get()
            )
            if !isPrivate { loadInto(core) }
        }

        lock.lock()
        let edges = documentsById.values.reduce(0) { $0 + $1.links.count }
        lastCrawlStats = (allDocs.count, hop1.gopher, hop1.web, edges)
        lock.unlock()
        return allDocs
    }

    private func extractGopherQueryDocs(resp: GopherResponse, query: String) -> [OrganicDocument] {
        var out: [OrganicDocument] = []
        for item in resp.items.prefix(10) {
            guard let raw = item.gopherURL, let url = Self.canonicalizeURL(raw) else { continue }
            let title = Self.cleanWhitespace(item.display)
            guard title.count >= 4 else { continue }
            out.append(OrganicDocument(
                id: Self.docId(for: url),
                url: url,
                title: title,
                text: "\(title). Directory resource matching \(query) on \(item.host).",
                snippet: "Directory resource on \(item.host): \(title)",
                path: "ElysiumX2/Directory/\(item.host)",
                field: Self.inferField(url: url, title: title, text: query),
                source: "elysiumx2-organic",
                links: [],
                crawledAt: Date().timeIntervalSince1970,
                visitedCount: 0
            ))
        }
        return out
    }

    private static func parseWikipediaOrganic(_ body: String, query: String) -> [OrganicDocument] {
        guard let data = body.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let q = json["query"] as? [String: Any],
              let rows = q["search"] as? [[String: Any]] else { return [] }
        let now = Date().timeIntervalSince1970
        return rows.compactMap { row in
            guard let title = row["title"] as? String, !title.isEmpty else { return nil }
            let slug = title.replacingOccurrences(of: " ", with: "_").addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? title
            guard let url = canonicalizeURL("https://en.wikipedia.org/wiki/\(slug)") else { return nil }
            let snip = cleanWhitespace(stripHTML(row["snippet"] as? String ?? title))
            return OrganicDocument(
                id: docId(for: url),
                url: url,
                title: title,
                text: "\(title). \(snip)",
                snippet: String(snip.prefix(240)),
                path: "ElysiumX2/Web/en.wikipedia.org",
                field: inferField(url: url, title: title, text: snip),
                source: "elysiumx2-organic",
                links: [],
                crawledAt: now,
                visitedCount: 0
            )
        }
    }

    private static func parseWikidataOrganic(_ body: String, query: String) -> [OrganicDocument] {
        guard let data = body.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let rows = json["search"] as? [[String: Any]] else { return [] }
        let now = Date().timeIntervalSince1970
        return rows.compactMap { row in
            guard let id = row["id"] as? String else { return nil }
            let label = (row["label"] as? String) ?? id
            let desc = (row["description"] as? String) ?? ""
            let rawURL = (row["concepturi"] as? String) ?? "https://www.wikidata.org/wiki/\(id)"
            guard let url = canonicalizeURL(rawURL) else { return nil }
            let text = cleanWhitespace("\(label). \(desc)")
            return OrganicDocument(
                id: docId(for: url),
                url: url,
                title: label,
                text: text,
                snippet: String(desc.isEmpty ? label : desc).prefix(240).description,
                path: "ElysiumX2/Web/www.wikidata.org",
                field: inferField(url: url, title: label, text: desc),
                source: "elysiumx2-organic",
                links: [],
                crawledAt: now,
                visitedCount: 0
            )
        }
    }

    private static func parseArchiveOrganic(_ body: String, query: String) -> [OrganicDocument] {
        guard let data = body.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let response = json["response"] as? [String: Any],
              let rows = response["docs"] as? [[String: Any]] else { return [] }
        let now = Date().timeIntervalSince1970
        return rows.compactMap { row in
            guard let id = row["identifier"] as? String, !id.isEmpty,
                  let url = canonicalizeURL("https://archive.org/details/\(id)") else { return nil }
            let title = (row["title"] as? String) ?? id
            let desc: String
            if let d = row["description"] as? String { desc = d }
            else if let arr = row["description"] as? [String] { desc = arr.joined(separator: " ") }
            else { desc = title }
            let cleanDesc = cleanWhitespace(stripHTML(desc))
            return OrganicDocument(
                id: docId(for: url),
                url: url,
                title: cleanWhitespace(title),
                text: String("\(title). \(cleanDesc)".prefix(4000)),
                snippet: String(cleanDesc.prefix(240)),
                path: "ElysiumX2/Web/archive.org",
                field: inferField(url: url, title: title, text: cleanDesc),
                source: "elysiumx2-organic",
                links: [],
                crawledAt: now,
                visitedCount: 0
            )
        }
    }

    private static func parseStackExchangeOrganic(_ body: String, query: String) -> [OrganicDocument] {
        guard let data = body.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let rows = json["items"] as? [[String: Any]] else { return [] }
        let now = Date().timeIntervalSince1970
        return rows.compactMap { row in
            guard let title = row["title"] as? String,
                  let rawLink = row["link"] as? String,
                  let link = canonicalizeURL(rawLink) else { return nil }
            let tags = (row["tags"] as? [String] ?? []).joined(separator: ", ")
            let cleanTitle = cleanWhitespace(decodeEntities(title))
            let snip = tags.isEmpty ? cleanTitle : "\(cleanTitle) · Topics: \(tags)"
            return OrganicDocument(
                id: docId(for: link),
                url: link,
                title: cleanTitle,
                text: snip,
                snippet: String(snip.prefix(240)),
                path: "ElysiumX2/Web/stackoverflow.com",
                field: inferField(url: link, title: cleanTitle, text: tags),
                source: "elysiumx2-organic",
                links: [],
                crawledAt: now,
                visitedCount: 0
            )
        }
    }

    private static func parseHNOrganic(_ body: String, query: String) -> [OrganicDocument] {
        guard let data = body.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let rows = json["hits"] as? [[String: Any]] else { return [] }
        let now = Date().timeIntervalSince1970
        return rows.compactMap { row in
            let title = (row["title"] as? String) ?? (row["story_title"] as? String) ?? ""
            let oid = row["objectID"] as? String ?? ""
            let rawURL = (row["url"] as? String) ?? (row["story_url"] as? String) ?? (oid.isEmpty ? "" : "https://news.ycombinator.com/item?id=\(oid)")
            guard !title.isEmpty, let url = canonicalizeURL(rawURL) else { return nil }
            let pts = row["points"] as? Int ?? 0
            let com = row["num_comments"] as? Int ?? 0
            let host = URL(string: url)?.host ?? "news.ycombinator.com"
            let snip = "\(title) — Community discussion (\(pts) points, \(com) comments)"
            return OrganicDocument(
                id: docId(for: url),
                url: url,
                title: cleanWhitespace(title),
                text: snip,
                snippet: String(snip.prefix(240)),
                path: "ElysiumX2/Web/\(host)",
                field: inferField(url: url, title: title, text: snip),
                source: "elysiumx2-organic",
                links: [],
                crawledAt: now,
                visitedCount: 0
            )
        }
    }

    private static func parseRedditOrganic(_ body: String, query: String) -> [OrganicDocument] {
        guard let data = body.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let dataObj = json["data"] as? [String: Any],
              let children = dataObj["children"] as? [[String: Any]] else { return [] }
        let now = Date().timeIntervalSince1970
        return children.compactMap { child in
            guard let post = child["data"] as? [String: Any],
                  let title = post["title"] as? String, !title.isEmpty else { return nil }
            let permalink = post["permalink"] as? String ?? ""
            let extURL = post["url"] as? String ?? ""
            let rawURL = isExternalWebURL(extURL) ? extURL : (permalink.isEmpty ? "" : "https://www.reddit.com\(permalink)")
            guard let url = canonicalizeURL(rawURL) else { return nil }
            let selftext = cleanWhitespace(post["selftext"] as? String ?? "")
            let sub = post["subreddit_name_prefixed"] as? String ?? "reddit"
            let bodyText = selftext.isEmpty ? "\(title) (\(sub))" : "\(title). \(selftext)"
            let host = URL(string: url)?.host ?? "www.reddit.com"
            return OrganicDocument(
                id: docId(for: url),
                url: url,
                title: cleanWhitespace(title),
                text: String(bodyText.prefix(4000)),
                snippet: String(bodyText.prefix(240)),
                path: "ElysiumX2/Web/\(host)",
                field: inferField(url: url, title: title, text: bodyText),
                source: "elysiumx2-organic",
                links: [],
                crawledAt: now,
                visitedCount: 0
            )
        }
    }

    // MARK: - #10 Structured Metadata & HTML/Feed Parsing Helpers

    static func extractMetadata(in html: String, baseURL: URL) -> OrganicMetadata {
        let ogTitle = extractMetaContent(attr: "property", value: "og:title", in: html)
        let titleTag = extractTag("title", in: html)
        let title = (ogTitle?.isEmpty == false ? ogTitle : titleTag)

        let metaDesc = extractMetaContent(attr: "name", value: "description", in: html)
        let ogDesc = extractMetaContent(attr: "property", value: "og:description", in: html)
        let desc = (metaDesc?.isEmpty == false ? metaDesc : ogDesc)

        let pubTime = extractMetaContent(attr: "property", value: "article:published_time", in: html)
            ?? extractMetaContent(attr: "name", value: "pubdate", in: html)
            ?? extractMetaContent(attr: "name", value: "publish-date", in: html)

        var canonical: String? = nil
        if let rawCanonical = extractCanonicalLink(in: html),
           let resolved = URL(string: rawCanonical, relativeTo: baseURL)?.absoluteURL.absoluteString {
            canonical = canonicalizeURL(resolved)
        }

        let headings = extractHeadings(in: html)
        return OrganicMetadata(
            title: title,
            description: desc,
            publishedAt: pubTime,
            canonicalURL: canonical,
            headings: headings
        )
    }

    static func extractMetaContent(attr: String, value: String, in html: String) -> String? {
        let patterns = [
            "<meta[^>]+\(attr)=[\"']\(value)[\"'][^>]+content=[\"']([^\"']+)[\"']",
            "<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+\(attr)=[\"']\(value)[\"']"
        ]
        let ns = html as NSString
        for pattern in patterns {
            guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { continue }
            if let m = re.firstMatch(in: html, range: NSRange(location: 0, length: ns.length)) {
                return cleanWhitespace(decodeEntities(ns.substring(with: m.range(at: 1))))
            }
        }
        return nil
    }

    static func extractCanonicalLink(in html: String) -> String? {
        let patterns = [
            #"<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']"#,
            #"<link[^>]+href=["']([^"']+)["'][^>]+rel=["']canonical["']"#
        ]
        let ns = html as NSString
        for pattern in patterns {
            guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { continue }
            if let m = re.firstMatch(in: html, range: NSRange(location: 0, length: ns.length)) {
                return ns.substring(with: m.range(at: 1)).trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        return nil
    }

    static func extractHeadings(in html: String) -> String {
        let pattern = "<h[1-3][^>]*>([\\s\\S]*?)</h[1-3]>"
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return "" }
        let ns = html as NSString
        var parts: [String] = []
        for m in re.matches(in: html, range: NSRange(location: 0, length: ns.length)).prefix(12) {
            let text = cleanWhitespace(stripHTML(ns.substring(with: m.range(at: 1))))
            if !text.isEmpty { parts.append(text) }
        }
        return String(parts.joined(separator: " · ").prefix(500))
    }

    static func parseFeed(_ xml: String, baseURL: URL, field: String, path: String) -> [OrganicDocument] {
        var docs: [OrganicDocument] = []
        let pattern = "<(item|entry)[^>]*>([\\s\\S]*?)</\\1>"
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return [] }
        let ns = xml as NSString
        for match in re.matches(in: xml, range: NSRange(location: 0, length: ns.length)).prefix(20) {
            let block = ns.substring(with: match.range(at: 2))
            let title = cleanWhitespace(stripHTML(extractTag("title", in: block) ?? ""))
            let link = extractTag("link", in: block) ?? extractHrefAttr(in: block) ?? baseURL.absoluteString
            let desc = cleanWhitespace(stripHTML(extractTag("description", in: block) ?? extractTag("summary", in: block) ?? title))
            guard !title.isEmpty, !link.isEmpty else { continue }
            let rawResolved = URL(string: link, relativeTo: baseURL)?.absoluteString ?? link
            guard let resolved = canonicalizeURL(rawResolved) else { continue }
            let baseCanonical = canonicalizeURL(baseURL.absoluteString)
            docs.append(OrganicDocument(
                id: docId(for: resolved),
                url: resolved,
                title: title,
                text: String("\(title). \(desc)".prefix(4000)),
                snippet: String(desc.prefix(240)),
                path: path,
                field: field,
                source: "elysiumx2-feed",
                links: baseCanonical.map { [$0] } ?? [],
                crawledAt: Date().timeIntervalSince1970,
                visitedCount: 0
            ))
        }
        return docs
    }

    static func extractTag(_ tag: String, in text: String) -> String? {
        let pattern = "<\(tag)[^>]*>([\\s\\S]*?)</\(tag)>"
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return nil }
        let ns = text as NSString
        guard let m = re.firstMatch(in: text, range: NSRange(location: 0, length: ns.length)) else { return nil }
        return decodeEntities(ns.substring(with: m.range(at: 1)))
    }

    static func extractHrefAttr(in text: String) -> String? {
        let pattern = #"href=["']([^"']+)["']"#
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return nil }
        let ns = text as NSString
        guard let m = re.firstMatch(in: text, range: NSRange(location: 0, length: ns.length)) else { return nil }
        return ns.substring(with: m.range(at: 1))
    }

    static func extractMetaDescription(in html: String) -> String? {
        extractMetaContent(attr: "name", value: "description", in: html)
            ?? extractMetaContent(attr: "property", value: "og:description", in: html)
    }

    static func extractLinks(in html: String, baseURL: URL) -> [String] {
        let pattern = #"<a[^>]+href=["']([^"'#]+)["']"#
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return [] }
        let ns = html as NSString
        var out: [String] = []
        var seen = Set<String>()
        for m in re.matches(in: html, range: NSRange(location: 0, length: ns.length)).prefix(80) {
            let raw = ns.substring(with: m.range(at: 1))
            guard let resolved = URL(string: raw, relativeTo: baseURL)?.absoluteURL.absoluteString,
                  let canonical = canonicalizeURL(resolved) else { continue }
            if seen.insert(canonical).inserted {
                out.append(canonical)
            }
        }
        return out
    }

    static func normalizeLinks(_ links: [String], baseURL: URL) -> [String] {
        var out: [String] = []
        var seen = Set<String>()
        for raw in links.prefix(40) {
            guard let resolved = URL(string: raw, relativeTo: baseURL)?.absoluteURL.absoluteString,
                  let canonical = canonicalizeURL(resolved) else { continue }
            if seen.insert(canonical).inserted { out.append(canonical) }
        }
        return out
    }

    static func stripHTML(_ html: String) -> String {
        var s = html
        for tag in ["script", "style", "noscript"] {
            if let re = try? NSRegularExpression(pattern: "<\(tag)[^>]*>[\\s\\S]*?</\(tag)>", options: [.caseInsensitive]) {
                s = re.stringByReplacingMatches(in: s, range: NSRange(location: 0, length: (s as NSString).length), withTemplate: " ")
            }
        }
        if let re = try? NSRegularExpression(pattern: "<[^>]+>", options: []) {
            s = re.stringByReplacingMatches(in: s, range: NSRange(location: 0, length: (s as NSString).length), withTemplate: " ")
        }
        return decodeEntities(s)
    }

    static func decodeEntities(_ value: String) -> String {
        value
            .replacingOccurrences(of: "&amp;", with: "&")
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
            .replacingOccurrences(of: "&quot;", with: "\"")
            .replacingOccurrences(of: "&#39;", with: "'")
            .replacingOccurrences(of: "&nbsp;", with: " ")
    }

    static func cleanWhitespace(_ value: String) -> String {
        value.replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func docId(for url: String) -> String {
        let hash = VaultCrypto.sha3_256(Data(url.utf8)).hex
        return "org-\(hash.prefix(16))"
    }

    static func inferField(url: String, title: String, text: String) -> String {
        let lower = (url + " " + title + " " + text.prefix(400)).lowercased()
        if lower.contains("tls") || lower.contains("crypto") || lower.contains("security") || lower.contains("quantum") { return "security" }
        if lower.contains("dns") || lower.contains("rfc") || lower.contains("tcp") || lower.contains("network") { return "networking" }
        if lower.contains("bm25") || lower.contains("index") || lower.contains("algorithm") || lower.contains("search") { return "computer-science" }
        return "web"
    }
}
