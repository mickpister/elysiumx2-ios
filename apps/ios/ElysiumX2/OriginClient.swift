import Foundation
import Network
import Security
import WebKit

struct OriginResponse {
    let status: Int
    let headers: [String: String]
    let body: Data
    let mime: String
    let tlsVersion: String
    let finalUrl: String

    init(status: Int, headers: [String: String], body: Data, mime: String, tlsVersion: String, finalUrl: String = "") {
        self.status = status
        self.headers = headers
        self.body = body
        self.mime = mime
        self.tlsVersion = tlsVersion
        self.finalUrl = finalUrl
    }
}

struct TLSProbe {
    let version: String
    let pkTls: Data
}

/// Fetches HTTP(S) origins through the 15-resolver DNS engine, follows 301/302/303/307/308
/// redirects safely, strips identifying headers, binds the leaf certificate, and seals
/// Set-Cookie values into the Tier-2 vault.
final class OriginClient: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate {
    static let shared = OriginClient()
    static let maxRedirects = 10
    private static let redirectCodes: Set<Int> = [301, 302, 303, 307, 308]

    weak var model: BrowserModel?
    private var session: URLSession!
    private var versions: [Int: String] = [:]
    private var leaves: [Int: Data] = [:]
    private let lock = NSLock()

    private override init() {
        super.init()
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 25
        session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }

    func fetch(url: URL, method: String, headers: [String: String], body: Data?, pageURL: String?, completion: @escaping (OriginResponse?) -> Void) {
        fetchHop(url: url, method: method.uppercased(), headers: headers, body: body, pageURL: pageURL, hop: 0, completion: completion)
    }

    private func fetchHop(url: URL, method: String, headers: [String: String], body: Data?, pageURL: String?, hop: Int, completion: @escaping (OriginResponse?) -> Void) {
        guard let host = url.host?.lowercased(), let model else {
            completion(nil)
            return
        }
        if model.pqc.isFailed(host) {
            completion(nil)
            return
        }
        model.dns.lookup(host) { address in
            guard let address, address != "0.0.0.0" else {
                completion(nil)
                return
            }
            let handleResponse: (OriginResponse?) -> Void = { response in
                guard let response else {
                    completion(nil)
                    return
                }
                let loc = response.headers.first { $0.key.lowercased() == "location" }?.value.trimmingCharacters(in: .whitespacesAndNewlines)
                if Self.redirectCodes.contains(response.status), let loc, !loc.isEmpty, hop < Self.maxRedirects {
                    guard let nextURL = Self.resolveLocation(currentURL: url, location: loc) else {
                        completion(response)
                        return
                    }
                    let nextHeaders = Self.sanitizeRedirectHeaders(headers, from: url, to: nextURL)
                    let (nextMethod, nextBody) = Self.nextMethodAndBody(status: response.status, currentMethod: method, currentBody: body)
                    self.fetchHop(url: nextURL, method: nextMethod, headers: nextHeaders, body: nextBody, pageURL: pageURL, hop: hop + 1, completion: completion)
                    return
                }
                let cleanedHeaders = Self.stripHopByHopHeaders(response.headers)
                completion(OriginResponse(
                    status: response.status,
                    headers: cleanedHeaders,
                    body: response.body,
                    mime: response.mime,
                    tlsVersion: response.tlsVersion,
                    finalUrl: response.finalUrl.isEmpty ? url.absoluteString : response.finalUrl
                ))
            }

            let proceed = { (probe: TLSProbe?) in
                if url.scheme == "https" {
                    guard let probe, !probe.version.isEmpty else {
                        completion(nil)
                        return
                    }
                    let mode = WrapRuntime.modes[host]
                    let allowRotation = mode == nil || mode == "UNIDIRECTIONAL"
                    if !self.bindIfNeeded(host: host, pkTls: probe.pkTls, tlsVersion: probe.version, allowRotation: allowRotation) {
                        completion(nil)
                        return
                    }
                }
                if url.scheme == "https", let probe {
                    let mode = WrapRuntime.modes[host]
                    if mode == "TWO_PARTY_PQC" || mode == "IPFS_EXPIRED", let wrap = WrapRuntime.sessions[host] {
                        self.tunnel(wrap: wrap, url: url, address: address, method: method, headers: headers, body: body, pageURL: pageURL, tlsVersion: probe.version, completion: handleResponse)
                        return
                    }
                    self.perform(url: url, host: host, method: method, headers: headers, body: body, pageURL: pageURL, tlsVersion: probe.version) { resp in
                        guard let resp else {
                            completion(nil)
                            return
                        }
                        let loc = resp.headers.first { $0.key.lowercased() == "location" }?.value
                        if Self.redirectCodes.contains(resp.status), let loc, !loc.isEmpty {
                            handleResponse(resp)
                            return
                        }
                        if mode == nil {
                            let origin = "https://\(host)\(url.port.map { ":\($0)" } ?? "")"
                            WrapRuntime.ensure(session: self.session, origin: origin, host: host, address: address, pkTls: probe.pkTls, port: url.port ?? 443, tlsVersion: probe.version) { wrap in
                                if let wrap {
                                    self.tunnel(wrap: wrap, url: url, address: address, method: method, headers: headers, body: body, pageURL: pageURL, tlsVersion: probe.version, completion: handleResponse)
                                } else if WrapRuntime.modes[host] == "FAIL_CLOSED" {
                                    completion(nil)
                                } else {
                                    handleResponse(resp)
                                }
                            }
                        } else {
                            handleResponse(resp)
                        }
                    }
                    return
                }
                self.perform(url: url, host: host, method: method, headers: headers, body: body, pageURL: pageURL, tlsVersion: probe?.version ?? "", completion: handleResponse)
            }
            if url.scheme == "https" {
                self.probeTLS(host: host, address: address, port: url.port ?? 443, completion: proceed)
            } else {
                proceed(nil)
            }
        }
    }

    private func tunnel(wrap: WrapSession, url: URL, address: String, method: String, headers: [String: String], body: Data?, pageURL: String?, tlsVersion: String, completion: @escaping (OriginResponse?) -> Void) {
        guard let model else {
            completion(nil)
            return
        }
        var clean = Self.sanitize(headers, requestURL: url.absoluteString, pageURL: pageURL)
        if let cookie = model.pqc.recallCookies(host: wrap.host) {
            clean["Cookie"] = cookie
        }
        let path = (url.path.isEmpty ? "/" : url.path) + (url.query.map { "?\($0)" } ?? "")
        WrapRuntime.tunnel(session: session, wrap: wrap, address: address, method: method, path: path, headers: clean, body: body.flatMap { String(data: $0, encoding: .utf8) } ?? "") { json in
            guard let json else {
                completion(nil)
                return
            }
            let status = json["status"] as? Int ?? 200
            var out: [String: String] = [:]
            if let headers = json["headers"] as? [String: String] {
                for (key, value) in headers {
                    if key.lowercased() == "set-cookie" {
                        let pair = value.split(separator: ";", maxSplits: 1).first ?? ""
                        let parts = pair.split(separator: "=", maxSplits: 1)
                        if parts.count == 2 {
                            model.pqc.sealCookie(host: wrap.host, name: String(parts[0]).trimmingCharacters(in: .whitespaces), value: String(parts[1]).trimmingCharacters(in: .whitespaces))
                        }
                        continue
                    }
                    out[key] = value
                }
            }
            let bodyText = json["body"] as? String ?? ""
            let bodyData = Data(base64Encoded: bodyText) ?? Data(bodyText.utf8)
            let mime = out.first { $0.key.lowercased() == "content-type" }?.value ?? "text/html"
            completion(OriginResponse(status: status, headers: out, body: bodyData, mime: mime, tlsVersion: tlsVersion, finalUrl: url.absoluteString))
        }
    }

    private func perform(url: URL, host: String, method: String, headers: [String: String], body: Data?, pageURL: String?, tlsVersion: String, completion: @escaping (OriginResponse?) -> Void) {
        guard let model else {
            completion(nil)
            return
        }
        // Keep real hostname in URLRequest so URLSession sends proper TLS SNI and validates hostname cleanly.
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpBody = (method == "GET" || method == "HEAD") ? nil : body
        let clean = Self.sanitize(headers, requestURL: url.absoluteString, pageURL: pageURL)
        var incomingCookie: String?
        for (key, value) in clean {
            let lower = key.lowercased()
            if lower == "cookie" { incomingCookie = value }
            if lower == "host" || lower == "accept-encoding" || lower == "cookie" { continue }
            request.setValue(value, forHTTPHeaderField: key)
        }
        if WrapRuntime.isPqcWrappedOrigin(host) {
            if let cookie = model.pqc.recallCookies(host: host) {
                request.setValue(cookie, forHTTPHeaderField: "Cookie")
            }
        } else if let cookie = OrdinaryCookieJar.mergedCookieHeader(for: url, incoming: incomingCookie), !cookie.isEmpty {
            // T10 / Wave 2: ordinary sites send their normal cookies (Domain/Path/Secure matched for this URL,
            // merged with any cookie WebKit attached), including on POST form submissions and every redirect hop.
            request.setValue(cookie, forHTTPHeaderField: "Cookie")
        }
        var task: URLSessionDataTask!
        task = session.dataTask(with: request) { data, response, _ in
            guard let http = response as? HTTPURLResponse else {
                completion(nil)
                return
            }
            let taskId = task.taskIdentifier
            var version = tlsVersion
            for _ in 0..<50 {
                self.lock.lock()
                if version.isEmpty { version = self.versions[taskId] ?? model.pqc.tlsVersion(for: host) ?? "" }
                self.lock.unlock()
                if url.scheme != "https" || !version.isEmpty { break }
                Thread.sleep(forTimeInterval: 0.02)
            }
            if url.scheme == "https" {
                guard !version.isEmpty else {
                    completion(nil)
                    return
                }
                self.lock.lock()
                let leaf = self.leaves[taskId] ?? model.pqc.leaf(for: host)
                self.lock.unlock()
                let mode = WrapRuntime.modes[host]
                let allowRotation = mode == nil || mode == "UNIDIRECTIONAL"
                if let leaf, model.pqc.hasSession(host), !allowRotation, !model.pqc.observe(host: host, pkTls: leaf) {
                    completion(nil)
                    return
                }
                self.sealResponseCookies(http, host: host, model: model)
                if !WrapRuntime.isPqcWrappedOrigin(host) { OrdinaryCookieJar.store(response: http, url: url) }
            } else if !WrapRuntime.isPqcWrappedOrigin(host) {
                OrdinaryCookieJar.store(response: http, url: url)
            }
            var out: [String: String] = [:]
            for (key, value) in http.allHeaderFields {
                let name = String(describing: key)
                if name.lowercased() == "set-cookie" { continue }
                out[name] = String(describing: value)
            }
            let mime = http.mimeType ?? "text/html"
            completion(OriginResponse(status: http.statusCode, headers: out, body: data ?? Data(), mime: mime, tlsVersion: version, finalUrl: url.absoluteString))
        }
        task.resume()
    }

    static func resolveLocation(currentURL: URL, location: String) -> URL? {
        let trimmed = location.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let resolved = URL(string: trimmed, relativeTo: currentURL)?.absoluteURL else { return nil }
        guard let scheme = resolved.scheme?.lowercased(), scheme == "http" || scheme == "https" else { return nil }
        return resolved
    }

    static func sanitizeRedirectHeaders(_ headers: [String: String], from: URL, to: URL) -> [String: String] {
        let crossHost = from.host?.lowercased() != to.host?.lowercased()
        var out: [String: String] = [:]
        for (key, value) in headers {
            let lower = key.lowercased()
            if crossHost && (lower == "cookie" || lower == "authorization" || lower == "proxy-authorization" || lower == "referer") {
                continue
            }
            out[key] = value
        }
        return out
    }

    static func nextMethodAndBody(status: Int, currentMethod: String, currentBody: Data?) -> (String, Data?) {
        let verb = currentMethod.uppercased()
        switch status {
        case 303:
            return verb == "HEAD" ? ("HEAD", nil) : ("GET", nil)
        case 301, 302:
            return verb == "POST" ? ("GET", nil) : (verb, currentBody)
        default:
            return (verb, currentBody)
        }
    }

    static func stripHopByHopHeaders(_ headers: [String: String]) -> [String: String] {
        let drop: Set<String> = ["transfer-encoding", "content-encoding", "content-length", "connection", "keep-alive", "location", "set-cookie"]
        var out: [String: String] = [:]
        for (k, v) in headers where !drop.contains(k.lowercased()) {
            out[k] = v
        }
        return out
    }

    private static let allowlistLock = NSLock()
    private static var trustedSelfSignedHosts: Set<String> = []

    static func trustSelfSignedHost(_ host: String) {
        allowlistLock.lock()
        trustedSelfSignedHosts.insert(host.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased())
        allowlistLock.unlock()
    }

    static func revokeSelfSignedHost(_ host: String) {
        allowlistLock.lock()
        trustedSelfSignedHosts.remove(host.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased())
        allowlistLock.unlock()
    }

    static func isTrustedSelfSigned(_ host: String) -> Bool {
        let h = host.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        if h == "elysium.local" || h.hasSuffix(".elysium.local") { return true }
        allowlistLock.lock()
        let allowed = trustedSelfSignedHosts.contains(h)
        allowlistLock.unlock()
        return allowed
    }

    static func evaluateServerTrust(_ trust: SecTrust, host: String) -> Bool {
        if isTrustedSelfSigned(host) { return true }
        let policy = SecPolicyCreateSSL(true, host as CFString)
        SecTrustSetPolicies(trust, policy)
        var error: CFError?
        return SecTrustEvaluateWithError(trust, &error)
    }

    func probeTLS(host: String, address: String, port: Int, completion: @escaping (TLSProbe?) -> Void) {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, host)
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trustRef, complete in
            let trust = sec_trust_copy_ref(trustRef).takeRetainedValue()
            complete(Self.evaluateServerTrust(trust, host: host))
        }, DispatchQueue.global())
        let params = NWParameters(tls: tls)
        let connection = NWConnection(host: NWEndpoint.Host(address), port: NWEndpoint.Port(rawValue: UInt16(port)) ?? 443, using: params)
        let finished = NSLock()
        var done = false
        let finish: (TLSProbe?) -> Void = { probe in
            finished.lock()
            defer { finished.unlock() }
            if done { return }
            done = true
            connection.cancel()
            completion(probe)
        }
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                guard let metadata = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata else {
                    finish(nil)
                    return
                }
                let version = Self.tlsVersion(fromMetadata: metadata.securityProtocolMetadata)
                var leaf: Data?
                sec_protocol_metadata_access_peer_certificate_chain(metadata.securityProtocolMetadata) { certificate in
                    if leaf == nil {
                        let cert = sec_certificate_copy_ref(certificate).takeRetainedValue()
                        if let key = SecCertificateCopyKey(cert), let spki = SecKeyCopyExternalRepresentation(key, nil) as Data? {
                            leaf = spki
                        }
                    }
                }
                if version.isEmpty || leaf == nil { finish(nil) }
                else { finish(TLSProbe(version: version, pkTls: leaf!)) }
            case .failed, .cancelled:
                finish(nil)
            default:
                break
            }
        }
        connection.start(queue: .global())
        DispatchQueue.global().asyncAfter(deadline: .now() + 10) { finish(nil) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        guard let negotiated = metrics.transactionMetrics.last?.negotiatedTLSProtocolVersion else { return }
        let version = Self.tlsName(negotiated)
        lock.lock()
        versions[task.taskIdentifier] = version
        lock.unlock()
        if let host = task.originalRequest?.value(forHTTPHeaderField: "Host") ?? task.originalRequest?.url?.host {
            model?.pqc.rememberTLS(host: host.lowercased(), version: version)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust,
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leafCert = chain.first,
              let key = SecCertificateCopyKey(leafCert),
              let spki = SecKeyCopyExternalRepresentation(key, nil) as Data? else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let host = (task.originalRequest?.value(forHTTPHeaderField: "Host") ?? challenge.protectionSpace.host).lowercased()
        guard let model else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        lock.lock()
        leaves[task.taskIdentifier] = spki
        lock.unlock()
        if model.pqc.isFailed(host) {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let caValid = Self.evaluateServerTrust(trust, host: host)
        if !caValid {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let mode = WrapRuntime.modes[host]
        let allowRotation = mode == nil || mode == "UNIDIRECTIONAL"
        if model.pqc.hasSession(host) && !allowRotation {
            if model.pqc.observe(host: host, pkTls: spki) {
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                completionHandler(.cancelAuthenticationChallenge, nil)
            }
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func bindIfNeeded(host: String, pkTls: Data, tlsVersion: String, allowRotation: Bool = false) -> Bool {
        guard let model else { return false }
        if model.pqc.isFailed(host) { return false }
        var material = [UInt8](pkTls)
        material.append(contentsOf: tlsVersion.utf8)
        material.append(contentsOf: host.utf8)
        let ssTls = Data(Keccak.sha3_256(material))
        return model.pqc.bind(host: host, tlsVersion: tlsVersion, pkTls: pkTls, ssTls: ssTls, allowRotation: allowRotation)
    }

    static func sanitize(_ headers: [String: String], requestURL: String, pageURL: String?) -> [String: String] {
        let requestHost = URL(string: requestURL)?.host?.lowercased()
        let pageHost = pageURL.flatMap { URL(string: $0)?.host?.lowercased() }
        var out: [String: String] = [:]
        for (key, value) in headers {
            let lower = key.lowercased()
            if lower == "x-client-data" || lower == "x-client-data-proto" { continue }
            if lower == "referer" {
                let refererHost = URL(string: value)?.host?.lowercased()
                if let pageHost, let requestHost, pageHost != requestHost { continue }
                if pageHost == nil, let refererHost, let requestHost, refererHost != requestHost { continue }
            }
            out[key] = value
        }
        return out
    }

    static func tlsName(_ version: tls_protocol_version_t) -> String {
        switch version {
        case .TLSv10: return "TLSv1"
        case .TLSv11: return "TLSv1.1"
        case .TLSv12: return "TLSv1.2"
        case .TLSv13: return "TLSv1.3"
        default: return ""
        }
    }

    static func tlsVersion(fromMetadata metadata: sec_protocol_metadata_t) -> String {
        tlsName(sec_protocol_metadata_get_negotiated_tls_protocol_version(metadata))
    }

    private func sealResponseCookies(_ response: HTTPURLResponse, host: String, model: BrowserModel) {
        guard model.pqc.hasSession(host) else { return }
        for (key, value) in response.allHeaderFields where String(describing: key).lowercased() == "set-cookie" {
            let raw = String(describing: value)
            let pair = raw.split(separator: ";", maxSplits: 1).first ?? ""
            let parts = pair.split(separator: "=", maxSplits: 1)
            if parts.count == 2 {
                model.pqc.sealCookie(host: host, name: String(parts[0]).trimmingCharacters(in: .whitespaces), value: String(parts[1]).trimmingCharacters(in: .whitespaces))
            }
        }
    }
}

final class OriginSchemeHandler: NSObject, WKURLSchemeHandler {
    private var activeTasks = Set<ObjectIdentifier>()

    func webView(_ webView: WKWebView, start urlSchemeTask: WKURLSchemeTask) {
        let taskKey = ObjectIdentifier(urlSchemeTask)
        activeTasks.insert(taskKey)
        guard let incoming = urlSchemeTask.request.url,
              var components = URLComponents(url: incoming, resolvingAgainstBaseURL: false) else {
            activeTasks.remove(taskKey)
            urlSchemeTask.didFailWithError(URLError(.badURL))
            return
        }
        components.scheme = incoming.scheme == "elysiumhttps" ? "https" : "http"
        guard let real = components.url else {
            activeTasks.remove(taskKey)
            urlSchemeTask.didFailWithError(URLError(.badURL))
            return
        }
        let method = urlSchemeTask.request.httpMethod ?? "GET"
        var headers: [String: String] = [:]
        for (key, value) in urlSchemeTask.request.allHTTPHeaderFields ?? [:] {
            headers[key] = value
        }
        // Wave 2: pass the real main-document URL so page-scoped decisions see the page, not the subresource.
        let pageURL = urlSchemeTask.request.mainDocumentURL.map { OriginRewrite.display($0) } ?? real.absoluteString
        OriginClient.shared.fetch(url: real, method: method, headers: headers, body: urlSchemeTask.request.httpBody, pageURL: pageURL) { [weak self] result in
            DispatchQueue.main.async {
                guard let self, self.activeTasks.remove(taskKey) != nil else { return }
                guard let result else {
                    urlSchemeTask.didFailWithError(URLError(.cannotLoadFromNetwork))
                    return
                }
                let finalURL: URL
                if !result.finalUrl.isEmpty, let parsed = URL(string: result.finalUrl), let proxied = OriginRewrite.proxied(parsed) {
                    finalURL = proxied
                    if urlSchemeTask.request.mainDocumentURL == incoming || result.mime.contains("html") {
                        OriginClient.shared.model?.pageURL = result.finalUrl
                        OriginClient.shared.model?.omnibox = result.finalUrl
                        OriginClient.shared.model?.refreshLock(result.finalUrl)
                    }
                } else {
                    finalURL = incoming
                }
                let response = HTTPURLResponse(url: finalURL, statusCode: result.status, httpVersion: "HTTP/1.1", headerFields: result.headers)!
                urlSchemeTask.didReceive(response)
                urlSchemeTask.didReceive(result.body)
                urlSchemeTask.didFinish()
            }
        }
    }

    func webView(_ webView: WKWebView, stop urlSchemeTask: WKURLSchemeTask) {
        activeTasks.remove(ObjectIdentifier(urlSchemeTask))
    }
}

enum OriginRewrite {
    static func proxied(_ url: URL) -> URL? {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return nil }
        if components.scheme == "https" { components.scheme = "elysiumhttps" }
        else if components.scheme == "http" { components.scheme = "elysiumhttp" }
        else { return url }
        return components.url
    }

    static func display(_ url: URL) -> String {
        var text = url.absoluteString
        if text.hasPrefix("elysiumhttps://") { text = "https://" + text.dropFirst("elysiumhttps://".count) }
        if text.hasPrefix("elysiumhttp://") { text = "http://" + text.dropFirst("elysiumhttp://".count) }
        return text
    }

    static let bridgeScript = """
    (function(){
      if (window.__elysiumCookieBridge) return;
      window.__elysiumCookieBridge = true;
      function wrappedHost() {
        try { return window.__elysiumWrappedHost === true; } catch (e) { return false; }
      }
      function rewrite(url) {
        try {
          var u = new URL(url, location.href);
          if (u.protocol === 'https:') u.protocol = 'elysiumhttps:';
          if (u.protocol === 'http:') u.protocol = 'elysiumhttp:';
          return u.toString();
        } catch (e) { return url; }
      }
      var originalFetch = window.fetch;
      window.fetch = function(input, init) {
        var url = typeof input === 'string' ? input : (input && input.url) || '';
        if (typeof input === 'string') return originalFetch.call(this, rewrite(url), init);
        return originalFetch.call(this, new Request(rewrite(url), input), init);
      };
      var open = XMLHttpRequest.prototype.open;
      XMLHttpRequest.prototype.open = function(method, url) {
        arguments[1] = rewrite(url);
        return open.apply(this, arguments);
      };
      try {
        var desc = Object.getOwnPropertyDescriptor(HTMLDocument.prototype, 'cookie') || Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
        if (desc && desc.set) {
          Object.defineProperty(document, 'cookie', {
            configurable: true,
            get: function() { return desc.get.call(document); },
            set: function(value) {
              try { webkit.messageHandlers.elysiumCookie.postMessage(String(value)); } catch (e) {}
              // T10: only PQC-wrapped origins move script-set cookies out of the WebKit store.
              if (wrappedHost()) desc.set.call(document, 'elysium_cleared=; Max-Age=0');
              else desc.set.call(document, value);
            }
          });
        }
      } catch (e) {}
    })();
    """
}
