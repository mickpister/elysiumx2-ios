import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Network)
import Network
#endif

struct DnsAnchorResult {
    let name: String
    let status: String
    let records: [String]
}

enum DnsAnchor {
    static let dohEndpoints = [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
        "https://dns.quad9.net:5053/dns-query",
    ]
    static let resolvers = [
        "1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222", "94.140.14.14",
        "76.76.2.0", "45.90.28.0", "194.242.2.2", "185.228.168.9", "8.26.56.26",
        "64.6.64.6", "84.200.69.80", "4.2.2.1", "76.76.19.19", "156.154.70.1",
    ]

    static func lookup(host: String, expectedChildSha3: String, advertised: String?, override: ((String) -> [String])? = nil) -> DnsAnchorResult {
        let name = CertbotWire.anchorName(host: host, advertised: advertised)
        let records = override?(name) ?? lookupTxt(name)
        if records.isEmpty { return DnsAnchorResult(name: name, status: "unconfigured", records: records) }
        let hashes = records.compactMap(childHash)
        if hashes.isEmpty { return DnsAnchorResult(name: name, status: "unconfigured", records: records) }
        let expected = expectedChildSha3.lowercased()
        let mismatch = hashes.contains { $0 != expected }
        return DnsAnchorResult(name: name, status: mismatch ? "mismatch" : "verified", records: records)
    }

    static func parseFields(_ records: [String]) -> [String: String] {
        var fields: [String: String] = [:]
        for record in records {
            if let bare = childHash(record), !record.contains("=") { fields["child_dsa_sha3"] = bare }
            for token in record.split(whereSeparator: { $0.isWhitespace || $0 == ";" }) {
                guard let idx = token.firstIndex(of: "="), idx != token.startIndex else { continue }
                let key = String(token[..<idx]).lowercased()
                let value = String(token[token.index(after: idx)...]).trimmingCharacters(in: .whitespaces)
                if !value.isEmpty { fields[key] = value }
            }
        }
        return fields
    }

    static func quorumFromAnswers(_ answers: [[String]]) -> (records: [String], quorum: String, answered: Int) {
        let nonempty = answers.filter { !$0.isEmpty }
        if nonempty.isEmpty { return ([], "none", 0) }
        var counts: [String: (Int, [String])] = [:]
        for records in nonempty {
            let key = records.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }.sorted().joined(separator: "\n")
            if let current = counts[key] { counts[key] = (current.0 + 1, current.1) }
            else { counts[key] = (1, records) }
        }
        let best = counts.values.max { $0.0 < $1.0 } ?? (0, [])
        if best.0 * 2 <= nonempty.count { return ([], "split", nonempty.count) }
        return (best.1, "ok", nonempty.count)
    }

    private static func queryDoh(endpoint: String, name: String, completion: @escaping (Bool, [String]) -> Void) {
        guard let url = URL(string: endpoint) else { completion(false, []); return }
        let txid = UInt16.random(in: 0...UInt16.max)
        let packet = encodeTxtQuery(name, txid: txid)
        var request = URLRequest(url: url, timeoutInterval: 1.5)
        request.httpMethod = "POST"
        request.httpBody = packet
        request.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        request.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        URLSession.shared.dataTask(with: request) { data, response, _ in
            guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode), let data else {
                completion(false, [])
                return
            }
            completion(true, parseTxt(data, expectedTxid: txid))
        }.resume()
    }

    static func lookupQuorum(name: String, override: ((String) -> [String])? = nil) -> (records: [String], quorum: String, answered: Int) {
        if let override {
            let records = override(name)
            return (records, records.isEmpty ? "none" : "ok", records.isEmpty ? 0 : 1)
        }
        // F12: Authenticated DoH primary with TXID-validated UDP fallback only when DoH is unreachable
        let dohGroup = DispatchGroup()
        let dohLock = NSLock()
        var dohReachable = false
        var dohAnswers: [[String]] = []
        for endpoint in dohEndpoints {
            dohGroup.enter()
            queryDoh(endpoint: endpoint, name: name) { ok, records in
                dohLock.lock()
                if ok { dohReachable = true }
                dohAnswers.append(records)
                dohLock.unlock()
                dohGroup.leave()
            }
        }
        _ = dohGroup.wait(timeout: .now() + 2)
        if dohReachable {
            return quorumFromAnswers(dohAnswers)
        }

        let group = DispatchGroup()
        let lock = NSLock()
        var answers: [[String]] = []
        for ip in resolvers {
            group.enter()
            let txid = UInt16.random(in: 0...UInt16.max)
            let packet = encodeTxtQuery(name, txid: txid)
            query(ip: ip, packet: packet, expectedTxid: txid) { records in
                lock.lock()
                answers.append(records)
                lock.unlock()
                group.leave()
            }
        }
        _ = group.wait(timeout: .now() + 2)
        return quorumFromAnswers(answers)
    }

    static func childHash(_ record: String) -> String? {
        if let match = record.range(of: #"(?:child_dsa_sha3|sha3)=([0-9a-fA-F]{64})"#, options: .regularExpression) {
            let text = String(record[match])
            return String(text.split(separator: "=").last ?? "").lowercased()
        }
        let trimmed = record.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.range(of: #"^[0-9a-fA-F]{64}$"#, options: .regularExpression) != nil { return trimmed.lowercased() }
        return nil
    }

    static func lookupTxt(_ name: String) -> [String] {
        lookupQuorum(name: name).records
    }

    private static func query(ip: String, packet: Data, expectedTxid: UInt16, completion: @escaping ([String]) -> Void) {
        #if canImport(Network)
        let connection = NWConnection(host: NWEndpoint.Host(ip), port: 53, using: .udp)
        var finished = false
        let finish: ([String]) -> Void = { records in
            if finished { return }
            finished = true
            completion(records)
            connection.cancel()
        }
        connection.stateUpdateHandler = { state in
            if case .ready = state {
                connection.send(content: packet, completion: .contentProcessed { _ in
                    connection.receive(minimumIncompleteLength: 12, maximumLength: 512) { data, _, _, _ in
                        finish(data.map { parseTxt($0, expectedTxid: expectedTxid) } ?? [])
                    }
                })
            } else if case .failed = state {
                finish([])
            }
        }
        connection.start(queue: .global())
        DispatchQueue.global().asyncAfter(deadline: .now() + 1.5) { finish([]) }
        #else
        completion([])
        #endif
    }

    static func encodeTxtQuery(_ name: String, txid: UInt16 = UInt16.random(in: 0...UInt16.max)) -> Data {
        var data = Data([UInt8((txid >> 8) & 0xff), UInt8(txid & 0xff), 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        for label in name.split(separator: ".") {
            data.append(UInt8(label.count))
            data.append(contentsOf: label.utf8)
        }
        data.append(contentsOf: [0x00, 0x00, 0x10, 0x00, 0x01])
        return data
    }

    static func parseTxt(_ data: Data, expectedTxid: UInt16? = nil) -> [String] {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return [] }
        if let expectedTxid {
            let rxTxid = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
            if rxTxid != expectedTxid { return [] }
        }
        let qd = Int(bytes[4]) << 8 | Int(bytes[5])
        let an = Int(bytes[6]) << 8 | Int(bytes[7])
        var offset = 12
        for _ in 0..<qd { offset = skipName(bytes, offset) + 4 }
        var out: [String] = []
        for _ in 0..<an {
            offset = skipName(bytes, offset)
            guard offset + 10 <= bytes.count else { break }
            let type = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
            let rdlen = Int(bytes[offset + 8]) << 8 | Int(bytes[offset + 9])
            offset += 10
            let end = min(bytes.count, offset + rdlen)
            if type == 16 {
                var cursor = offset
                var text = ""
                while cursor < end {
                    let len = Int(bytes[cursor])
                    cursor += 1
                    if cursor + len > end { break }
                    text += String(bytes: bytes[cursor..<(cursor + len)], encoding: .utf8) ?? ""
                    cursor += len
                }
                if !text.isEmpty { out.append(text) }
            }
            offset = end
        }
        return out
    }

    private static func skipName(_ bytes: [UInt8], _ start: Int) -> Int {
        var offset = start
        var guardCount = 0
        while guardCount < 128 && offset < bytes.count {
            let len = Int(bytes[offset])
            if len == 0 { return offset + 1 }
            if len & 0xc0 == 0xc0 { return offset + 2 }
            offset += 1 + len
            guardCount += 1
        }
        return offset
    }
}
