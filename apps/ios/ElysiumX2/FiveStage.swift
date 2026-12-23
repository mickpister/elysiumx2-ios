import Foundation

struct NumberHit {
    let value: Double
    let text: String
    let unit: String
    let year: Bool
    let date: Bool
}

struct TimeFeatures {
    let months: [Int]
    let years: [Int]
    let markers: [String]
    let hasTime: Bool
}

struct Element {
    let id: String
    let text: String
    let kind: String
    let source: String
    let roles: [String]
    let parent: String?
    let tokens: [String]
    let terms: Set<String>
    let entities: Set<String>
    let numbers: [NumberHit]
    let time: TimeFeatures
    let negated: Bool
}

struct PairFeatures {
    let correlation: Double
    let disparity: Double
    let conflict: Double
    let sharedTerms: [String]
    let contradiction: Bool
    let reasons: [String]
    let numeric: [String]
    let temporal: [String]
    let antonyms: [String]
}

struct GridCell {
    let cell: String
    let stage: String
    let dimension: String
    let elements: [String]
    let correlation: Double
    let disparity: Double
    let mass: Double
    let micro: [String: Double]
    let subCells: Int
}

struct FluxResult {
    let state: [Double]
    let iterations: Int
    let delta: Double
    let converged: Bool
}

struct Interpretation {
    let id: String
    let kind: String
    let text: String
    let weightAfter: Double
}

struct FiveStageResult {
    let elements: [Element]
    let pairs: [String: PairFeatures]
    let correlationMatrix: [[Double]]
    let contradictions: [String]
    let disparities: [String]
    let grid: [GridCell]
    let rotations: Int
    let flux: [FluxResult]
    let interpretations: [Interpretation]
    let collapsed: String
    let stageScores: [String: Double]
}

enum Nlp {
    static let stop: Set<String> = [
        "a","an","the","and","or","but","if","then","of","to","in","on","at","by","for","from","with","as","is","are","was","were","be","been","do","does","did","have","has","had","will","would","can","could","may","might","must","i","you","he","she","it","we","they","this","that","these","those","what","which","who","when","where","why","how","not","no","also","very","just",
    ]
    static let negations: Set<String> = ["not","no","never","none","cannot","nothing","without","isn't","aren't","don't","doesn't","didn't","can't"]
    static let antonyms: [(String, String)] = [
        ("increase","decrease"),("higher","lower"),("more","less"),("enable","disable"),("enabled","disabled"),
        ("allow","forbid"),("open","closed"),("start","stop"),("before","after"),("always","never"),
        ("true","false"),("safe","unsafe"),("possible","impossible"),("valid","invalid"),("fast","slow"),
        ("include","exclude"),("accept","reject"),("present","absent"),("compatible","incompatible"),
    ]
    static let months: [String: Int] = ["january":1,"february":2,"march":3,"april":4,"may":5,"june":6,"july":7,"august":8,"september":9,"october":10,"november":11,"december":12]

    static func stem(_ word: String) -> String {
        let w = word.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "'-"))
        if w.count > 4 && w.hasSuffix("ies") { return String(w.dropLast(3)) + "y" }
        for suf in ["ing","ed","es","s"] {
            if w.count > suf.count + 3 && w.hasSuffix(suf) && !w.hasSuffix("ss") { return String(w.dropLast(suf.count)) }
        }
        return w
    }

    static func tokenize(_ text: String) -> [String] {
        let cleaned = text.replacingOccurrences(of: "\u{2019}", with: "'")
        let regex = try! NSRegularExpression(pattern: "[A-Za-z][A-Za-z0-9'\\-]*|\\d+(?:[.,]\\d+)*%?")
        let range = NSRange(cleaned.startIndex..., in: cleaned)
        return regex.matches(in: cleaned, range: range).compactMap { match in
            Range(match.range, in: cleaned).map { String(cleaned[$0]).lowercased() }
        }
    }

    static func contentTerms(_ tokens: [String]) -> Set<String> {
        Set(tokens.filter { !stop.contains($0) && !negations.contains($0) && $0.count > 1 }.map(stem))
    }

    static func splitSentences(_ text: String) -> [String] {
        text.replacingOccurrences(of: "\r", with: "\n").split(separator: "\n", omittingEmptySubsequences: false).flatMap { line -> [String] in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            let stripped = trimmed.replacingOccurrences(of: "^\\s*(?:[-*•]|\\d+[.)])\\s+", with: "", options: .regularExpression)
            return stripped.components(separatedBy: try! NSRegularExpression(pattern: "(?<=[.!?])\\s+(?=[\"'(\\[A-Z0-9])")).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        }
    }

    static func splitClauses(_ sentence: String) -> [String] {
        let pattern = "\\s*(?:;|—|--)\\s*|\\s*,\\s+(?=(?:but|and|or|yet|so|because|although|though|while|whereas|if|unless|however|which|who)\\b)\\s*|\\s+\\b(?:but|because|although|though|whereas|unless|however)\\b\\s+"
        let parts = sentence.components(separatedBy: try! NSRegularExpression(pattern: pattern, options: .caseInsensitive)).map { $0.trimmingCharacters(in: CharacterSet(charactersIn: " ,")) }.filter { !$0.isEmpty }
        return parts.count > 1 ? parts : []
    }

    static func classify(_ text: String, source: String) -> (String, [String]) {
        var roles: [String] = []
        let question = source != "candidate" && (text.trimmingCharacters(in: .whitespaces).hasSuffix("?") || text.range(of: "^\\s*(who|what|when|where|why|how|which|is|are|do|does|can|could|should)\\b", options: [.regularExpression, .caseInsensitive]) != nil)
        let constraint = text.range(of: "\\b(must|shall|should|need to|required|only|never|cannot|can't|at least|at most)\\b", options: [.regularExpression, .caseInsensitive]) != nil
        let kind: String
        if source == "candidate" { kind = "candidate" }
        else if question { kind = "question" }
        else if constraint { kind = "constraint" }
        else if source == "context" { kind = "context" }
        else { kind = "claim" }
        if question { roles.append("question") }
        if constraint { roles.append("constraint") }
        let toks = tokenize(text)
        if toks.contains(where: { negations.contains($0) || $0.hasSuffix("n't") }) { roles.append("negated") }
        if extractTime(text).hasTime { roles.append("temporal") }
        if !extractNumbers(text).isEmpty { roles.append("numeric") }
        return (kind, roles)
    }

    static func extractNumbers(_ text: String) -> [NumberHit] {
        let regex = try! NSRegularExpression(pattern: "(\\d+(?:,\\d{3})*(?:\\.\\d+)?)\\s?([A-Za-z]+)?")
        let lower = text.lowercased()
        let range = NSRange(lower.startIndex..., in: lower)
        return regex.matches(in: lower, range: range).compactMap { match in
            guard let rawRange = Range(match.range(at: 1), in: lower) else { return nil }
            let raw = String(lower[rawRange])
            let value = Double(raw.replacingOccurrences(of: ",", with: "")) ?? 0
            var unit = ""
            if match.range(at: 2).location != NSNotFound, let unitRange = Range(match.range(at: 2), in: lower) {
                unit = String(lower[unitRange])
            }
            let year = raw.range(of: "^(19|20)\\d{2}$", options: .regularExpression) != nil
            let timeUnits: Set<String> = ["second","seconds","minute","minutes","hour","hours","day","days"]
            let textHit = Range(match.range, in: lower).map { String(lower[$0]).trimmingCharacters(in: .whitespaces) } ?? raw
            return NumberHit(value: value, text: textHit, unit: timeUnits.contains(unit) ? "time" : stem(unit), year: year, date: false)
        }
    }

    static func extractTime(_ text: String) -> TimeFeatures {
        let toks = tokenize(text)
        let monthsFound = Array(Set(toks.compactMap { months[$0] })).sorted()
        let years = Array(Set(extractNumbers(text).filter(\.year).map { Int($0.value) })).sorted()
        let markers = Array(Set(toks.filter { ["before","after","during","until","since","today","tomorrow"].contains($0) }))
        return TimeFeatures(months: monthsFound, years: years, markers: markers, hasTime: !monthsFound.isEmpty || !years.isEmpty || !markers.isEmpty)
    }

    static func extractEntities(_ text: String) -> Set<String> {
        var ents = Set<String>()
        let patterns = ["\\b([A-Z][\\w\\-]*(?:\\s+[A-Z][\\w\\-]*)*)\\b", "\\b[A-Z]{2,}\\b"]
        for pattern in patterns {
            let regex = try! NSRegularExpression(pattern: pattern)
            let range = NSRange(text.startIndex..., in: text)
            for match in regex.matches(in: text, range: range) {
                if let r = Range(match.range, in: text) { ents.insert(String(text[r]).lowercased()) }
            }
        }
        return ents
    }
}

extension String {
    func components(separatedBy regex: NSRegularExpression) -> [String] {
        let range = NSRange(startIndex..., in: self)
        var parts: [String] = []
        var last = startIndex
        for match in regex.matches(in: self, range: range) {
            guard let matchRange = Range(match.range, in: self) else { continue }
            parts.append(String(self[last..<matchRange.lowerBound]))
            last = matchRange.upperBound
        }
        parts.append(String(self[last...]))
        return parts
    }
}

enum FiveStage {
    static let stages = ["Perceive", "Integrate", "Reason", "Generate", "Reflect"]
    static let dimensions = ["Semantic", "Temporal", "Contextual", "Relational", "Uncertainty"]

    static func integrate(inquiry: String, context: String, evidence: [String], depth: Int = 2) -> FiveStageResult {
        let elements = decompose(inquiry: inquiry, context: context, evidence: evidence)
        let pairs = buildPairs(elements)
        let matrix = correlationMatrix(elements, pairs)
        let contradictions = findContradictions(elements, pairs)
        let disparities = disparities(elements, pairs)
        var fluxRuns: [FluxResult] = []
        var firstGrid: [GridCell] = []
        var stageAcc: [String: [Double]] = [:]
        for rot in 0..<5 {
            let grid = buildGrid(elements, pairs, depth: min(max(depth, 1), 4), rot: rot)
            if rot == 0 { firstGrid = grid }
            let state0 = grid.map { $0.elements.isEmpty ? 0.0 : $0.correlation * (1 - 0.5 * $0.disparity) * min(1.0, $0.mass) }
            let flux = hyperFlux(state0, cellCoupling(grid, pairs))
            fluxRuns.append(flux)
            for s in 0..<5 {
                var total = 0.0
                for d in 0..<5 { total += flux.state[s * 5 + d] }
                let score = total / 5
                stageAcc[stages[s], default: []].append(score)
            }
        }
        let stageScores = stageAcc.mapValues { $0.reduce(0, +) / Double($0.count) }
        let interpretations = quantumLike(elements, contradictions, stageScores)
        let collapsed = interpretations.max(by: { $0.weightAfter < $1.weightAfter })?.text ?? inquiry
        return FiveStageResult(elements: elements, pairs: pairs, correlationMatrix: matrix, contradictions: contradictions, disparities: disparities, grid: firstGrid, rotations: 5, flux: fluxRuns, interpretations: interpretations, collapsed: collapsed, stageScores: stageScores)
    }

    static func decompose(inquiry: String, context: String, evidence: [String]) -> [Element] {
        var elements: [Element] = []
        func add(_ text: String, _ kind: String, _ source: String, _ parent: String?, _ roles: [String]) {
            let toks = Nlp.tokenize(text)
            let id = String(format: "E%02d", elements.count + 1)
            elements.append(Element(id: id, text: text, kind: kind, source: source, roles: Array(Set(roles)).sorted(), parent: parent, tokens: toks, terms: Nlp.contentTerms(toks), entities: Nlp.extractEntities(text), numbers: Nlp.extractNumbers(text), time: Nlp.extractTime(text), negated: toks.contains { Nlp.negations.contains($0) || $0.hasSuffix("n't") }))
        }
        for (source, block) in [("inquiry", inquiry), ("context", context)] {
            for sent in Nlp.splitSentences(block) {
                let classified = Nlp.classify(sent, source: source)
                let parentId = String(format: "E%02d", elements.count + 1)
                add(sent, classified.0, source, nil, classified.1)
                for clause in Nlp.splitClauses(sent) {
                    let clauseClass = Nlp.classify(clause, source: source)
                    add(clause, clauseClass.0 == "claim" ? "clause" : clauseClass.0, source, parentId, clauseClass.1 + ["clause"])
                }
            }
        }
        for (i, text) in evidence.enumerated() {
            add(text, "evidence", "evidence", nil, ["evidence", "V\(i)"])
        }
        return Array(elements.prefix(160))
    }

    static func buildPairs(_ elements: [Element]) -> [String: PairFeatures] {
        let vectors = tfidf(elements)
        let disputed = disputedValues(elements)
        var pairs: [String: PairFeatures] = [:]
        for i in elements.indices {
            for j in (i + 1)..<elements.count {
                pairs[key(elements[i].id, elements[j].id)] = pairFeatures(elements[i], elements[j], vectors[i], vectors[j], disputed)
            }
        }
        return pairs
    }

    static func correlationMatrix(_ elements: [Element], _ pairs: [String: PairFeatures]) -> [[Double]] {
        elements.indices.map { i in
            elements.indices.map { j in i == j ? 1.0 : (pairs[key(elements[i].id, elements[j].id)]?.correlation ?? 0) }
        }
    }

    static func pairFeatures(_ a: Element, _ b: Element, _ va: [String: Double], _ vb: [String: Double], _ disputed: Set<Double>) -> PairFeatures {
        let shared = a.terms.filter { b.terms.contains($0) }.sorted()
        let jac = jaccard(a.terms, b.terms)
        let cos = max(0, cosine(va, vb))
        let cont = (!a.terms.isEmpty && !b.terms.isEmpty) ? Double(shared.count) / Double(min(a.terms.count, b.terms.count)) : 0
        let topical = max(cos, max(jac, 0.6 * cont))
        let related = topical >= 0.2 || !shared.isEmpty || a.entities.contains(where: { b.entities.contains($0) })
        var reasons: [String] = []
        let numeric = related ? numericConflicts(a, b) : []
        let temporal = related ? temporalConflicts(a, b) : []
        let ants = related && a.kind != "question" && b.kind != "question" ? antonymHits(a, b) : []
        if a.negated != b.negated && topical >= 0.3 && !shared.isEmpty && a.kind != "question" && b.kind != "question" {
            reasons.append("negation mismatch on shared content")
        }
        let keptNumeric = numeric.filter { _ in
            let values = a.numbers + b.numbers
            return !((a.source == "candidate" || b.source == "candidate") && values.contains(where: { n in disputed.contains(where: { abs(n.value - $0) < 1e-6 }) }))
        }
        if !keptNumeric.isEmpty { reasons.append("numeric conflict") }
        let proposal = isProposal(a) || isProposal(b)
        let temporalConflict = (!temporal.isEmpty && proposal) ? [] : temporal
        if !temporalConflict.isEmpty { reasons.append("temporal conflict") }
        if !ants.isEmpty && topical >= 0.15 { reasons.append("antonym pair: \(ants.joined(separator: ", "))") }
        var corr = 0.4 * cos + 0.25 * jac + 0.15 * jaccard(a.entities, b.entities) + 0.2 * (related ? cont : 0)
        if a.parent == b.id || b.parent == a.id { corr = max(corr, 0.5 + 0.5 * cont) }
        corr = min(1, corr)
        var conflict = 0.0
        if reasons.contains(where: { $0.hasPrefix("negation") }) { conflict += 0.6 }
        if !keptNumeric.isEmpty { conflict += 0.5 }
        if !temporalConflict.isEmpty { conflict += 0.5 }
        if !ants.isEmpty && topical >= 0.15 { conflict += 0.4 }
        conflict = min(1, conflict)
        let structural = a.parent == b.id || b.parent == a.id
        let disp = min(1, max(conflict, structural ? 0 : 0.5 * (1 - topical)))
        return PairFeatures(correlation: corr, disparity: disp, conflict: conflict, sharedTerms: shared, contradiction: !reasons.isEmpty, reasons: reasons, numeric: keptNumeric, temporal: temporal, antonyms: ants)
    }

    static func numericConflicts(_ a: Element, _ b: Element) -> [String] {
        var out: [String] = []
        for na in a.numbers {
            for nb in b.numbers {
                if na.year != nb.year || na.date || nb.date { continue }
                if !(na.unit == nb.unit || ["", "count", "number"].contains(na.unit) || ["", "count", "number"].contains(nb.unit)) { continue }
                if abs(na.value - nb.value) > 1e-9 && (a.terms.contains(where: { b.terms.contains($0) }) || !na.unit.isEmpty) {
                    out.append("\(na.text) vs \(nb.text)")
                }
            }
        }
        return out
    }

    static func internalNumericConflicts(_ el: Element) -> [String] {
        let nums = el.numbers.filter { !$0.year && !$0.date }
        var out: [String] = []
        for i in nums.indices {
            for j in (i + 1)..<nums.count {
                let compatible = nums[i].unit == nums[j].unit || ["", "count", "number"].contains(nums[i].unit) || ["", "count", "number"].contains(nums[j].unit)
                if compatible && abs(nums[i].value - nums[j].value) > 1e-9 { out.append("\(nums[i].text) vs \(nums[j].text)") }
            }
        }
        return out
    }

    static func temporalConflicts(_ a: Element, _ b: Element) -> [String] {
        if a.terms.allSatisfy({ !b.terms.contains($0) }) { return [] }
        var out: [String] = []
        if !a.time.months.isEmpty && !b.time.months.isEmpty && a.time.months.allSatisfy({ !b.time.months.contains($0) }) { out.append("month") }
        if !a.time.years.isEmpty && !b.time.years.isEmpty && a.time.years.allSatisfy({ !b.time.years.contains($0) }) { out.append("year") }
        if (a.time.markers.contains("before") && b.time.markers.contains("after")) || (a.time.markers.contains("after") && b.time.markers.contains("before")) { out.append("ordering") }
        return out
    }

    static func antonymHits(_ a: Element, _ b: Element) -> [String] {
        let ta = Set(a.tokens + a.tokens.map(Nlp.stem))
        let tb = Set(b.tokens + b.tokens.map(Nlp.stem))
        return Nlp.antonyms.compactMap { x, y in
            let ax = ta.contains(x) || ta.contains(Nlp.stem(x))
            let ay = ta.contains(y) || ta.contains(Nlp.stem(y))
            let bx = tb.contains(x) || tb.contains(Nlp.stem(x))
            let by = tb.contains(y) || tb.contains(Nlp.stem(y))
            if (ax && by) || (ay && bx) { return (ax && ay) || (bx && by) ? nil : "\(x)/\(y)" }
            return nil
        }
    }

    static func isProposal(_ el: Element) -> Bool {
        el.source == "candidate" || el.kind == "question" || el.tokens.contains(where: { ["should","could","would","propose","suggest","option"].contains($0) })
    }

    static func disputedValues(_ elements: [Element]) -> Set<Double> {
        var vals = Set<Double>()
        for el in elements where el.kind != "entity" && el.kind != "clause" && !internalNumericConflicts(el).isEmpty {
            el.numbers.filter { !$0.year && !$0.date }.forEach { vals.insert($0.value) }
        }
        return vals
    }

    static func findContradictions(_ elements: [Element], _ pairs: [String: PairFeatures]) -> [String] {
        var out: [String] = []
        for el in elements {
            let internalHits = (el.kind != "entity" && el.kind != "clause") ? internalNumericConflicts(el) : []
            if !internalHits.isEmpty { out.append("numeric conflict within one statement: \(internalHits.joined(separator: ", "))") }
        }
        for pair in pairs.values where pair.contradiction { out.append(pair.reasons.joined()) }
        return out
    }

    static func disparities(_ elements: [Element], _ pairs: [String: PairFeatures], topK: Int = 8) -> [String] {
        let byId = Dictionary(uniqueKeysWithValues: elements.map { ($0.id, $0) })
        return pairs.compactMap { key, pair -> (Double, Double, String)? in
            let parts = key.split(separator: "|").map(String.init)
            guard parts.count == 2, let ea = byId[parts[0]], let eb = byId[parts[1]] else { return nil }
            if ea.parent == eb.id || eb.parent == ea.id { return nil }
            return (pair.conflict, pair.disparity, "\(parts[0])/\(parts[1])")
        }.sorted { $0.0 == $1.0 ? $0.1 > $1.1 : $0.0 > $1.0 }.prefix(topK).map(\.2)
    }

    static func buildGrid(_ elements: [Element], _ pairs: [String: PairFeatures], depth: Int, rot: Int, level: Int = 0) -> [GridCell] {
        var cells: [GridCell] = []
        for s in 0..<5 {
            for d in 0..<5 {
                let members: [(Element, Double)] = elements.compactMap { el in
                    guard let w = assign(el, rot)[s * 5 + d] else { return nil }
                    return (el, w)
                }
                let scored = scoreCell(members, pairs)
                var sub = 0
                var corr = scored.correlation
                var disp = scored.disparity
                if level + 1 < depth && members.count >= 3 {
                    let child = buildGrid(members.map(\.0), pairs, depth: depth, rot: rot, level: level + 1)
                    sub = child.count + child.reduce(0) { $0 + $1.subCells }
                    let kids = child.filter { $0.mass > 0 }
                    if !kids.isEmpty && members.count > 1 {
                        corr = 0.7 * corr + 0.3 * kids.map(\.correlation).reduce(0, +) / Double(kids.count)
                        disp = 0.7 * disp + 0.3 * kids.map(\.disparity).reduce(0, +) / Double(kids.count)
                    }
                }
                cells.append(GridCell(cell: "\(stages[s])·\(dimensions[d])", stage: stages[s], dimension: dimensions[d], elements: members.map(\.0.id), correlation: corr, disparity: disp, mass: scored.mass, micro: scored.micro, subCells: sub))
            }
        }
        return cells
    }

    static func stageAffinity(_ el: Element) -> [Double] {
        let roles = Set(el.roles)
        let p = 0.3 + (el.kind == "entity" ? 0.6 : 0) + ((el.kind == "claim" || el.kind == "context") ? 0.3 : 0) + (roles.contains("question") ? 0.2 : 0)
        let integ = 0.2 + (el.kind == "clause" ? 0.4 : 0) + (el.source == "context" ? 0.4 : 0)
        let reason = 0.2 + (roles.contains("negated") ? 0.4 : 0) + (roles.contains("numeric") ? 0.2 : 0)
        let gen = 0.15 + (el.kind == "candidate" ? 0.9 : 0) + (roles.contains("question") ? 0.5 : 0)
        let refl = 0.15 + (roles.contains("constraint") ? 0.7 : 0)
        return norm([p, integ, reason, gen, refl])
    }

    static func dimensionAffinity(_ el: Element) -> [Double] {
        let roles = Set(el.roles)
        let sem = 0.4 + 0.05 * Double(min(el.terms.count, 8))
        let tmp = 0.05 + (el.time.hasTime ? 0.9 : 0)
        let ctx = 0.15 + (el.source == "context" ? 0.5 : 0)
        let rel = 0.1 + 0.3 * Double(min(el.entities.count, 3))
        let unc = 0.05 + (roles.contains("question") ? 0.5 : 0) + (roles.contains("negated") ? 0.3 : 0)
        return norm([sem, tmp, ctx, rel, unc])
    }

    static func cellCoupling(_ cells: [GridCell], _ pairs: [String: PairFeatures]) -> [[Double]] {
        var m = Array(repeating: Array(repeating: 0.0, count: 25), count: 25)
        for i in 0..<25 {
            for j in 0..<25 {
                if i == j { m[i][j] = 1; continue }
                let si = i / 5, di = i % 5, sj = j / 5, dj = j % 5
                var vals: [Double] = []
                for x in cells[i].elements {
                    for y in cells[j].elements {
                        if let pair = pairs[key(x, y)] { vals.append(pair.correlation - pair.conflict) }
                    }
                }
                let cross = vals.isEmpty ? 0 : vals.reduce(0, +) / Double(vals.count)
                var structScore = si == sj ? 0.15 : (di == dj ? 0.10 : 0)
                let dist = abs(si - sj)
                if dist == 1 || dist == 4 { structScore += 0.05 }
                m[i][j] = cross + structScore
            }
        }
        return m
    }

    static func hyperFlux(_ cellState: [Double], _ coupling: [[Double]], maxIter: Int = 50, tol: Double = 1e-6) -> FluxResult {
        let x0 = cellState
        var x = cellState
        var delta = 0.0
        var it = 0
        for step in 1...maxIter {
            it = step
            let y = x.indices.map { i -> Double in
                var wsum = 0.0
                var acc = 0.0
                for j in x.indices where j != i {
                    wsum += abs(coupling[i][j])
                    acc += coupling[i][j] * x[j]
                }
                let neigh = wsum > 0 ? acc / wsum : x[i]
                return 0.5 * x0[i] + 0.25 * x[i] + 0.25 * neigh
            }
            delta = x.indices.map { abs(x[$0] - y[$0]) }.max() ?? 0
            x = y
            if delta < tol { break }
        }
        return FluxResult(state: x, iterations: it, delta: delta, converged: delta < tol)
    }

    static func compressShards(_ scores: [Double]) -> FluxResult {
        let state = scores.isEmpty ? [0.0] : scores
        let n = state.count
        let coupling = (0..<n).map { i in (0..<n).map { j in i == j ? 1.0 : 0.15 } }
        return hyperFlux(state, coupling)
    }

    private static func quantumLike(_ elements: [Element], _ contradictions: [String], _ stageScores: [String: Double]) -> [Interpretation] {
        var texts = ["Direct reading: answer the inquiry as stated, taking every statement at face value."]
        for el in elements.filter({ $0.kind == "question" && $0.source == "inquiry" && $0.parent == nil }).prefix(3) {
            texts.append("Focus on answering: \(el.text)")
        }
        if !contradictions.isEmpty { texts.append("Conflict-resolution reading: reconcile the conflicting statements.") }
        let support = texts.enumerated().map { index, text -> Double in
            let terms = Nlp.contentTerms(Nlp.tokenize(text))
            let inq = Set(elements.filter { $0.source != "evidence" }.flatMap(\.terms))
            let cover = terms.isEmpty ? 0 : Double(terms.filter { inq.contains($0) }.count) / Double(terms.count)
            var sup = 0.3 + 0.4 * cover
            if index == 0 { sup += 0.1 }
            if text.hasPrefix("Conflict") { sup += 0.2 * (stageScores["Reflect"] ?? 0) }
            return max(0.01, sup)
        }
        let total = support.reduce(0, +)
        var amp = support.map { sqrt($0 / total) }
        for _ in 0..<3 {
            let next = amp.indices.map { i -> Double in
                var h = 0.0
                for j in amp.indices {
                    let hij = i == j ? support[i] : jaccard(Nlp.contentTerms(Nlp.tokenize(texts[i])), Nlp.contentTerms(Nlp.tokenize(texts[j])))
                    h += hij * amp[j]
                }
                return amp[i] + 0.35 * h
            }
            let nrm = sqrt(next.reduce(0) { $0 + $1 * $1 })
            amp = next.map { $0 / (nrm > 0 ? nrm : 1) }
        }
        let probs = amp.map { $0 * $0 }
        let psum = probs.reduce(0, +)
        return texts.enumerated().map { i, text in Interpretation(id: "I\(i + 1)", kind: i == 0 ? "direct" : "derived", text: text, weightAfter: probs[i] / (psum > 0 ? psum : 1)) }
    }

    private static func assign(_ el: Element, _ rot: Int) -> [Int: Double] {
        let affS = stageAffinity(el)
        let affD = dimensionAffinity(el)
        var cells: [Int: Double] = [:]
        var topS = 0
        var topD = 0
        for i in 1..<5 {
            if affS[i] > affS[topS] { topS = i }
            if affD[i] > affD[topD] { topD = i }
        }
        for s in 0..<5 {
            for d in 0..<5 {
                let dist = min((s - rot + 5) % 5, (rot - s + 5) % 5)
                let lead = dist < 2 ? 1 + 0.5 * (1 - Double(dist) / 2) : 1
                let w = affS[s] * affD[d] * lead
                if w >= 0.06 { cells[s * 5 + d] = w }
            }
        }
        cells[topS * 5 + topD] = affS[topS] * affD[topD]
        return cells
    }

    private static func scoreCell(_ members: [(Element, Double)], _ pairs: [String: PairFeatures]) -> (correlation: Double, disparity: Double, mass: Double, micro: [String: Double]) {
        var cw = 0.0, cc = 0.0, dd = 0.0
        var cors: [Double] = []
        for i in members.indices {
            for j in (i + 1)..<members.count {
                guard let pair = pairs[key(members[i].0.id, members[j].0.id)] else { continue }
                let w = members[i].1 * members[j].1
                cw += w
                cc += w * pair.correlation
                dd += w * pair.disparity
                cors.append(pair.correlation)
            }
        }
        let mass = members.reduce(0) { $0 + $1.1 }
        let feature = members.isEmpty ? 0 : members.reduce(0) { $0 + $1.1 * min(1, Double($1.0.terms.count) / 8) } / (mass > 0 ? mass : 1)
        let function = min(1, Double(Set(members.map(\.0.kind)).count) / 6)
        let weight = cors.isEmpty ? (members.isEmpty ? 0 : mass / Double(members.count)) : cors.reduce(0, +) / Double(cors.count)
        return (cw > 0 ? cc / cw : 0, cw > 0 ? dd / cw : 0, mass, ["Feature": feature, "Function": function, "Weight": weight])
    }

    private static func tfidf(_ elements: [Element]) -> [[String: Double]] {
        var df: [String: Int] = [:]
        for el in elements { for t in el.terms { df[t, default: 0] += 1 } }
        let n = elements.count
        return elements.map { el in
            var tf: [String: Int] = [:]
            for token in el.tokens.map(Nlp.stem) where el.terms.contains(token) { tf[token, default: 0] += 1 }
            var raw: [String: Double] = [:]
            for (term, count) in tf {
                raw[term] = (1 + log(Double(count))) * (log((1 + Double(n)) / (1 + Double(df[term] ?? 0))) + 1)
            }
            let normValue = sqrt(raw.values.reduce(0) { $0 + $1 * $1 })
            let denom = normValue > 0 ? normValue : 1
            return raw.mapValues { $0 / denom }
        }
    }

    private static func cosine(_ a: [String: Double], _ b: [String: Double]) -> Double {
        a.reduce(0) { $0 + $1.value * (b[$1.key] ?? 0) }
    }

    private static func jaccard(_ a: Set<String>, _ b: Set<String>) -> Double {
        if a.isEmpty || b.isEmpty { return 0 }
        let inter = a.filter { b.contains($0) }.count
        return Double(inter) / Double(a.count + b.count - inter)
    }

    private static func norm(_ v: [Double]) -> [Double] {
        let s = v.reduce(0, +)
        return s > 0 ? v.map { $0 / s } : v.map { _ in 1 / Double(v.count) }
    }

    private static func key(_ a: String, _ b: String) -> String { a < b ? "\(a)|\(b)" : "\(b)|\(a)" }
}
