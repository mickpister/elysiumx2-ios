#if canImport(UIKit)
import UIKit
#endif
import SwiftUI
import WebKit
import Network
import Security

enum SearchMode: String {
    case elysiumOnly = "elysium_only"
    case mixScraped = "mix_scraped"
}

enum SearchTab: String {
    case organic = "organic"
    case webCompare = "compare"
}

/// Crisp 16pt site favicon paired beside the Maroon/Green/Amber/Red Certbot lock icon.
struct SiteFaviconView: View {
    let host: String
    let lockTier: String
    let borderColor: Color

    private var isDnisNode: Bool {
        DnisAddress.normalizeDistributedId(host) != nil
    }

    private var faviconURL: URL? {
        guard !host.isEmpty, host != "elysium.local", !isDnisNode else { return nil }
        return URL(string: "https://\(host)/favicon.ico")
    }

    private var tierRing: Color {
        switch lockTier {
        case "green": return Color(red: 0.12, green: 0.54, blue: 0.23)
        case "maroon": return Color(red: 0.50, green: 0.09, blue: 0.20)
        case "amber": return Color(red: 0.77, green: 0.48, blue: 0.0)
        case "red": return Color(red: 0.78, green: 0.16, blue: 0.16)
        default: return borderColor
        }
    }

    var body: some View {
        Group {
            if isDnisNode {
                ZStack {
                    tierRing
                    Image(systemName: lockTier == "green" ? "checkmark.shield.fill" : (lockTier == "red" ? "xmark.shield.fill" : "shield.lefthalf.filled"))
                        .font(.system(size: 9, weight: .bold))
                        .foregroundColor(.white)
                }
            } else if let url = faviconURL {
                AsyncImage(url: url) { phase in
                    switch phase {
                    case .success(let img):
                        img.resizable().scaledToFill()
                    default:
                        fallbackGlyph
                    }
                }
            } else {
                fallbackGlyph
            }
        }
        .frame(width: 16, height: 16)
        .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 4, style: .continuous)
                .stroke(tierRing.opacity(0.65), lineWidth: 0.75)
        )
        .accessibilityHidden(true)
    }

    private var fallbackGlyph: some View {
        ZStack {
            tierRing.opacity(0.18)
            Image(systemName: "globe")
                .font(.system(size: 10, weight: .semibold))
                .foregroundColor(tierRing)
        }
    }
}

// MARK: - Top-left eX² search-loading indicator (spinning logo + tiny "crawling" with 3 bouncing dots)

enum SearchLoadingLogo {
    static let image: UIImage? = {
        guard let comma = LogoAsset.dataURI.firstIndex(of: ","),
              let data = Data(base64Encoded: String(LogoAsset.dataURI[LogoAsset.dataURI.index(after: comma)...])) else { return nil }
        return UIImage(data: data)
    }()
    /// One full revolution every ~690 ms.
    static let revolutionSeconds = 0.69
    /// Dot bounce cycle ~480 ms, staggered 0.0 s / 0.12 s / 0.24 s.
    static let dotCycleSeconds = 0.48
    static let dotStagger: [Double] = [0.0, 0.12, 0.24]
}

struct SearchLoadingLogoIndicator: View {
    let searching: Bool
    let elevatedColor: Color
    let textColor: Color
    @State private var spinning = false

    var body: some View {
        ZStack {
            Group {
                if let logo = SearchLoadingLogo.image {
                    Image(uiImage: logo)
                        .resizable()
                        .interpolation(.high)
                        .scaledToFit()
                        .frame(width: 32, height: 32)
                        .clipShape(Circle())
                } else {
                    Image(systemName: "house")
                        .font(.system(size: 15, weight: .medium))
                        .foregroundColor(textColor)
                }
            }
            .rotationEffect(.degrees(spinning ? 360 : 0))
            .animation(spinning ? .linear(duration: SearchLoadingLogo.revolutionSeconds).repeatForever(autoreverses: false) : .none, value: spinning)
        }
        .frame(width: 36, height: 36)
        .background(elevatedColor)
        .clipShape(Circle())
        // Caption is overlaid below the icon so showing it never changes the toolbar height.
        .overlay(alignment: .top) {
            SearchCrawlingCaption(searching: searching, textColor: textColor)
                .offset(y: 35)
                .opacity(searching ? 1 : 0)
                .allowsHitTesting(false)
        }
        .onAppear { spinning = searching }
        .onChange(of: searching) { active in
            if active {
                spinning = false
                DispatchQueue.main.async { spinning = true }
            } else {
                // Snap cleanly back to 0° when results load, fail, or the search is cancelled.
                var transaction = Transaction()
                transaction.disablesAnimations = true
                withTransaction(transaction) { spinning = false }
            }
        }
    }
}

struct SearchCrawlingCaption: View {
    let searching: Bool
    let textColor: Color

    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 30.0, paused: !searching)) { context in
            let t = context.date.timeIntervalSinceReferenceDate
            HStack(spacing: 0) {
                Text("crawling")
                ForEach(0..<3, id: \.self) { index in
                    let phase = dotPhase(t - SearchLoadingLogo.dotStagger[index])
                    Text(".")
                        .offset(y: -2.5 * phase)
                        .opacity(0.25 + 0.75 * phase)
                }
            }
            .font(.system(size: 7, weight: .semibold))
            .foregroundColor(textColor)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: true)
        }
        .fixedSize(horizontal: true, vertical: true)
        .accessibilityHidden(!searching)
    }

    /// 0 -> 1 -> 0 over one ~480 ms cycle (raised and bright at the peak).
    private func dotPhase(_ time: Double) -> Double {
        guard searching else { return 0 }
        let cycle = SearchLoadingLogo.dotCycleSeconds
        let x = time.truncatingRemainder(dividingBy: cycle) / cycle
        return 0.5 - 0.5 * cos(2 * Double.pi * (x < 0 ? x + 1 : x))
    }
}

struct BrowserView: View {
    @StateObject private var model = BrowserModel()
    @AppStorage("elysium_theme") private var themeName = "dark"
    @AppStorage("elysium_results_per_page") private var resultsPerPage = 50
    @AppStorage("elysium_search_mode") private var searchModeRaw = SearchMode.elysiumOnly.rawValue
    @AppStorage("elysium_developer_mode") private var developerMode = false
    @AppStorage("elysium_private_mode") private var privateMode = false
    @AppStorage("elysium_proxy_relay") private var proxyRelay = ""
    @State private var proxyDraft = ""
    @State private var vaultOpen = false
    @State private var lockOpen = false
    @State private var menuOpen = false

    private var isDark: Bool { themeName != "light" }
    private var bgColor: Color { isDark ? Color(red: 0.071, green: 0.075, blue: 0.086) : Color.white }
    private var surfaceColor: Color { isDark ? Color(red: 0.118, green: 0.122, blue: 0.141) : Color(red: 0.973, green: 0.976, blue: 0.980) }
    private var elevatedColor: Color { isDark ? Color(red: 0.157, green: 0.165, blue: 0.192) : Color(red: 0.945, green: 0.953, blue: 0.957) }
    private var borderColor: Color { isDark ? Color(red: 0.204, green: 0.216, blue: 0.255) : Color(red: 0.855, green: 0.863, blue: 0.878) }
    private var textColor: Color { isDark ? Color(red: 0.945, green: 0.953, blue: 0.961) : Color(red: 0.125, green: 0.129, blue: 0.141) }
    private var accentColor: Color { isDark ? Color(red: 0.541, green: 0.706, blue: 0.973) : Color(red: 0.102, green: 0.451, blue: 0.910) }

    var body: some View {
        GeometryReader { geo in
            VStack(spacing: 0) {
                // Compact unified URL + Search header bar (iPhone SE 375pt & iPad responsive)
                HStack(spacing: 5) {
                    Button(action: { menuOpen = false; model.openInternal("elysium://newtab") }) {
                        SearchLoadingLogoIndicator(searching: model.isSearching, elevatedColor: elevatedColor, textColor: textColor)
                    }
                    .frame(minWidth: 40, minHeight: 44)
                    .contentShape(Rectangle())
                    .accessibilityLabel(model.isSearching ? "Searching" : "Home")

                    HStack(spacing: 6) {
                        if model.lock.lock != "none" {
                            Button(action: { lockOpen = true }) {
                                HStack(spacing: 4) {
                                    Image(systemName: lockSymbol(model.lock.lock))
                                        .font(.system(size: 12, weight: .semibold))
                                        .frame(width: 26, height: 26)
                                        .background(lockColor(model.lock.lock))
                                        .clipShape(Circle())
                                        .foregroundColor(.white)
                                    if !model.currentHost.isEmpty {
                                        SiteFaviconView(host: model.currentHost, lockTier: model.lock.lock, borderColor: borderColor)
                                    }
                                }
                                .frame(minWidth: 36, minHeight: 36)
                                .contentShape(Rectangle())
                            }
                            .accessibilityLabel("Connection Security")
                        } else {
                            Image(systemName: privateMode ? "eye.slash" : "magnifyingglass")
                                .font(.system(size: 13, weight: .medium))
                                .foregroundColor(privateMode ? accentColor : .secondary)
                        }

                        TextField("Search or enter website", text: $model.omnibox, onCommit: model.navigate)
                            .font(.system(size: 14))
                            .foregroundColor(textColor)
                            .autocapitalization(.none)
                            .disableAutocorrection(true)
                            .submitLabel(.go)

                        if !model.inlinePredictionSuffix.isEmpty && !model.predictions.isEmpty {
                            Button(action: { model.acceptInlinePrediction() }) {
                                Text(model.inlinePredictionSuffix)
                                    .font(.system(size: 14))
                                    .foregroundColor(accentColor.opacity(0.85))
                                    .lineLimit(1)
                                    .truncationMode(.tail)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(accentColor.opacity(isDark ? 0.16 : 0.10))
                                    .clipShape(Capsule())
                            }
                            .buttonStyle(.plain)
                            .layoutPriority(-1)
                            .accessibilityLabel("Accept suggested completion")
                        }

                        if !model.omnibox.isEmpty {
                            Button(action: { model.omnibox = "" }) {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.system(size: 14))
                                    .foregroundColor(.secondary)
                                    .frame(minWidth: 28, minHeight: 36)
                                    .contentShape(Rectangle())
                            }
                            .accessibilityLabel("Clear")
                        }
                        Button(action: { model.reloadCurrent() }) {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 13))
                                .foregroundColor(.secondary)
                                .frame(minWidth: 28, minHeight: 36)
                                .contentShape(Rectangle())
                        }
                        .accessibilityLabel("Reload")
                    }
                    .padding(.horizontal, 10)
                    .frame(minWidth: 120, maxWidth: .infinity, minHeight: 38)
                    .background(elevatedColor)
                    .overlay(Capsule().stroke(privateMode ? accentColor : borderColor, lineWidth: 1))
                    .clipShape(Capsule())

                    Button(action: toggleTheme) {
                        Image(systemName: isDark ? "sun.max" : "moon")
                            .font(.system(size: 14, weight: .medium))
                            .foregroundColor(textColor)
                            .frame(width: 36, height: 36)
                            .background(elevatedColor)
                            .clipShape(Circle())
                    }
                    .frame(minWidth: 40, minHeight: 44)
                    .contentShape(Rectangle())
                    .accessibilityLabel(isDark ? "Switch to Light Mode" : "Switch to Dark Mode")

                    Button(action: {
                        proxyDraft = proxyRelay
                        menuOpen.toggle()
                    }) {
                        Text("⋮")
                            .font(.system(size: 20, weight: .bold))
                            .foregroundColor(textColor)
                            .frame(width: 36, height: 36)
                            .background(elevatedColor)
                            .clipShape(Circle())
                    }
                    .frame(minWidth: 40, minHeight: 44)
                    .contentShape(Rectangle())
                    .accessibilityLabel("Browser Menu")
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(surfaceColor)

                // Clean Organic | Web Compare tab strip directly beneath the header
                if model.isSearchView {
                    HStack(spacing: 16) {
                        tabButton(title: "Organic", tab: .organic)
                        tabButton(title: "Web Compare", tab: .webCompare)
                        Spacer()
                        if privateMode {
                            Text("Private")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundColor(.white)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(accentColor)
                                .clipShape(Capsule())
                        }
                        Text(searchModeRaw == SearchMode.mixScraped.rawValue ? "Mixed" : "ElysiumX²")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundColor(accentColor)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(elevatedColor)
                            .clipShape(Capsule())
                    }
                    .padding(.horizontal, 12)
                    .padding(.top, 4)
                    .padding(.bottom, 6)
                    .background(surfaceColor)
                }

                Divider().background(borderColor)

                // Top-right ⋮ menu drawer (viewport-relative height so landscape phones never clip)
                if menuOpen {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 6) {
                                Button("←") { model.webView.goBack(); menuOpen = false }
                                    .frame(maxWidth: .infinity, minHeight: 40).background(elevatedColor).cornerRadius(8)
                                Button("→") { model.webView.goForward(); menuOpen = false }
                                    .frame(maxWidth: .infinity, minHeight: 40).background(elevatedColor).cornerRadius(8)
                                Button("↻") { model.reloadCurrent(); menuOpen = false }
                                    .frame(maxWidth: .infinity, minHeight: 40).background(elevatedColor).cornerRadius(8)
                                Button("⌂") { model.openInternal("elysium://newtab"); menuOpen = false }
                                    .frame(maxWidth: .infinity, minHeight: 40).background(elevatedColor).cornerRadius(8)
                            }

                            // Results per page picker (10, 25, 50 [default], 100)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Results per page")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundColor(.secondary)
                                HStack(spacing: 6) {
                                    ForEach([10, 25, 50, 100], id: \.self) { count in
                                        Button("\(count)") {
                                            resultsPerPage = count
                                            model.setResultsPerPage(count)
                                            menuOpen = false
                                        }
                                        .frame(maxWidth: .infinity, minHeight: 38)
                                        .background(resultsPerPage == count ? accentColor : elevatedColor)
                                        .foregroundColor(resultsPerPage == count ? .white : textColor)
                                        .cornerRadius(8)
                                    }
                                }
                            }

                            // Search mode toggle: ElysiumX² Only vs Mix Scraped Engines
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Search mode")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundColor(.secondary)
                                HStack(spacing: 6) {
                                    Button("ElysiumX² Only") {
                                        searchModeRaw = SearchMode.elysiumOnly.rawValue
                                        model.setSearchMode(.elysiumOnly)
                                        menuOpen = false
                                    }
                                    .padding(.vertical, 8)
                                    .padding(.horizontal, 6)
                                    .frame(maxWidth: .infinity, minHeight: 40)
                                    .fixedSize(horizontal: false, vertical: true)
                                    .background(searchModeRaw == SearchMode.elysiumOnly.rawValue ? accentColor : elevatedColor)
                                    .foregroundColor(searchModeRaw == SearchMode.elysiumOnly.rawValue ? .white : textColor)
                                    .cornerRadius(8)

                                    Button("Mix Scraped Engines") {
                                        searchModeRaw = SearchMode.mixScraped.rawValue
                                        model.setSearchMode(.mixScraped)
                                        menuOpen = false
                                    }
                                    .padding(.vertical, 8)
                                    .padding(.horizontal, 6)
                                    .frame(maxWidth: .infinity, minHeight: 40)
                                    .fixedSize(horizontal: false, vertical: true)
                                    .background(searchModeRaw == SearchMode.mixScraped.rawValue ? accentColor : elevatedColor)
                                    .foregroundColor(searchModeRaw == SearchMode.mixScraped.rawValue ? .white : textColor)
                                    .cornerRadius(8)
                                }
                            }

                            // Private Mode toggle
                            Toggle(isOn: Binding(
                                get: { privateMode },
                                set: { next in
                                    privateMode = next
                                    model.setPrivateMode(next)
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Private Mode")
                                        .font(.system(size: 14, weight: .medium))
                                        .fixedSize(horizontal: false, vertical: true)
                                    Text("Skip local history, indexing, and ranking updates")
                                        .font(.system(size: 11))
                                        .foregroundColor(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            .padding(.vertical, 8)
                            .padding(.horizontal, 12)
                            .frame(minHeight: 44)
                            .background(elevatedColor)
                            .cornerRadius(8)

                            // Optional SOCKS5 / HTTP Proxy Relay for search & Web Compare
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text("Search Proxy Relay (Optional)")
                                        .font(.system(size: 12, weight: .semibold))
                                        .foregroundColor(.secondary)
                                    Spacer()
                                    Text(proxyStatusLabel)
                                        .font(.system(size: 11, weight: .semibold))
                                        .foregroundColor(proxyRelay.isEmpty ? .secondary : accentColor)
                                }
                                HStack(spacing: 6) {
                                    TextField("socks5://127.0.0.1:9050", text: $proxyDraft)
                                        .font(.system(size: 13))
                                        .autocapitalization(.none)
                                        .disableAutocorrection(true)
                                        .padding(.horizontal, 10)
                                        .frame(minHeight: 38)
                                        .background(surfaceColor)
                                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(borderColor, lineWidth: 1))
                                        .cornerRadius(8)
                                    Button("Apply") {
                                        let trimmed = proxyDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                                        proxyRelay = trimmed
                                        OrganicCrawler.setProxyRelay(trimmed)
                                    }
                                    .padding(.horizontal, 10)
                                    .frame(minHeight: 38)
                                    .background(accentColor)
                                    .foregroundColor(.white)
                                    .cornerRadius(8)
                                    if !proxyRelay.isEmpty || !proxyDraft.isEmpty {
                                        Button("Clear") {
                                            proxyDraft = ""
                                            proxyRelay = ""
                                            OrganicCrawler.setProxyRelay("")
                                        }
                                        .padding(.horizontal, 8)
                                        .frame(minHeight: 38)
                                        .background(surfaceColor)
                                        .cornerRadius(8)
                                    }
                                }
                            }
                            .padding(10)
                            .background(elevatedColor)
                            .cornerRadius(8)

                            // Navigation & feature rows (all >= 40pt minHeight, wrapping cleanly, zero dead buttons)
                            menuRow("📖 Wiki — How ElysiumX² Works") { model.openInternal("elysium://wiki"); menuOpen = false }
                            menuRow(isDark ? "☀ Light Mode" : "🌙 Dark Mode") { toggleTheme(); menuOpen = false }
                            menuRow("Password Vault") { vaultOpen = true; menuOpen = false }
                            menuRow("PQC Security & Lock") { model.openInternal("elysium://pqc"); menuOpen = false }
                            menuRow("DNIS Distributed Network & BusyBox") { model.openInternal("elysium://dnis"); menuOpen = false }
                            menuRow("DNIS IRC Chat (elysium://irc)") { model.openInternal("elysium://irc"); menuOpen = false }
                            menuRow("15-DNS Resolvers") { model.openInternal("elysium://dns"); menuOpen = false }
                            menuRow("Tracker Shield") { model.openInternal("elysium://shield"); menuOpen = false }
                            menuRow("Cookie Vault") { model.openInternal("elysium://cookies"); menuOpen = false }

                            // Optional Developer Mode toggle (hides raw mesh/crypto diagnostics by default)
                            Toggle(isOn: Binding(
                                get: { developerMode },
                                set: { next in
                                    developerMode = next
                                    model.setDeveloperMode(next)
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Developer Mode")
                                        .font(.system(size: 14, weight: .medium))
                                        .fixedSize(horizontal: false, vertical: true)
                                    Text("Show algorithm metrics, shard stats & PQC handshake details")
                                        .font(.system(size: 11))
                                        .foregroundColor(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            .padding(.vertical, 8)
                            .padding(.horizontal, 12)
                            .frame(minHeight: 44)
                            .background(elevatedColor)
                            .cornerRadius(8)

                            if developerMode {
                                menuRow("Engine & Mesh Diagnostics") { model.openInternal("elysium://model"); menuOpen = false }
                            }
                        }
                        .font(.system(size: 14, weight: .medium))
                        .foregroundColor(textColor)
                        .padding(10)
                    }
                    .frame(maxHeight: max(180, min(geo.size.height * 0.62, 500)))
                    .background(surfaceColor)
                    Divider().background(borderColor)
                }

                // 100%-local predictive text dropdown: ranked refinements, history, and URLs (active while typing)
                if !model.predictions.isEmpty || !model.suggestions.isEmpty {
                    VStack(alignment: .leading, spacing: 0) {
                        if !model.predictions.isEmpty {
                            ForEach(model.predictions.prefix(6)) { prediction in
                                HStack(spacing: 0) {
                                    Button(action: { model.submitPrediction(prediction) }) {
                                        HStack(spacing: 8) {
                                            Image(systemName: predictionIcon(prediction.type))
                                                .font(.system(size: 12))
                                                .foregroundColor(prediction.type == "refinement" ? accentColor : .secondary)
                                                .frame(width: 18)
                                            VStack(alignment: .leading, spacing: 1) {
                                                predictionLabel(prediction)
                                                    .font(.system(size: 14))
                                                    .fixedSize(horizontal: false, vertical: true)
                                                    .multilineTextAlignment(.leading)
                                                    .lineLimit(2)
                                                if let domain = prediction.sourceDomain, !domain.isEmpty {
                                                    Text(domain)
                                                        .font(.system(size: 11))
                                                        .foregroundColor(.secondary)
                                                        .lineLimit(1)
                                                }
                                            }
                                            Spacer(minLength: 4)
                                        }
                                        .padding(.leading, 14)
                                        .padding(.vertical, 10)
                                        .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityLabel("Search \(prediction.text)")

                                    // Refinement arrow: auto-adjust the omnibox text in place without submitting
                                    Button(action: { model.refineOmnibox(with: prediction) }) {
                                        Image(systemName: "arrow.up.left")
                                            .font(.system(size: 13, weight: .semibold))
                                            .foregroundColor(accentColor)
                                            .frame(width: 44, height: 44)
                                            .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityLabel("Refine search to \(prediction.text)")
                                }
                                Divider().background(borderColor)
                            }
                        } else {
                            ForEach(model.suggestions.prefix(6), id: \.self) { item in
                                Button(action: {
                                    model.omnibox = item
                                    model.suggestions = []
                                    model.navigateTo(item)
                                }) {
                                    HStack(spacing: 8) {
                                        Image(systemName: "magnifyingglass").font(.system(size: 12)).foregroundColor(.secondary)
                                        Text(item)
                                            .font(.system(size: 14))
                                            .foregroundColor(textColor)
                                            .fixedSize(horizontal: false, vertical: true)
                                            .multilineTextAlignment(.leading)
                                        Spacer()
                                        Image(systemName: "arrow.up.left").font(.system(size: 12)).foregroundColor(.secondary)
                                    }
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 10)
                                    .frame(minHeight: 42)
                                }
                                Divider().background(borderColor)
                            }
                        }
                    }
                    .background(surfaceColor)
                }

                WebViewContainer(model: model)
            }
        }
        .background(bgColor.ignoresSafeArea())
        .preferredColorScheme(isDark ? .dark : .light)
        .sheet(isPresented: $vaultOpen) { VaultView(model: model) }
        .sheet(isPresented: $lockOpen) { LockInspectionView(lock: model.lock, host: model.currentHost, developerMode: developerMode, dnisVerification: model.dnisVerification) }
        .onAppear {
            model.darkMode = isDark
            model.resultsPerPage = [10, 25, 50, 100].contains(resultsPerPage) ? resultsPerPage : 50
            model.searchMode = SearchMode(rawValue: searchModeRaw) ?? .elysiumOnly
            model.developerMode = developerMode
            model.isPrivateMode = privateMode
            model.core.isPrivateProvider = { [weak model] in model?.isPrivateMode ?? false }
            proxyDraft = proxyRelay
            OrganicCrawler.setProxyRelay(proxyRelay)
            model.onThemeChange = { nextDark in
                themeName = nextDark ? "dark" : "light"
            }
            model.openInternal("elysium://newtab")
        }
        .onChange(of: model.omnibox) { value in
            model.refreshPredictions(for: value)
        }
    }

    private func predictionIcon(_ type: String) -> String {
        switch type {
        case "url": return "globe"
        case "history": return "clock.arrow.circlepath"
        case "refinement": return "wand.and.stars"
        default: return "magnifyingglass"
        }
    }

    /// Bolds the already-typed prefix and highlights the inline completion suffix.
    private func predictionLabel(_ prediction: Prediction) -> Text {
        let typed = model.omnibox.lowercased().trimmingCharacters(in: .whitespaces)
        let text = prediction.text
        if !typed.isEmpty, text.lowercased().hasPrefix(typed), text.count > typed.count {
            let idx = text.index(text.startIndex, offsetBy: typed.count)
            return Text(String(text[..<idx])).foregroundColor(.secondary)
                + Text(String(text[idx...])).foregroundColor(textColor).fontWeight(.semibold)
        }
        return Text(text).foregroundColor(textColor)
    }

    private var proxyStatusLabel: String {
        let trimmed = proxyRelay.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return "Direct" }
        return OrganicCrawler.parseProxyRelay(trimmed) != nil ? "Relay Active" : "Invalid Format"
    }

    private func menuRow(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 14, weight: .medium))
                .foregroundColor(textColor)
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.vertical, 10)
                .padding(.horizontal, 12)
                .frame(minHeight: 40, maxWidth: .infinity, alignment: .leading)
                .background(elevatedColor)
                .cornerRadius(8)
        }
    }

    private func tabButton(title: String, tab: SearchTab) -> some View {
        let active = model.activeTab == tab
        return Button(action: { model.switchTab(tab) }) {
            VStack(spacing: 3) {
                Text(title)
                    .font(.system(size: 13, weight: active ? .semibold : .medium))
                    .foregroundColor(active ? accentColor : .secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Rectangle()
                    .fill(active ? accentColor : Color.clear)
                    .frame(height: 2)
            }
            .frame(minHeight: 34)
        }
    }

    private func toggleTheme() {
        let nextDark = !isDark
        themeName = nextDark ? "dark" : "light"
        model.setDarkMode(nextDark)
    }

    private func lockSymbol(_ lock: String) -> String {
        switch lock {
        case "red": return "exclamationmark.triangle.fill"
        case "amber": return "lock.open.fill"
        default: return "lock.fill"
        }
    }

    private func lockColor(_ lock: String) -> Color {
        switch lock {
        case "green": return Color(red: 0.12, green: 0.54, blue: 0.23)
        case "red": return Color(red: 0.78, green: 0.16, blue: 0.16)
        case "amber": return Color(red: 0.77, green: 0.48, blue: 0.0)
        default: return Color(red: 0.50, green: 0.09, blue: 0.20) // Maroon PQC/Certbot tier
        }
    }
}

struct LockInspectionView: View {
    let lock: LockInspection
    let host: String
    let developerMode: Bool
    var dnisVerification: DnisGateway.NodeVerification? = nil

    private var tierColor: Color {
        switch lock.lock {
        case "green": return Color(red: 0.12, green: 0.54, blue: 0.23)
        case "red": return Color(red: 0.78, green: 0.16, blue: 0.16)
        case "amber": return Color(red: 0.77, green: 0.48, blue: 0.0)
        default: return Color(red: 0.50, green: 0.09, blue: 0.20)
        }
    }

    private var plainEnglishSummary: String {
        if lock.mode == "DNIS_ZK_TLS" {
            switch lock.lock {
            case "green":
                return "Verified ElysiumX² DNIS node — all 10 per-node cryptographic checks and High-Level ZK-TLS passed."
            case "red":
                return "Blocked for this node only — cryptographic verification failed (no other node or site is affected)."
            default:
                return "ElysiumX² DNIS node not yet fully verified — missing peer proof or ZK-TLS settlement."
            }
        }
        switch lock.lock {
        case "green":
            return "Verified HTTPS connection with active ElysiumX² post-quantum & Certbot protection."
        case "maroon":
            return "Protected HTTPS connection wrapped locally with ElysiumX² post-quantum security."
        case "amber":
            return "Connection uses standard encryption with a partial verification notice."
        case "red":
            return "Security verification failed for this site. Avoid entering sensitive information."
        default:
            return "Standard secure connection."
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    Image(systemName: lock.lock == "red" ? "exclamationmark.triangle.fill" : "lock.fill")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundColor(.white)
                        .frame(width: 34, height: 34)
                        .background(tierColor)
                        .clipShape(Circle())
                    if !host.isEmpty {
                        SiteFaviconView(host: host, lockTier: lock.lock, borderColor: tierColor)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(lock.title.isEmpty ? (host.isEmpty ? "Connection Security" : host) : lock.title)
                            .font(.headline)
                            .fixedSize(horizontal: false, vertical: true)
                        if let badge = lock.badge, !badge.isEmpty {
                            Text(badge)
                                .font(.subheadline)
                                .foregroundColor(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }

                Text(plainEnglishSummary)
                    .font(.body)
                    .fixedSize(horizontal: false, vertical: true)

                if lock.endToEnd {
                    Label("Traffic is post-quantum encrypted end-to-end.", systemImage: "checkmark.shield.fill")
                        .font(.subheadline)
                        .foregroundColor(Color(red: 0.12, green: 0.54, blue: 0.23))
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let warning = lock.warning, !warning.isEmpty {
                    Text(warning)
                        .font(.subheadline)
                        .foregroundColor(Color(red: 0.78, green: 0.16, blue: 0.16))
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let reason = lock.reason, !reason.isEmpty {
                    Text("Details: \(reason)")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if let dv = dnisVerification {
                    Divider()
                    VStack(alignment: .leading, spacing: 6) {
                        Text("ElysiumX² Node Verification").font(.headline)
                        Text("Address: \(dv.displayAddress)")
                            .font(.subheadline)
                            .fixedSize(horizontal: false, vertical: true)
                        Text("Status: \(dv.endUserStatusLabel)")
                            .font(.subheadline).bold()
                            .foregroundColor(dv.padlock == "green" ? Color(red: 0.12, green: 0.54, blue: 0.23) : (dv.padlock == "red" ? Color(red: 0.78, green: 0.16, blue: 0.16) : Color(red: 0.77, green: 0.48, blue: 0.0)))
                        Text("Padlock: \(dv.padlock.uppercased()) · Scope: \(dv.failClosedScope)")
                            .font(.footnote).foregroundColor(.secondary)
                        if let r = dv.containerRole, let m = dv.containerMode {
                            Text("Container Role/Mode: \(r) / \(m) (\(dv.visibility ?? "public"))")
                                .font(.footnote).foregroundColor(.secondary)
                        }
                    }
                }

                if developerMode {
                    if let dv = dnisVerification {
                        Divider()
                        Text("Developer Mode · 10-Step Per-Node Verification").font(.headline)
                        ForEach(dv.orderedSteps, id: \.key) { st in
                            HStack(alignment: .top, spacing: 8) {
                                Text(st.passed ? "PASS" : st.status.uppercased())
                                    .font(.caption2).bold()
                                    .padding(.horizontal, 6).padding(.vertical, 2)
                                    .background(st.passed ? Color(red: 0.12, green: 0.54, blue: 0.23).opacity(0.2) : (st.status == "fail" || st.status == "blocked" ? Color.red.opacity(0.2) : Color.orange.opacity(0.2)))
                                    .cornerRadius(4)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(st.key).font(.caption).bold()
                                    Text(st.summary).font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }
                    }
                    Divider()
                    Text("Developer Cryptographic Diagnostics").font(.headline)
                    Group {
                        Text("Leaf certificate fingerprint (pk_TLS SHA3-256): \(lock.fingerprint)")
                        Text("Active layer: \(lock.layer)")
                        if let suite = lock.suite { Text("Active K_sess suite: \(suite)") }
                        Text("Tier 1 · Transport and PQC handshake").font(.subheadline).bold()
                        Text("TLS: \(lock.tlsVersion)")
                        Text("Algorithm suite: \(lock.algSuite ?? "n/a")")
                        Text("zk-challenge: \(lock.zkChallenge ?? lock.zkPok ?? "n/a")")
                        Text("Protocol: \(lock.protocolVersion ?? "n/a")")
                        Text("Parent pk_TLS binding: \(lock.parentBinding ?? "n/a")")
                        Text("Child delegation: \(lock.childDelegation ?? "n/a")")
                    }
                    .font(.footnote)
                    .fixedSize(horizontal: false, vertical: true)
                    Group {
                        Text("Tier 2 · Endpoint Cert-Firewall").font(.subheadline).bold()
                        Text("Matched IP/port: \(lock.matchedIp ?? "n/a")\(lock.matchedPort.map { ":\($0)" } ?? "")")
                        Text("ep_sha3: \(lock.epSha3 ?? "n/a")")
                        Text("Cert-Firewall: \(lock.certFirewall ?? "n/a")")
                        Text("15-DNS quorum: \(lock.dnsQuorum ?? "n/a")")
                        Text("DNS anchor: \(lock.dnsAnchor ?? "n/a")\(lock.dnsAnchorName.map { " (\($0))" } ?? "")")
                        Text("Tier 3 · IPFS Cybersecurity Lock").font(.subheadline).bold()
                        Text("IPFS lock: \(lock.ipfsLock ?? "Not Enabled")")
                        Text("ipfs_cid: \(lock.ipfsCid ?? "n/a")")
                        Text("epoch: \(lock.ipfsEpoch.map(String.init) ?? "n/a")")
                        Text("issued_at → expires_at: \(lock.issuedAt.map(String.init) ?? "n/a") → \(lock.expiresAt.map(String.init) ?? "n/a")")
                        Text("Genesis coherence: \(lock.genesis ?? "n/a")")
                        Text("Verified gateway: \(lock.gateway ?? "n/a")")
                    }
                    .font(.footnote)
                    .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("Enable Developer Mode in ⋮ to inspect full Tier-1/2/3 cryptographic proofs.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if let repo = lock.wrapperRepo, let url = URL(string: repo) {
                    Link(repo, destination: url)
                        .font(.footnote)
                }
            }
            .padding()
        }
    }
}

final class CookieMessageHandler: NSObject, WKScriptMessageHandler {
    weak var model: BrowserModel?
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let raw = message.body as? String, let model else { return }
        let pair = raw.split(separator: ";", maxSplits: 1).first ?? ""
        let parts = pair.split(separator: "=", maxSplits: 1)
        guard parts.count == 2, let page = URL(string: model.pageURL), let host = page.host?.lowercased() else { return }
        // Wave 2: script-set cookies of ordinary sites go to the ordinary cookie jar (with Domain/Path/Expires),
        // so they are sent on later requests; only PQC-wrapped origins seal script cookies into the Tier-2 vault.
        if WrapRuntime.isPqcWrappedOrigin(host) {
            model.pqc.sealCookie(host: host, name: String(parts[0]).trimmingCharacters(in: .whitespaces), value: String(parts[1]))
        } else {
            OrdinaryCookieJar.storeScriptCookie(raw, pageURL: page)
        }
        model.sweepCookies()
    }
}

final class NavMessageHandler: NSObject, WKScriptMessageHandler {
    weak var model: BrowserModel?
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let raw = message.body as? String, let model else { return }
        DispatchQueue.main.async {
            model.navigateTo(raw)
        }
    }
}

final class BrowserModel: NSObject, ObservableObject, WKNavigationDelegate {
    let core = SearchCore()
    let dns = DnsEngine()
    let pqc = PqcBridge()
    lazy var shield = ShieldEngine(domains: core.blocklist)
    let webView: WKWebView
    let vault = PasswordVault(file: PasswordVault.defaultFile())
    private let cookieHandler = CookieMessageHandler()
    private let navHandler = NavMessageHandler()
    private let schemeHandler = OriginSchemeHandler()
    private var searchGeneration = 0
    private var pendingDomainFallbackQuery: String?

    @Published var omnibox = ""
    @Published var darkMode = true
    @Published var resultsPerPage = 50
    @Published var searchMode: SearchMode = .elysiumOnly
    @Published var activeTab: SearchTab = .organic
    @Published var isSearchView = false
    /// True while any Organic or Web Compare search (including pagination, tab switches, re-runs) is running.
    @Published var isSearching = false
    private var searchingGeneration = 0
    @Published var currentQuery = ""
    @Published var currentPage = 1
    @Published var isPrivateMode = false
    @Published var developerMode = false
    @Published var dnisVerification: DnisGateway.NodeVerification? = nil
    @Published var currentHost = ""
    var onThemeChange: ((Bool) -> Void)?
    @Published var suggestions: [String] = []
    @Published var predictions: [Prediction] = []
    @Published var inlinePredictionSuffix = ""
    private var predictionGeneration = 0
    private let predictionQueue = DispatchQueue(label: "elysium.predict", qos: .userInteractive)
    /// Set while a prediction is applied programmatically so the dropdown is not immediately re-filtered.
    private var suppressNextPredictionRefresh = false
    @Published var lock = LockInspection(mode: "UNIDIRECTIONAL", lock: "none", fingerprint: "", tlsVersion: "", layer: "", warning: nil, wrapperRepo: nil, title: "", suite: nil, endToEnd: false)
    var pageURL = "elysium://newtab"
    /// T11: initiator of the DNIS navigation currently being opened (defaults to native UI).
    var dnisPendingSource = DnisActionGuard.Source(userInitiated: true)

    override init() {
        let config = WKWebViewConfiguration()
        config.setURLSchemeHandler(schemeHandler, forURLScheme: "elysiumhttps")
        config.setURLSchemeHandler(schemeHandler, forURLScheme: "elysiumhttp")
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(cookieHandler, name: "elysiumCookie")
        config.userContentController.add(navHandler, name: "elysiumNav")
        config.userContentController.addUserScript(
            WKUserScript(source: OriginRewrite.bridgeScript, injectionTime: .atDocumentStart, forMainFrameOnly: false)
        )
        webView = WKWebView(frame: .zero, configuration: config)
        super.init()
        cookieHandler.model = self
        navHandler.model = self
        OriginClient.shared.model = self
        webView.navigationDelegate = self
        WKContentRuleListStore.default().compileContentRuleList(forIdentifier: "elysium-shield", encodedContentRuleList: shield.ruleList()) { list, _ in
            if let list { self.webView.configuration.userContentController.add(list) }
        }
        startVpnMonitor()
        NotificationCenter.default.addObserver(forName: .elysiumOpenExternalURL, object: nil, queue: .main) { [weak self] note in
            guard let self, let raw = note.object as? String, !raw.isEmpty else { return }
            self.navigateTo(raw)
        }
    }

    func setDarkMode(_ nextDark: Bool) {
        darkMode = nextDark
        onThemeChange?(nextDark)
        if pageURL.hasPrefix("elysium:") {
            openInternal(pageURL)
        }
    }

    func setDeveloperMode(_ enabled: Bool) {
        developerMode = enabled
        if pageURL.hasPrefix("elysium:") {
            openInternal(pageURL)
        }
    }

    func setPrivateMode(_ enabled: Bool) {
        isPrivateMode = enabled
    }

    func setResultsPerPage(_ count: Int) {
        resultsPerPage = [10, 25, 50, 100].contains(count) ? count : 50
        if isSearchView, !currentQuery.isEmpty {
            openSearch(query: currentQuery, tab: activeTab, page: 1)
        }
    }

    func setSearchMode(_ mode: SearchMode) {
        searchMode = mode
        if isSearchView, !currentQuery.isEmpty {
            openSearch(query: currentQuery, tab: activeTab, page: 1)
        }
    }

    func switchTab(_ tab: SearchTab) {
        activeTab = tab
        if !currentQuery.isEmpty {
            openSearch(query: currentQuery, tab: tab, page: 1)
        }
    }

    func reloadCurrent() {
        if pageURL.hasPrefix("elysium:") {
            openInternal(pageURL)
        } else {
            webView.reload()
        }
    }

    func navigate() {
        navigateTo(omnibox)
    }

    // MARK: - 100%-local real-time predictive text

    func refreshPredictions(for value: String) {
        if suppressNextPredictionRefresh {
            suppressNextPredictionRefresh = false
            return
        }
        predictionGeneration += 1
        let gen = predictionGeneration
        let snapshot = value
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed.hasPrefix("elysium:") || trimmed.contains("://") {
            predictions = []
            inlinePredictionSuffix = ""
            suggestions = []
            return
        }
        let q = trimmed
        if q.count >= 2 {
            suggestions = core.autocomplete(q)
        } else {
            suggestions = []
        }
        let priv = isPrivateMode
        predictionQueue.async { [weak self] in
            // Purely local lookup: PrefixTrie + n-gram completion + fuzzy prefix, zero network calls.
            let preds = PredictiveTextRuntime.engine.predict(snapshot, limit: 6, privateMode: priv)
            DispatchQueue.main.async {
                guard let self, self.predictionGeneration == gen, self.omnibox == snapshot else { return }
                self.predictions = preds
                self.inlinePredictionSuffix = preds.first(where: { !$0.inlineSuffix.isEmpty })?.inlineSuffix ?? ""
            }
        }
    }

    private func clearPredictions() {
        predictionGeneration += 1
        predictions = []
        inlinePredictionSuffix = ""
        suggestions = []
    }

    /// Tap a prediction row: submit it (URL auto-detection still applies).
    func submitPrediction(_ prediction: Prediction) {
        clearPredictions()
        omnibox = prediction.text
        navigateTo(prediction.text)
    }

    /// Tap the refinement arrow: auto-adjust the omnibox text in place without submitting.
    func refineOmnibox(with prediction: Prediction) {
        suppressNextPredictionRefresh = true
        omnibox = prediction.text
        let priv = isPrivateMode
        let snapshot = prediction.text
        predictionQueue.async { [weak self] in
            let preds = PredictiveTextRuntime.engine.predict(snapshot, limit: 6, privateMode: priv)
            DispatchQueue.main.async {
                guard let self, self.omnibox == snapshot else { return }
                self.predictions = preds
                self.inlinePredictionSuffix = preds.first(where: { !$0.inlineSuffix.isEmpty })?.inlineSuffix ?? ""
            }
        }
    }

    /// Tap the inline suffix preview: accept the ghost completion in place.
    func acceptInlinePrediction() {
        guard !inlinePredictionSuffix.isEmpty else { return }
        let next = omnibox + inlinePredictionSuffix
        refineOmnibox(with: Prediction(text: next, inlineSuffix: "", type: "refinement", score: 0, sourceDomain: nil))
    }

    func navigateTo(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        clearPredictions()
        if !trimmed.isEmpty {
            let priv = isPrivateMode
            // Finalized non-private searches feed local history; Private Mode never persists typed queries.
            PredictiveTextRuntime.engine.recordHistory(trimmed, privateMode: priv)
            if case .search = ElysiumCore.classifyInput(trimmed) {
                MetadataCorrelationEngine.shared.recordSearchHistory(trimmed, privateMode: priv)
            }
        }
        // Additive DNIS: pure distributed network IDs (<label>.<14-char-Base58-ID>) over
        // https://, gopher://, elysium-irc://, dnis:// or bare form never touch clearnet DNS.
        if DnisAddress.parse(trimmed) != nil {
            pendingDomainFallbackQuery = nil
            openDnis(trimmed)
            return
        }
        switch ElysiumCore.classifyInput(trimmed) {
        case .internalPage(let url):
            pendingDomainFallbackQuery = nil
            openInternal(url)
        case .gopher(let url):
            pendingDomainFallbackQuery = nil
            if DnisAddress.parse(url) != nil { openDnis(url); return }
            openGopher(url)
        case .blocked(let reason):
            pendingDomainFallbackQuery = nil
            isSearchView = false
            pageURL = "elysium://blocked"
            currentHost = ""
            refreshLock(pageURL)
            let html = page("Blocked URL", """
            <div class="card settled">
              <div class="badge">Security Notice</div>
              <h3>Unsafe address blocked</h3>
              <p class="muted">\(escape(reason))</p>
            </div>
            """)
            webView.loadHTMLString(html, baseURL: URL(string: "https://elysium.local/"))
        case .search(let query):
            pendingDomainFallbackQuery = nil
            openSearch(query: query, tab: activeTab, page: 1)
        case .navigate(let targetURL, let allowSearchFallback):
            if let url = URL(string: targetURL) {
                pendingDomainFallbackQuery = allowSearchFallback ? trimmed : nil
                isSearchView = false
                omnibox = targetURL
                currentHost = url.host?.lowercased() ?? ""
                loadRemote(shield.stripTracking(url))
            } else {
                pendingDomainFallbackQuery = nil
                openSearch(query: trimmed, tab: activeTab, page: 1)
            }
        }
    }

    func classify(_ raw: String) -> String {
        ElysiumCore.resolveOmniboxInput(raw, tab: activeTab.rawValue)
    }

    private func makeSearchURL(query: String, tab: SearchTab, page: Int) -> String {
        var allowed = CharacterSet.urlQueryAllowed
        allowed.remove(charactersIn: "&+=?")
        let encoded = query.addingPercentEncoding(withAllowedCharacters: allowed) ?? query
        return "elysium://search?q=\(encoded)&tab=\(tab.rawValue)&page=\(max(1, page))"
    }

    private func finishSearching(_ gen: Int) {
        if searchingGeneration == gen { isSearching = false }
    }

    func openSearch(query: String, tab: SearchTab, page: Int) {
        openInternal(makeSearchURL(query: query, tab: tab, page: page))
    }

    func loadRemote(_ url: URL, method: String = "GET", body: Data? = nil, contentType: String? = nil) {
        searchGeneration += 1
        isSearching = false
        isSearchView = false
        if let host = url.host { dns.lookup(host) { _ in } }
        guard let proxied = OriginRewrite.proxied(url) else { return }
        var request = URLRequest(url: proxied)
        // T10: keep POST form submissions as POST (with their body) through the origin scheme handler.
        if method.uppercased() != "GET" {
            request.httpMethod = method.uppercased()
            request.httpBody = body
            if let contentType { request.setValue(contentType, forHTTPHeaderField: "Content-Type") }
        }
        webView.load(request)
    }

    /// T10: status line for PQC-wrapped sites about POST form submissions.
    static let wrappedPostNotice = "POST form submissions on this PQC-wrapped site go through the origin scheme handler and the PQC tunnel with the site's sealed cookies."
    var lastPostHost: String?

    func openGopher(_ rawURL: String) {
        searchGeneration += 1
        isSearching = false
        let gen = searchGeneration
        isSearchView = false
        omnibox = rawURL
        pageURL = rawURL
        refreshLock(rawURL)
        let loading = page("ElysiumX² Directory", "<div class='card'><p class='muted'>Fetching <strong>\(escape(rawURL))</strong> over RFC 1436 TCP/70…</p></div>")
        webView.loadHTMLString(loading, baseURL: URL(string: "https://elysium.local/"))

        DispatchQueue.global(qos: .userInitiated).async {
            let resp = OrganicCrawler.fetchGopherURL(rawURL, timeout: 4.5)
            let html: String
            if let resp {
                _ = self.core.crawler.ingestGopherResponse(url: rawURL, resp: resp, field: "networking", path: "ElysiumX2/Directory/\(resp.host)", into: self.core.engine)
                self.core.crawler.saveToDisk()
                if resp.isMenu {
                    let rows = resp.items.map { item -> String in
                        if item.type == "i" {
                            return "<div class='dir-info'>\(self.escape(item.display))</div>"
                        }
                        if let link = item.gopherURL {
                            return "<div class='dir-row'><a href='\(self.escape(link))'>\(self.escape(item.display))</a></div>"
                        }
                        return "<div class='dir-info'>\(self.escape(item.display))</div>"
                    }.joined()
                    html = self.page(resp.host, "<div class='card'><div class='badge'>ElysiumX² Directory</div><h3>\(self.escape(resp.host))\(self.escape(resp.selector))</h3><div class='dir-list'>\(rows)</div></div>")
                } else {
                    html = self.page(resp.host, "<div class='card'><div class='badge'>ElysiumX² Document</div><h3>\(self.escape(resp.host))\(self.escape(resp.selector))</h3><pre>\(self.escape(resp.rawText))</pre></div>")
                }
            } else {
                html = self.page("Unreachable", "<div class='card'><p class='muted'>Could not reach <strong>\(self.escape(rawURL))</strong> on TCP/70.</p></div>")
            }
            DispatchQueue.main.async {
                if self.searchGeneration == gen {
                    self.webView.loadHTMLString(html, baseURL: URL(string: "https://elysium.local/"))
                }
            }
        }
    }

    /// Additive DNIS navigation: renders the distributed address locally (fail-closed when the
    /// optional DNIS daemon is off/offline) and shows the Internal High-Level ZK-TLS padlock.
    private var vpnMonitor: NWPathMonitor?

    func startVpnMonitor() {
        if vpnMonitor != nil { return }
        let mon = NWPathMonitor()
        mon.pathUpdateHandler = { path in
            let vpn = path.usesInterfaceType(.other)
            var proxy = false
            if let dict = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] {
                proxy = ((dict["HTTPEnable"] as? Int) == 1) || ((dict["HTTPSEnable"] as? Int) == 1) || ((dict["ProxyAutoConfigEnable"] as? Int) == 1)
            }
            DnisOnboardingSession.shared.vpnActive = vpn
            DnisOnboardingSession.shared.proxyActive = proxy
        }
        mon.start(queue: DispatchQueue.global(qos: .utility))
        vpnMonitor = mon
    }

    func openDnis(_ raw: String) {
        searchGeneration += 1
        let gen = searchGeneration
        isSearching = false
        isSearchView = false
        let devMode = developerMode
        let resolved = DnisAddress.resolve(raw)
        guard resolved.kind == .node, let parsed = resolved.parsed else {
            omnibox = raw
            pageURL = raw
            dnisVerification = DnisGateway.verifyNode(address: raw)
            let reason = resolved.reason ?? "Invalid Elysium/DNIS node address (blocked for this node only)."
            lock = LockInspection(
                mode: "DNIS_ZK_TLS", lock: "red", fingerprint: "", tlsVersion: "Internal High-Level ZK-TLS",
                layer: "DNIS Per-Target Fail-Closed", warning: reason, wrapperRepo: nil,
                title: "Blocked for this node only", suite: nil, endToEnd: false
            )
            let body = "<div class='card'><h2>Blocked for this node only</h2><p>\(escape(reason))</p><p class='muted'>Per-target fail-closed: no other node or website is affected.</p></div>"
            webView.loadHTMLString(page("Blocked · ElysiumX²", body), baseURL: URL(string: "https://elysium.local/"))
            return
        }
        omnibox = parsed.fullDisplayUrl
        pageURL = parsed.fullDisplayUrl
        currentHost = parsed.canonical
        refreshDnisLock(raw)
        webView.loadHTMLString(page("DNIS · \(parsed.canonical)", "<div class='card'><p class='muted'>Verifying &amp; loading live from 127.0.0.1:17777…</p></div>"), baseURL: URL(string: "https://elysium.local/"))
        DispatchQueue.global(qos: .userInitiated).async {
            // 1. Always run /api/verify-node first so padlock & role come from full 10-step verification
            let verification = DnisGateway.verifyNode(address: raw)
            // 2. Determine target plane & owner-auth for own private container
            let isOwnNode = parsed.canonical == InAppDnisDaemon.shared.canonicalAddress
            let isPrivate = (verification?.containerMode == "private-desktop" || verification?.visibility == "private")
            var effectiveParsed = parsed
            if parsed.plane == "auto" && verification?.containerMode == "irc-forum" {
                effectiveParsed = DnisParsedAddress(
                    raw: parsed.raw, canonical: parsed.canonical, label: parsed.label, nodeIdB58: parsed.nodeIdB58,
                    scheme: "elysium-irc", pathAndRest: parsed.pathAndRest, explicitScheme: parsed.explicitScheme,
                    displayAddress: parsed.displayAddress, plane: "irc", port: parsed.port,
                    path: parsed.path, query: parsed.query, fragment: parsed.fragment
                )
            }

            var load: DnisGateway.LiveLoad
            if isOwnNode && isPrivate, let privLoad = self.loadOwnPrivateContainer(parsed: effectiveParsed) {
                load = privLoad
            } else {
                load = DnisGateway.loadLive(effectiveParsed)
            }
            let checks = load.state == .failClosed ? DnisGateway.routerChecks(canonical: parsed.canonical) : nil
            let rendered = DnisSiteRenderer.renderLiveHtml(load: load, checks: checks, verification: verification, developerMode: devMode)
            let baseUrl = URL(string: load.gatewayUrl) ?? URL(string: "https://elysium.local/")
            DispatchQueue.main.async { [weak self] in
                guard let self, self.searchGeneration == gen else { return }
                if let v = verification {
                    self.dnisVerification = v
                    let roleDesc = (v.containerRole != nil && v.containerMode != nil) ? "\(v.containerRole!)/\(v.containerMode!) (\(v.visibility ?? "public"))" : "unknown"
                    var insp = LockInspection(
                        mode: "DNIS_ZK_TLS",
                        lock: v.padlock,
                        fingerprint: (v.steps["padlock"]?.evidence["certFingerprint"] as? String) ?? "",
                        tlsVersion: "Internal High-Level ZK-TLS",
                        layer: "DNIS Per-Node Verification (\(v.endUserStatusLabel))",
                        warning: v.padlock == "red" ? (v.steps["padlock"]?.summary ?? "Blocked for this node only") : nil,
                        wrapperRepo: nil,
                        title: v.displayAddress,
                        suite: "Ed25519+ML-DSA-65 / ML-KEM-768+X25519",
                        endToEnd: v.verified && v.padlock == "green"
                    )
                    insp.badge = "\(v.endUserStatusLabel) · \(roleDesc)"
                    insp.reason = v.steps["padlock"]?.summary ?? v.endUserStatusLabel
                    insp.genesis = DnisGenesis.verifyCanonical() ? "Dec 23, 2026 Genesis Anchor verified offline" : "Genesis Anchor mismatch"
                    self.lock = insp
                }
                let html = rendered.isRawDocument ? rendered.html : self.page(rendered.title, rendered.html)
                self.webView.loadHTMLString(html, baseURL: rendered.isRawDocument ? baseUrl : URL(string: "https://elysium.local/"))
            }
        }
    }

    private func loadOwnPrivateContainer(parsed: DnisParsedAddress) -> DnisGateway.LiveLoad? {
        guard let chal = DnisGateway.privateViewChallenge(address: parsed.canonical),
              let chalId = chal["challengeId"] as? String,
              let nonceHex = chal["nonceHex"] as? String,
              let roleDig = chal["roleRecordDigestHex"] as? String else { return nil }
        let health = DnisGateway.dnisHealth()
        let peerCard = (health.payload?["peerCard"] as? [String: Any])?["card"] as? [String: Any]
        let edPem = (peerCard?["classicalPublicKeyPem"] as? String) ?? ""
        let pqcHex = (peerCard?["pqcPublicKeyHex"] as? String) ?? ""
        let zkToken = InAppDnisDaemon.shared.zkLivenessProofHash
        let authTranscript = Data(DnisPrimitives.domainHash("ElysiumX2/DNIS/PrivateViewAuth/v1", [
            parsed.canonical, chalId, nonceHex, roleDig
        ]))
        let sig = InAppDnisDaemon.shared.signHybridMlDsa65(authTranscript)
        guard let sess = DnisGateway.privateViewSession(payload: [
            "challengeId": chalId,
            "nodeAddress": parsed.canonical,
            "classicalPublicKeyPem": edPem,
            "pqcPublicKeyHex": pqcHex,
            "signature": sig,
            "zkLivenessToken": zkToken
        ]), let token = sess["sessionToken"] as? String else { return nil }
        let urlStr = DnisGateway.routerBase() + "/dnis-private/\(parsed.canonical)/"
        guard let url = URL(string: urlStr) else { return nil }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 6.0)
        req.httpMethod = "GET"
        req.setValue(token, forHTTPHeaderField: "x-elysium-private-session")
        final class RespBox: @unchecked Sendable { var resp: DnisGateway.GatewayResponse? }
        let box = RespBox()
        let sem = DispatchSemaphore(value: 0)
        let session = URLSession(configuration: .ephemeral)
        session.dataTask(with: req) { data, r, _ in
            defer { sem.signal() }
            guard let http = r as? HTTPURLResponse else { return }
            var hdrs: [String: String] = [:]
            for (k, v) in http.allHeaderFields { hdrs[String(describing: k)] = String(describing: v) }
            box.resp = DnisGateway.GatewayResponse(status: http.statusCode, headers: hdrs, body: data ?? Data())
        }.resume()
        _ = sem.wait(timeout: .now() + 8.0)
        session.invalidateAndCancel()
        guard let resp = box.resp, (200...299).contains(resp.status) else { return nil }
        return DnisGateway.LiveLoad(parsed: parsed, gatewayUrl: urlStr, response: resp, state: .live, reason: "Owner-authenticated private container view.")
    }

    private func refreshDnisLock(_ raw: String) {
        guard let pad = DnisPadlock.evaluate(address: raw) else { return }
        var inspection = LockInspection(
            mode: "DNIS_ZK_TLS", lock: pad.lockState, fingerprint: pad.certFingerprint, tlsVersion: "Internal High-Level ZK-TLS",
            layer: "DNIS Internal High-Level ZK-TLS", warning: pad.lockState == "red" ? pad.reason : nil, wrapperRepo: nil,
            title: "DNIS ZK-TLS · \(pad.distributedId)", suite: nil, endToEnd: pad.lockState == "green"
        )
        inspection.reason = pad.reason
        inspection.genesis = DnisGenesis.verifyCanonical() ? "Dec 23, 2026 Genesis Anchor verified offline" : "Genesis Anchor mismatch"
        lock = inspection
    }

    /// DNIS wizard: presents the iOS share sheet (Save to Files) for an exported key/script and copies the
    /// Wizard Complete Script to the clipboard. Only reachable after the T11 one-time token guard authorized
    /// the export / connect / copy action from the internal elysium://dnis page.
    private func pollDaemonHealthAsync(_ target: String) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            for _ in 0..<8 {
                let dnisOk = DnisOnboardingSession.shared.probeDnisHealth().ok
                let ircOk = DnisOnboardingSession.shared.probeIrcHealth().ok
                if (target == "irc" && ircOk) || (target != "irc" && dnisOk) {
                    DispatchQueue.main.async {
                        guard let self else { return }
                        if target == "irc", self.pageURL.hasPrefix("elysium://irc") {
                            self.openInternal("elysium://irc")
                        } else if self.pageURL.hasPrefix("elysium://dnis") {
                            self.openInternal("elysium://dnis")
                        }
                    }
                    return
                }
                Thread.sleep(forTimeInterval: 1.5)
            }
        }
    }

    func handleDnisWizardNativeEffects() {
        let session = DnisOnboardingSession.shared
        if session.pendingStartInAppDaemon {
            session.pendingStartInAppDaemon = false
            DispatchQueue.global(qos: .userInitiated).async {
                _ = InAppDnisDaemon.shared.start()
            }
        }
        if let script = session.takePendingClipboardScript() {
            UIPasteboard.general.string = script
        }
        if let _ = session.takePendingOpenIshFallback() {
            if let ishUrl = URL(string: "ish://"), UIApplication.shared.canOpenURL(ishUrl) {
                UIApplication.shared.open(ishUrl)
            }
        }
        if let targetUrl = session.takePendingOpenUrl() {
            navigateTo(targetUrl)
        }
        if let pollTarget = session.takePendingPollTarget() {
            pollDaemonHealthAsync(pollTarget)
        }
        if let file = session.takePendingExport() {
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elysiumx2-dnis-export", isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let target = dir.appendingPathComponent(file.filename)
            do {
                try file.content.write(to: target, atomically: true, encoding: .utf8)
                try? FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: target.path)
            } catch {
                session.lastExportNote = "Export failed: \(error.localizedDescription)"
                return
            }
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            guard var top = scenes.flatMap({ $0.windows }).first(where: { $0.isKeyWindow })?.rootViewController else {
                session.lastExportNote = "Export failed: no window available to present the share sheet."
                return
            }
            while let presented = top.presentedViewController { top = presented }
            let sheet = UIActivityViewController(activityItems: [target], applicationActivities: nil)
            sheet.completionWithItemsHandler = { _, completed, _, _ in
                session.lastExportNote = completed ? "Exported \(file.filename)." : "Export cancelled. Nothing was saved."
                try? FileManager.default.removeItem(at: target)
            }
            if let pop = sheet.popoverPresentationController {
                pop.sourceView = top.view
                pop.sourceRect = CGRect(x: top.view.bounds.midX, y: top.view.bounds.midY, width: 1, height: 1)
            }
            top.present(sheet, animated: true)
        }
        if session.scrollToWizardScript {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
                self?.webView.evaluateJavaScript("(function(){var e=document.getElementById('wizard-complete-script');if(e){e.scrollIntoView();}})()", completionHandler: nil)
            }
        }
    }

    func openInternal(_ url: String, dnisSource: DnisActionGuard.Source = DnisActionGuard.Source(userInitiated: true)) {
        dnisPendingSource = dnisSource
        if url.hasPrefix("elysium://theme") {
            let mode = URLComponents(string: url)?.queryItems?.first(where: { $0.name == "mode" })?.value ?? "dark"
            setDarkMode(mode.lowercased() != "light")
            return
        }
        searchGeneration += 1
        let gen = searchGeneration
        isSearching = false
        let comps = URLComponents(string: url)
        let qItems = comps?.queryItems ?? []

        if url.hasPrefix("elysium://search"),
           let query = qItems.first(where: { $0.name == "q" })?.value,
           !query.isEmpty {
            let tabParam = qItems.first(where: { $0.name == "tab" })?.value
            let pageParam = Int(qItems.first(where: { $0.name == "page" })?.value ?? "1") ?? 1
            let tab = SearchTab(rawValue: tabParam ?? activeTab.rawValue) ?? .organic
            activeTab = tab
            currentQuery = query
            currentPage = max(1, pageParam)
            isSearchView = true
            omnibox = query
            pageURL = url
            refreshLock(url)
            searchingGeneration = gen
            isSearching = true

            if tab == .organic && searchMode == .elysiumOnly {
                // Pure standalone Organic 1 + 5 + 55 + 2 search with live hybrid organic crawl — ZERO external search-engine scraping!
                let priv = isPrivateMode
                let existing = core.search(query, maxResults: 250, isPrivate: priv)
                if !existing.result.cards.isEmpty {
                    let cachedHtml = renderOrganicResults(query: query, searchRes: existing, page: currentPage, mixedScrapes: nil)
                    webView.loadHTMLString(cachedHtml, baseURL: URL(string: "https://elysium.local/"))
                } else {
                    let loadingHtml = page("ElysiumX² · \(query)", """
                    <div class="card settled">
                      <div class="badge">Expanding Crawl</div>
                      <h3>No exact match yet — expanding organic crawl</h3>
                      <p class="muted">\(developerMode ? "Scouring Common Crawl CDX, primary-source references, sitemap.xml feeds, and RFC 1436 directories for <strong>\(escape(query))</strong> across all 63 active mesh algorithms…" : "Searching the open web for <strong>\(escape(query))</strong>…")</p>
                    </div>
                    """)
                    webView.loadHTMLString(loadingHtml, baseURL: URL(string: "https://elysium.local/"))
                }
                DispatchQueue.global(qos: .userInitiated).async {
                    let fresh = self.core.crawlAndSearch(query, maxResults: 250, isPrivate: priv)
                    let html = self.renderOrganicResults(query: query, searchRes: fresh, page: self.currentPage, mixedScrapes: nil)
                    DispatchQueue.main.async {
                        if self.searchGeneration == gen {
                            self.finishSearching(gen)
                            self.webView.loadHTMLString(html, baseURL: URL(string: "https://elysium.local/"))
                        }
                    }
                }
                return
            }

            if tab == .webCompare {
                let loadingHtml = page("Web Compare", "<div class='card'><p class='muted'>Running isolated cookie-free Web Compare for <strong>\(escape(query))</strong>…</p></div>")
                webView.loadHTMLString(loadingHtml, baseURL: URL(string: "https://elysium.local/"))
                DispatchQueue.global(qos: .userInitiated).async {
                    let report = LiveSearch.run(query: query, dns: self.dns, isPrivate: self.isPrivateMode)
                    let html = self.renderWebCompare(query: query, report: report, page: self.currentPage)
                    DispatchQueue.main.async {
                        if self.searchGeneration == gen {
                            self.finishSearching(gen)
                            self.webView.loadHTMLString(html, baseURL: URL(string: "https://elysium.local/"))
                        }
                    }
                }
                return
            }

            // Organic tab in Mix Scraped Engines mode: live multi-hop organic crawl + isolated ephemeral scrapes
            let loadingHtml = page("ElysiumX² · \(query)", "<div class='card'><p class='muted'>Scouring the web for <strong>\(escape(query))</strong>…</p></div>")
            webView.loadHTMLString(loadingHtml, baseURL: URL(string: "https://elysium.local/"))
            DispatchQueue.global(qos: .userInitiated).async {
                let fresh = self.core.crawlAndSearch(query, maxResults: 250, isPrivate: self.isPrivateMode)
                let report = LiveSearch.run(query: query, dns: self.dns, isPrivate: self.isPrivateMode)
                let html = self.renderOrganicResults(query: query, searchRes: fresh, page: self.currentPage, mixedScrapes: report)
                DispatchQueue.main.async {
                    if self.searchGeneration == gen {
                        self.finishSearching(gen)
                        self.webView.loadHTMLString(html, baseURL: URL(string: "https://elysium.local/"))
                    }
                }
            }
            return
        }

        isSearchView = false
        omnibox = (url == "elysium://newtab") ? "" : url
        pageURL = url
        refreshLock(url)
        webView.loadHTMLString(renderInternalPage(url), baseURL: URL(string: "https://elysium.local/"))
    }

    func refreshLock(_ url: String) {
        guard url.hasPrefix("https://"), let host = URL(string: url)?.host?.lowercased() else {
            currentHost = URL(string: url)?.host?.lowercased() ?? ""
            if currentHost == "elysium.local" { currentHost = "" }
            lock = LockInspection(mode: "UNIDIRECTIONAL", lock: "none", fingerprint: "", tlsVersion: "", layer: "", warning: nil, wrapperRepo: nil, title: "", suite: nil, endToEnd: false)
            return
        }
        currentHost = host
        let fingerprint = pqc.leaf(for: host).map { VaultCrypto.sha3_256($0).hex } ?? ""
        lock = WrapRuntime.inspection(host: host, fingerprint: fingerprint, tlsVersion: pqc.tlsVersion(for: host) ?? "", failed: pqc.isFailed(host))
    }

    /// T10 parity: only cookies of PQC-wrapped origins are sealed into the Tier-2 vault and removed from the
    /// WebKit store. Ordinary sites keep their cookies in WebKit's normal store so logins, carts and forms work.
    func sweepCookies() {
        webView.configuration.websiteDataStore.httpCookieStore.getAllCookies { cookies in
            for cookie in cookies {
                let host = cookie.domain.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
                guard WrapRuntime.isPqcWrappedOrigin(host) else { continue }
                if self.pqc.hasSession(host) {
                    self.pqc.sealCookie(host: host, name: cookie.name, value: cookie.value)
                }
                self.webView.configuration.websiteDataStore.httpCookieStore.delete(cookie)
            }
        }
    }

    func webView(_ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if let trust = challenge.protectionSpace.serverTrust,
           let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
           let leaf = chain.first,
           let key = SecCertificateCopyKey(leaf),
           let bytes = SecKeyCopyExternalRepresentation(key, nil) as Data? {
            let host = challenge.protectionSpace.host.lowercased()
            if pqc.isFailed(host) {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            if !OriginClient.evaluateServerTrust(trust, host: host) {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            if pqc.hasSession(host) {
                if pqc.observe(host: host, pkTls: bytes) {
                    completionHandler(.useCredential, URLCredential(trust: trust))
                } else {
                    completionHandler(.cancelAuthenticationChallenge, nil)
                }
                return
            }
            if let version = pqc.tlsVersion(for: host), !version.isEmpty {
                var material = [UInt8](bytes)
                material.append(contentsOf: version.utf8)
                material.append(contentsOf: host.utf8)
                let ssTls = Data(Keccak.sha3_256(material))
                if !pqc.bind(host: host, tlsVersion: version, pkTls: bytes, ssTls: ssTls) {
                    completionHandler(.cancelAuthenticationChallenge, nil)
                    return
                }
            }
        }
        completionHandler(.performDefaultHandling, nil)
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if let url = navigationAction.request.url {
            if !ElysiumCore.isSafeNavigationURL(url.absoluteString) {
                decisionHandler(.cancel)
                return
            }
            if url.scheme == "elysium" {
                decisionHandler(.cancel)
                if DnisActionGuard.isDnisUrl(url.absoluteString) {
                    // T11: page-initiated DNIS navigation; state-changing actions need the internal one-time token.
                    let sourceOrigin = navigationAction.sourceFrame.securityOrigin
                    let sourceUrl = sourceOrigin.host.isEmpty ? nil : "\(sourceOrigin.protocol)://\(sourceOrigin.host)"
                    openInternal(url.absoluteString, dnisSource: DnisActionGuard.Source(
                        isMainFrame: navigationAction.targetFrame?.isMainFrame ?? false,
                        initiatorUrl: sourceUrl ?? pageURL,
                        referrer: navigationAction.request.value(forHTTPHeaderField: "Referer")
                    ))
                    return
                }
                openInternal(url.absoluteString)
                return
            }
            if url.scheme?.lowercased() == "gopher" {
                decisionHandler(.cancel)
                if DnisAddress.parse(url.absoluteString) != nil { openDnis(url.absoluteString); return }
                openGopher(url.absoluteString)
                return
            }
            if let scheme = url.scheme?.lowercased(), (scheme == "dnis" || scheme == "elysium-irc"), DnisAddress.parse(url.absoluteString) != nil {
                decisionHandler(.cancel)
                openDnis(url.absoluteString)
                return
            }
            if url.scheme?.lowercased() == "https", DnisAddress.parse(url.absoluteString) != nil {
                decisionHandler(.cancel)
                openDnis(url.absoluteString)
                return
            }
            if shield.blocked(url) {
                decisionHandler(.cancel)
                return
            }
            if url.scheme == "https" || url.scheme == "http" {
                decisionHandler(.cancel)
                let cleaned = shield.stripTracking(url)
                if isSearchView && !isPrivateMode {
                    let clickedStr = cleaned.absoluteString
                    DispatchQueue.global(qos: .utility).async {
                        self.core.recordClick(url: clickedStr, isPrivate: false)
                    }
                }
                let navMethod = (navigationAction.request.httpMethod ?? "GET").uppercased()
                var navBody = navigationAction.request.httpBody
                if navBody == nil, navMethod != "GET", let stream = navigationAction.request.httpBodyStream {
                    stream.open()
                    var data = Data()
                    var buffer = [UInt8](repeating: 0, count: 16_384)
                    while stream.hasBytesAvailable {
                        let n = stream.read(&buffer, maxLength: buffer.count)
                        if n <= 0 { break }
                        data.append(buffer, count: n)
                    }
                    stream.close()
                    navBody = data
                }
                if navMethod == "POST", let h = cleaned.host?.lowercased(), WrapRuntime.isPqcWrappedOrigin(h) { lastPostHost = h }
                loadRemote(cleaned, method: navMethod, body: navBody, contentType: navigationAction.request.value(forHTTPHeaderField: "Content-Type"))
                return
            }
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
        if let url = webView.url {
            let shown = OriginRewrite.display(url)
            let isRealRemote = (shown.hasPrefix("http://") || shown.hasPrefix("https://")) && !shown.hasPrefix("https://elysium.local")
            if isRealRemote {
                pageURL = shown
                sweepCookies()
            }
        }
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        if let fallback = pendingDomainFallbackQuery {
            pendingDomainFallbackQuery = nil
            openSearch(query: fallback, tab: .organic, page: 1)
        }
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        if let fallback = pendingDomainFallbackQuery {
            pendingDomainFallbackQuery = nil
            openSearch(query: fallback, tab: .organic, page: 1)
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if let url = webView.url {
            let shown = OriginRewrite.display(url)
            let isRealRemote = (shown.hasPrefix("http://") || shown.hasPrefix("https://")) && !shown.hasPrefix("https://elysium.local")
            if isRealRemote {
                pendingDomainFallbackQuery = nil
                pageURL = shown
                omnibox = shown
                refreshLock(shown)
                sweepCookies()
                // T10: tell the cookie bridge whether this origin is PQC-wrapped.
                let wrappedFlag = WrapRuntime.isPqcWrappedOrigin(URL(string: shown)?.host?.lowercased() ?? "")
                webView.evaluateJavaScript("window.__elysiumWrappedHost = \(wrappedFlag);", completionHandler: nil)
                // Passive indexing of visited non-private pages into persistent local Organic index
                let js = "(function(){var t=document.title||'';var b=(document.body&&document.body.innerText)?document.body.innerText.slice(0,5000):'';var ls=[];var as=document.querySelectorAll('a[href]');for(var i=0;i<as.length&&ls.length<30;i++){if(as[i].href)ls.push(as[i].href);}return JSON.stringify({title:t,text:b,links:ls});})()"
                webView.evaluateJavaScript(js) { [weak self] result, _ in
                    guard let self, let jsonStr = result as? String,
                          let data = jsonStr.data(using: .utf8),
                          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
                    let title = obj["title"] as? String ?? ""
                    let text = obj["text"] as? String ?? ""
                    let links = obj["links"] as? [String] ?? []
                    DispatchQueue.global(qos: .utility).async {
                        self.core.recordVisitedPage(url: shown, title: title, text: text, links: links, isPrivate: self.isPrivateMode)
                        PredictiveTextRuntime.engine.recordVisitedUrl(shown, title: title, privateMode: self.isPrivateMode)
                    }
                }
            }
        }
    }

    // MARK: - Search & Internal Page Rendering

    private func renderOrganicResults(query: String, searchRes: SearchResult, page currentPageNum: Int, mixedScrapes: LiveReport?) -> String {
        let r = searchRes.result

        var items: [(title: String, url: String, snippet: String, badge: String, meta: String, isScraped: Bool)] = r.cards.compactMap { card in
            guard let safeURL = ElysiumCore.sanitizeExternalURL(card.url) else { return nil }
            let meta = String(format: "Mesh %.2f · %d/55 ch · C56 %.2fx", card.hybrid, card.activeChannels, card.compressionFactor)
            return (card.title, safeURL, card.snippet, "ElysiumX²", meta, false)
        }

        if let mixed = mixedScrapes {
            var seen = Set(items.map(\.url))
            for hit in mixed.hits {
                guard let safeURL = ElysiumCore.sanitizeExternalURL(hit.url), seen.insert(safeURL).inserted else { continue }
                items.append((hit.title, safeURL, hit.snippet, "Scraped · \(hit.source)", "Ephemeral session", true))
            }
        }

        let perPage = max(10, resultsPerPage)
        let total = items.count
        let totalPages = max(1, min(5, Int(ceil(Double(total) / Double(perPage)))))
        let safePage = min(max(1, currentPageNum), totalPages)
        let startIdx = (safePage - 1) * perPage
        let endIdx = min(total, startIdx + perPage)
        let slice = startIdx < endIdx ? Array(items[startIdx..<endIdx]) : []

        let devSummary = developerMode
            ? " · \(r.meshActiveChannelCount)/55 mesh channels · 63/63 algorithms · C56 Δ \(String(format: "%.2f", r.capstone56Delta)) · C57 \(r.capstone57Applied ? "active" : "idle")"
            : ""
        let summaryHtml = """
        <div class="meta-bar">
          <span><strong>\(total)</strong> results · Page \(safePage) of \(totalPages)\(devSummary)</span>
        </div>
        """

        let answerHtml: String
        if let settled = r.settledAnswer, !settled.isEmpty {
            answerHtml = "<div class='card settled'><strong>ElysiumX² Assessment</strong><p>\(escape(settled))</p></div>"
        } else {
            answerHtml = ""
        }

        let cardsHtml: String
        if slice.isEmpty {
            let retryHref = escape(makeSearchURL(query: query, tab: .organic, page: 1))
            let compareHref = escape(makeSearchURL(query: query, tab: .webCompare, page: 1))
            cardsHtml = """
            <div class="card settled">
              <div class="badge">Expanding Crawl</div>
              <h3>No exact match yet — expanding crawl</h3>
              <p class="muted">No indexed organic pages matched <strong>\(escape(query))</strong> yet. Run another organic crawl pass to expand your sharded local index, visit pages to index them passively, or try an ephemeral cookie-free lookup.</p>
              <div class="quick-links" style="margin-top:10px;margin-bottom:0;">
                <a href="\(retryHref)">Expand Organic Crawl</a>
                <a href="\(compareHref)">Open Web Compare</a>
              </div>
            </div>
            """
        } else {
            cardsHtml = slice.map { item in
                let badgeClass = item.isScraped ? "badge scraped" : "badge"
                return """
                <article class="result">
                  <div class="result-top">
                    <span class="\(badgeClass)">\(escape(item.badge))</span>
                    <span class="result-url">\(escape(displayDomain(item.url)))</span>
                  </div>
                  <h3><a href="\(escape(item.url))" rel="noreferrer noopener" referrerpolicy="no-referrer">\(escape(item.title))</a></h3>
                  <p class="snippet">\(escape(item.snippet))</p>
                  \(developerMode ? "<div class='result-meta'>\(escape(item.meta))</div>" : "")
                </article>
                """
            }.joined()
        }

        let paginationHtml = renderPagination(query: query, tab: .organic, current: safePage, totalPages: totalPages)
        return page("ElysiumX² · \(query)", summaryHtml + answerHtml + cardsHtml + paginationHtml)
    }

    private func renderWebCompare(query: String, report: LiveReport, page currentPageNum: Int) -> String {
        let perPage = max(10, resultsPerPage)
        let total = report.hits.count
        let totalPages = max(1, min(5, Int(ceil(Double(total) / Double(perPage)))))
        let safePage = min(max(1, currentPageNum), totalPages)
        let startIdx = (safePage - 1) * perPage
        let endIdx = min(total, startIdx + perPage)
        let slice = startIdx < endIdx ? Array(report.hits[startIdx..<endIdx]) : []

        let sourcesSummary = report.sources.map { "\($0.name): \($0.ok ? "\($0.count)" : "off")" }.joined(separator: " · ")
        let banner: String
        if developerMode {
            banner = """
            <div class="meta-bar">
              <span><strong>Web Compare</strong> (ephemeral <code>\(escape(report.sessionId))</code> · 0 cookies · \(report.setCookiesDiscarded) Set-Cookie discarded · DoH: \(escape(report.rotatedResolver)) · \(report.elapsedMs) ms)</span>
              <div class="muted" style="margin-top:4px">\(escape(sourcesSummary))</div>
            </div>
            """
        } else {
            banner = """
            <div class="meta-bar">
              <span><strong>Web Compare</strong> · <strong>\(total)</strong> cookie-free results · Page \(safePage) of \(totalPages)</span>
            </div>
            """
        }

        let cardsHtml: String
        if slice.isEmpty {
            cardsHtml = "<div class='card'><p class='muted'>No external scrape results returned for <strong>\(escape(query))</strong>.</p></div>"
        } else {
            cardsHtml = slice.compactMap { hit -> String? in
                guard let safeURL = ElysiumCore.sanitizeExternalURL(hit.url) else { return nil }
                return """
                <article class="result">
                  <div class="result-top">
                    <span class="badge scraped">Scraped · \(escape(hit.source))</span>
                    <span class="result-url">\(escape(displayDomain(safeURL)))</span>
                  </div>
                  <h3><a href="\(escape(safeURL))" rel="noreferrer noopener" referrerpolicy="no-referrer">\(escape(hit.title))</a></h3>
                  <p class="snippet">\(escape(hit.snippet))</p>
                </article>
                """
            }.joined()
        }

        let paginationHtml = renderPagination(query: query, tab: .webCompare, current: safePage, totalPages: totalPages)
        return page("Web Compare · \(query)", banner + cardsHtml + paginationHtml)
    }

    private func renderPagination(query: String, tab: SearchTab, current: Int, totalPages: Int) -> String {
        let maxPage = max(5, totalPages)
        var links: [String] = []
        if current > 1 {
            links.append("<a class='pg-btn' href='\(escape(makeSearchURL(query: query, tab: tab, page: current - 1)))'>‹ Prev</a>")
        }
        for p in 1...maxPage {
            let cls = p == current ? "pg-num active" : "pg-num"
            links.append("<a class='\(cls)' href='\(escape(makeSearchURL(query: query, tab: tab, page: p)))'>\(p)</a>")
        }
        if current < maxPage {
            links.append("<a class='pg-btn' href='\(escape(makeSearchURL(query: query, tab: tab, page: current + 1)))'>Next ›</a>")
        }
        return "<nav class='pagination' aria-label='Pagination'>\(links.joined())</nav>"
    }

    private func renderInternalPage(_ url: String) -> String {
        if url.contains("elysium://wiki") {
            return renderWiki()
        }
        if url.contains("elysium://model") {
            let traceRows = (core.last?.trace ?? []).map { t in
                "<tr><td>\(escape(t.id))</td><td>\(escape(t.name))</td><td>\(t.ran ? "active" : "skipped")</td><td>\(escape(t.summary))</td></tr>"
            }.joined()
            return page("Engine Status", """
            <div class="card">
              <h3>ElysiumX² Active 1 + 5 + 55 + 2 Mesh</h3>
              <pre>\(escape(core.statusJSON()))</pre>
            </div>
            <div class="card">
              <table>
                <thead><tr><th>ID</th><th>Algorithm</th><th>State</th><th>Telemetry</th></tr></thead>
                <tbody>\(traceRows)</tbody>
              </table>
            </div>
            """)
        }
        if url.contains("elysium://dns") {
            return page("15-DNS Resolvers", "<div class='card'><h3>15-DNS Quorum Resolvers</h3><pre>\(escape(dns.statusJSON()))</pre></div>")
        }
        if url.contains("elysium://shield") {
            return page("Shield", "<div class='card'><h3>Tracker &amp; Ad Shield</h3><pre>\(escape(shield.statusJSON()))</pre></div>")
        }
        if url.contains("elysium://pqc") || url.contains("elysium://security") {
            return page("PQC Security & Lock", renderPqcSecurity())
        }
        if url.contains("elysium://irc") {
            let src = dnisPendingSource
            dnisPendingSource = DnisActionGuard.Source(userInitiated: true)
            let initial = page("DNIS IRC", DnisOnboardingSession.shared.renderIrcWizardHtml(status: DnisGateway.IrcStatus(service: nil, router: nil, health: DnisOnboardingSession.shared.ircHealth)))
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                _ = DnisActionGuard.applyIfAuthorized(url, source: src)
                let st = DnisGateway.ircContainerStatus()
                DnisOnboardingSession.shared.ircHealth = st.health
                let body = DnisOnboardingSession.shared.renderIrcWizardHtml(status: st)
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.handleDnisWizardNativeEffects()
                    if self.pageURL.hasPrefix("elysium://irc") {
                        self.webView.loadHTMLString(self.page("DNIS IRC", body), baseURL: URL(string: "https://elysium.local/"))
                    }
                }
            }
            return initial
        }
        if url.contains("elysium://dnis") {
            let src = dnisPendingSource
            dnisPendingSource = DnisActionGuard.Source(userInitiated: true)
            let initial = page("DNIS Distributed Network", DnisOnboardingSession.shared.renderHtml(currentAddress: nil))
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                _ = DnisActionGuard.applyIfAuthorized(url, source: src)
                DnisOnboardingSession.shared.refreshGatewayState()
                let updated = DnisOnboardingSession.shared.renderHtml(currentAddress: nil)
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.handleDnisWizardNativeEffects()
                    if self.pageURL.hasPrefix("elysium://dnis") {
                        self.webView.loadHTMLString(self.page("DNIS Distributed Network", updated), baseURL: URL(string: "https://elysium.local/"))
                    }
                }
            }
            return initial
        }
        if url.contains("elysium://cookies") {
            return page("Cookie Vault", """
            <div class="card">
              <h3>Tier-2 Encrypted Cookie Vault</h3>
              <p class="muted">Your site cookies stay encrypted locally on this device. External Web Compare scrapes run in completely separate, wiped, cookie-free ephemeral sessions and never import or share cookies with your vault.</p>
              <pre>\(escape(pqc.statusJSON()))</pre>
            </div>
            """)
        }
        if url.contains("elysium://vault") {
            return page("Password Vault", "<div class='card'><p>URL-bound PQC-encrypted password vault.</p></div>")
        }
        if url.contains("elysium://feedback") {
            let items = URLComponents(string: url)?.queryItems ?? []
            let id = items.first(where: { $0.name == "id" })?.value ?? ""
            let useful = items.first(where: { $0.name == "useful" })?.value == "1"
            if !id.isEmpty { core.recordFeedback(id, useful: useful) }
            return page("Feedback", "<div class='card'><p>Recorded feedback for \(escape(id)).</p></div>")
        }
        return home()
    }

    /// elysium://pqc Security & Lock page (4-OS parity with Android, macOS, Windows): one card per bound HTTPS origin.
    private func renderPqcSecurity() -> String {
        let status = (try? JSONSerialization.jsonObject(with: Data(pqc.statusJSON().utf8))) as? [String: Any]
        let keyring = status?["keyring"] as? [String: Any] ?? [:]
        let fingerprint = keyring["fingerprint"] as? String ?? ""
        let mlDsa = keyring["mlDsa"] as? String ?? "ML-DSA-65"
        let kem = keyring["kem"] as? String ?? "ML-KEM-768"
        let hosts = Set(WrapRuntime.modes.keys).union(pqc.boundOriginHosts).sorted()
        let cards = hosts.map { host -> String in
            let inspection = WrapRuntime.inspection(host: host, fingerprint: pqc.leaf(for: host).map { VaultCrypto.sha3_256($0).hex } ?? "", tlsVersion: pqc.tlsVersion(for: host) ?? "", failed: pqc.isFailed(host))
            let color = inspection.lock.isEmpty ? (inspection.mode == "UNIDIRECTIONAL" ? "maroon" : "") : inspection.lock
            let title = inspection.title.isEmpty ? (color == "maroon" ? "Unidirectional browser-side overlay" : (inspection.badge ?? "")) : inspection.title
            return "<div class='card'><h3>\(escape(host)) · \(escape(color.isEmpty ? "—" : color.uppercased()))</h3>" +
                "<p>\(escape(title))</p>" +
                pqcStatusLines(inspection, sealedCookies: pqc.sealedCookieCount(for: host)) +
                (WrapRuntime.isPqcWrappedOrigin(host) ? "<p class='muted'>\(escape(BrowserModel.wrappedPostNotice))\(lastPostHost == host ? " A POST submission from this site was observed." : "")</p>" : "") +
                "</div>"
        }.joined()
        return """
        <div class="card"><p>Dynamic keyring fingerprint: <strong>\(escape(fingerprint))</strong></p>
        <p class="muted">\(escape(mlDsa)) · \(escape(kem)) · active K_sess suite follows the bound origin.</p></div>
        \(cards.isEmpty ? "<div class='card'><p class='muted'>No HTTPS origin bound yet.</p></div>" : cards)
        """
    }

    /// elysium://pqc card status lines. Maroon (non-Certbot) origins run only the local unidirectional
    /// browser-side overlay, so the server-side Certbot tier fields would all read n/a; show plain
    /// Browser Overlay / Server Certbot status instead. Certbot-enabled origins (Green, Amber, Red)
    /// keep the full Tier 1/2/3, active K_sess suite and sealed cookie detail.
    private func pqcStatusLines(_ inspection: LockInspection, sealedCookies: Int) -> String {
        if inspection.lock == "maroon" && inspection.mode == "UNIDIRECTIONAL" {
            return "<p>Browser Overlay: Active (TLS leaf-bound · Unidirectional PQC · \(sealedCookies) sealed cookies)</p>" +
                "<p>Server Certbot: Not installed on this site (standard HTTPS)</p>"
        }
        return "<p>Tier 1: \(escape(inspection.algSuite ?? "n/a")) · Tier 2: \(escape(inspection.dnsQuorum ?? "n/a"))</p>" +
            "<p>Tier 3: \(escape(inspection.ipfsLock ?? "Not Enabled")) · \(escape(inspection.ipfsCid ?? "n/a")) · epoch \(escape(inspection.ipfsEpoch.map(String.init) ?? "n/a"))</p>" +
            "<p>Active K_sess suite: \(escape(inspection.suite ?? "none")) · Sealed cookies: \(sealedCookies)</p>"
    }

    private func renderWiki() -> String {
        page("ElysiumX² Wiki", """
        <div class="card">
          <div class="badge">ElysiumX² Self-Sovereign Search Wiki</div>
          <h2>How ElysiumX² Search Works</h2>
          <p><strong>ElysiumX²</strong> is a self-sovereign, on-device search engine built directly into your browser. Organic searches execute locally on your device with no third-party search server tracking your queries or profiling your browsing.</p>
          <div class="wiki-search-wrap">
            <input id="wiki-search" type="search" placeholder="Search ElysiumX² Wiki documentation…" autocomplete="off" aria-label="Search ElysiumX² Wiki">
            <div id="wiki-count" class="muted" style="margin-top:6px;font-size:12px;">Showing all 6 documentation sections · Internal help only (isolated from web search)</div>
          </div>
        </div>
        <div class="card wiki-section">
          <h3>1. Active 1 + 5 + 55 + 2 Interconnected Mesh</h3>
          <p>Every organic query runs through a unified local mesh with zero idle or orphan algorithms:</p>
          <ul>
            <li><strong>1 Master Orchestrator</strong> coordinating all stages end-to-end.</li>
            <li><strong>5 Cognitive Stages</strong> — Perceive, Integrate, Reason, Generate, and Reflect.</li>
            <li><strong>55 Interconnected Channels</strong> — tokenization, stemming, entity/numeric/temporal extraction, multidisciplinary routing, TF-IDF, cosine similarity, Jaccard overlap, query coverage, BM25 inverted-index retrieval, title/URL-slug/heading boosts, exact-phrase &amp; proximity scoring, thin-content/spam demotion, PageRank link-authority scoring, freshness weighting, feedback priors, and 4-shard merging.</li>
            <li><strong>Capstone 56 (Compounded Recursive Compression)</strong> — compresses multi-channel shard vectors and enforces domain-diversity balancing (max 3 results per host per 50-result page).</li>
            <li><strong>Capstone 57 (Reverse Coordination)</strong> — audits coverage and contradictions, performs a reverse-coordinated second pass, and updates your compressed learned host weight ledger.</li>
          </ul>
        </div>
        <div class="card wiki-section">
          <h3>2. Hybrid Organic Discovery &amp; Sharded Compressed Index</h3>
          <p>Your on-device crawler combines Common Crawl CDX open-web discovery, primary-source external link extraction, robots-compliant <code>sitemap.xml</code> discovery, direct RFC 1436 TCP/70 directory traversal, and passive indexing of non-private pages you visit. Pages are canonicalized, deduplicated, and stored atomically across 16 gzip-compressed shards (<code>organic-shard-00.json.gz</code>..<code>15.json.gz</code>) with a 4,000-document LRU quality cap and a compressed learned ranking ledger (<code>ranking-ledger.json.gz</code>).</p>
        </div>
        <div class="card wiki-section">
          <h3>3. Ephemeral, Cookie-Free Web Compare Scraping</h3>
          <p>When you open the <strong>Web Compare</strong> tab or enable <strong>Mix Scraped Engines</strong> in the top-right <strong>⋮</strong> menu, ElysiumX² fetches external search results inside a brand-new ephemeral session:</p>
          <ul>
            <li>Every new scraped search wipes the previous scrape session before starting.</li>
            <li>Zero <code>Cookie</code> headers are sent, and all incoming <code>Set-Cookie</code> headers are discarded immediately.</li>
            <li>Scraped results are clearly labeled and kept separate from your pure organic index.</li>
          </ul>
        </div>
        <div class="card wiki-section">
          <h3>4. Persistent Local Tier-2 Encrypted Cookie Vault &amp; Private Mode Firewall</h3>
          <p>Cookies for websites you actually choose to sign into are swept out of the WebView and sealed inside your local Tier-2 Encrypted Cookie Vault on this device. Private Mode tabs are strictly firewalled and never write visited pages or learned ranking weights to disk.</p>
        </div>
        <div class="card wiki-section">
          <h3>5. Unified URL &amp; Search Bar</h3>
          <p>Type a full URL or domain (like <code>example.com</code>) in the top bar to open it directly — if a domain is unreachable, ElysiumX² automatically falls back to an Organic search. Type plain words to search organically right away.</p>
        </div>
        <div class="card wiki-section">
          <h3>6. Hardened Internal Security (CSP &amp; URL Sanitizer)</h3>
          <p>All internal <code>elysium://</code> views enforce a strict Content-Security-Policy (<code>default-src 'none'</code>), and every crawled or rendered link passes through a hardened URL sanitizer that blocks <code>javascript:</code>, <code>data:</code>, and <code>file://</code> URLs.</p>
        </div>
        <script>
          (function(){
            var input = document.getElementById('wiki-search');
            var countEl = document.getElementById('wiki-count');
            var sections = Array.prototype.slice.call(document.querySelectorAll('.wiki-section'));
            if (!input || !countEl) return;
            input.addEventListener('input', function(){
              var q = (input.value || '').trim().toLowerCase();
              var shown = 0;
              sections.forEach(function(el){
                var ok = !q || el.textContent.toLowerCase().indexOf(q) !== -1;
                el.style.display = ok ? '' : 'none';
                if (ok) shown++;
              });
              countEl.textContent = q
                ? ('Matched ' + shown + ' of ' + sections.length + ' Wiki sections for "' + input.value.trim() + '"')
                : ('Showing all ' + sections.length + ' documentation sections · Internal help only (isolated from web search)');
            });
          })();
        </script>
        """, allowWikiScript: true)
    }

    /// Clean, compact home view — NO oversized hero logo and NO duplicate mid-page search box!
    private func home() -> String {
        let docCount = core.engine.organicDocumentCount
        let recent = core.engine.allDocs().filter { ElysiumCore.isExternalWebURL($0.url) }.prefix(8).map { doc in
            """
            <article class="result">
              <div class="result-top">
                <span class="badge">ElysiumX²</span>
                <span class="result-url">\(escape(displayDomain(doc.url)))</span>
              </div>
              <h3><a href="\(escape(doc.url))" rel="noreferrer noopener" referrerpolicy="no-referrer">\(escape(doc.title))</a></h3>
              <p class="snippet">\(escape(String(doc.text.prefix(180))))</p>
            </article>
            """
        }.joined()
        let homeSubtitle = developerMode
            ? "<strong>ElysiumX²</strong> · <strong>\(docCount)</strong> local organic documents indexed · Developer Mode active"
            : "<strong>ElysiumX²</strong> · Private, self-sovereign browser — search or enter any web address above."
        let devQuickLink = developerMode ? "<a href=\"elysium://model\">Engine Diagnostics</a>" : ""
        return page("ElysiumX²", """
        <div class="meta-bar">
          <span>\(homeSubtitle)</span>
        </div>
        <div class="quick-links">
          <a href="elysium://search?q=how+to+make+money&amp;tab=organic&amp;page=1">Explore Web</a>
          <a href="elysium://search?q=DNS+TLS+networking&amp;tab=organic&amp;page=1">Security &amp; Networking</a>
          <a href="elysium://wiki">How ElysiumX² Works</a>
          \(devQuickLink)
        </div>
        \(recent)
        """)
    }

    private func displayDomain(_ raw: String) -> String {
        guard let url = URL(string: raw), let host = url.host else { return raw }
        let path = url.path == "/" ? "" : url.path
        return host + (path.count > 42 ? String(path.prefix(42)) + "…" : path)
    }

    private func page(_ title: String, _ body: String, allowWikiScript: Bool = false) -> String {
        let bg = darkMode ? "#121316" : "#ffffff"
        let surface = darkMode ? "#1e1f24" : "#f8f9fa"
        let elevated = darkMode ? "#282a31" : "#f1f3f4"
        let border = darkMode ? "#343741" : "#dadce0"
        let text = darkMode ? "#f1f3f5" : "#202124"
        let muted = darkMode ? "#9aa0a6" : "#5f6368"
        let link = darkMode ? "#8ab4f8" : "#1a0dab"
        let accent = darkMode ? "#8ab4f8" : "#1a73e8"
        let nextTheme = darkMode ? "light" : "dark"
        let darkLabel = darkMode ? "On" : "Off"
        return """
        <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">
        <meta http-equiv="Content-Security-Policy" content="\(allowWikiScript ? "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none';" : "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none';")">
        <title>\(escape(title))</title><style>
          .wiki-search-wrap { margin-top:10px; }
          #wiki-search { width:100%; padding:8px 11px; border-radius:8px; border:1px solid var(--border); background:var(--elevated); color:var(--text); font-size:13px; outline:none; }
          #wiki-search:focus { border-color:var(--accent); }
          :root { --bg:\(bg); --surface:\(surface); --elevated:\(elevated); --border:\(border); --text:\(text); --muted:\(muted); --link:\(link); --accent:\(accent); }
          * { box-sizing:border-box; }
          body { margin:0; min-height:100vh; display:flex; flex-direction:column; font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; background:var(--bg); color:var(--text); }
          a { color:var(--link); text-decoration:none; }
          a:hover { text-decoration:underline; }
          main { width:100%; max-width:820px; margin:0 auto; padding:10px 14px 20px; flex:1; }
          .meta-bar { font-size:12px; color:var(--muted); padding:6px 2px 10px; border-bottom:1px solid var(--border); margin-bottom:10px; }
          .quick-links { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; }
          .quick-links a { background:var(--elevated); border:1px solid var(--border); color:var(--text); padding:5px 11px; border-radius:999px; font-size:12px; }
          .dnis-btn-row { display:flex; flex-wrap:wrap; gap:8px; margin:8px 0; }
          .dnis-btn { display:inline-flex; align-items:center; justify-content:center; padding:8px 14px; border-radius:8px; background:var(--elevated); border:1px solid var(--border); color:var(--text); font-size:13px; font-weight:600; text-decoration:none; }
          .dnis-btn.primary { background:#1f8a3b; border-color:#1f8a3b; color:#ffffff; }
          .dnis-btn:hover { opacity:0.9; text-decoration:none; }
          .result { padding:11px 2px; border-bottom:1px solid var(--border); }
          .result-top { display:flex; align-items:center; gap:8px; margin-bottom:3px; flex-wrap:wrap; }
          .badge { display:inline-block; font-size:11px; font-weight:600; color:var(--accent); background:var(--elevated); border:1px solid var(--border); padding:1px 7px; border-radius:999px; }
          .badge.scraped { color:var(--muted); }
          .result-url { font-size:12px; color:var(--muted); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:75%; }
          .result h3 { margin:2px 0 4px; font-size:16px; font-weight:500; line-height:1.3; }
          .snippet { margin:0 0 4px; font-size:13px; color:var(--text); opacity:0.9; }
          .result-meta { font-size:11px; color:var(--muted); }
          .card { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:14px; margin-bottom:12px; }
          .card.settled { border-left:3px solid var(--accent); }
          .card h2, .card h3 { margin:4px 0 8px; }
          .card ul { margin:6px 0 0 18px; padding:0; }
          .card li { margin-bottom:5px; }
          .muted { color:var(--muted); }
          pre { white-space:pre-wrap; word-break:break-word; font-size:12px; background:var(--elevated); padding:10px; border-radius:8px; overflow:auto; }
          table { width:100%; border-collapse:collapse; font-size:12px; }
          td, th { text-align:left; padding:6px 5px; border-bottom:1px solid var(--border); }
          .dir-list { font-family:ui-monospace,Menlo,monospace; font-size:12px; }
          .dir-row { padding:4px 0; }
          .dir-info { padding:2px 0; color:var(--muted); }
          .pagination { display:flex; align-items:center; justify-content:center; gap:6px; padding:18px 0 8px; flex-wrap:wrap; }
          .pg-num, .pg-btn { display:inline-flex; align-items:center; justify-content:center; min-width:34px; height:34px; padding:0 10px; border-radius:999px; background:var(--elevated); border:1px solid var(--border); color:var(--text); font-size:13px; font-weight:500; }
          .pg-num.active { background:var(--accent); color:#ffffff; border-color:var(--accent); }
          .footer { margin-top:auto; padding:10px 14px; border-top:1px solid var(--border); background:var(--surface); display:flex; flex-wrap:wrap; gap:14px; justify-content:center; font-size:12px; color:var(--muted); }
          .footer a { color:var(--muted); }
        </style></head><body><main>\(body)</main><footer class="footer"><a href="elysium://wiki">Wiki</a><a href="elysium://theme?mode=\(nextTheme)">Dark Mode: \(darkLabel)</a><a href="elysium://pqc">Security</a><a href="elysium://dns">DNS</a><a href="elysium://shield">Shield</a><a href="elysium://cookies">Cookies</a>\(developerMode ? "<a href='elysium://model'>Engine</a>" : "")</footer></body></html>
        """
    }

    private func escape(_ value: String) -> String {
        value
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&#39;")
    }
}

struct WebViewContainer: UIViewRepresentable {
    let model: BrowserModel
    func makeUIView(context: Context) -> WKWebView { model.webView }
    func updateUIView(_ uiView: WKWebView, context: Context) {}
}
