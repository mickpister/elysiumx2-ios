import SwiftUI
import UIKit
import WebKit

struct VaultView: View {
    @ObservedObject var model: BrowserModel
    @State private var master = ""
    @State private var siteURL = ""
    @State private var password = ""
    @State private var status = "Vault locked"
    @State private var recovered = ""
    @State private var entries: [String] = []

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text(status)) {
                    SecureField("Master password", text: $master)
                    HStack(spacing: 8) {
                        Button("Create") { create() }
                            .buttonStyle(.borderedProminent).controlSize(.small).lineLimit(1).frame(maxWidth: .infinity)
                        Button("Unlock") { unlock() }
                            .buttonStyle(.bordered).controlSize(.small).lineLimit(1).frame(maxWidth: .infinity)
                        Button("Lock") { lock() }
                            .buttonStyle(.bordered).controlSize(.small).lineLimit(1).frame(maxWidth: .infinity)
                    }
                }
                Section(header: Text("Site password")) {
                    TextField("Site URL", text: $siteURL)
                        .autocapitalization(.none)
                    SecureField("Site password", text: $password)
                    HStack(spacing: 8) {
                        Button("Save") { save() }
                            .buttonStyle(.borderedProminent).controlSize(.small).lineLimit(1).frame(maxWidth: .infinity)
                        Button("Lookup") { lookup() }
                            .buttonStyle(.bordered).controlSize(.small).lineLimit(1).frame(maxWidth: .infinity)
                        Button("Copy") { copy() }
                            .buttonStyle(.bordered).controlSize(.small).lineLimit(1).frame(maxWidth: .infinity)
                    }
                    HStack(spacing: 8) {
                        Button("Autofill") { autofill() }
                            .buttonStyle(.borderedProminent).controlSize(.small).lineLimit(1).frame(maxWidth: .infinity)
                        Button("Delete", role: .destructive) { deleteEntry() }
                            .buttonStyle(.bordered).controlSize(.small).lineLimit(1).frame(maxWidth: .infinity)
                    }
                    if !recovered.isEmpty {
                        Text(recovered).font(.system(.footnote, design: .monospaced))
                    }
                }
                Section(header: Text("Saved sites")) {
                    if entries.isEmpty { Text("No saved sites") }
                    ForEach(entries, id: \.self) { origin in
                        Button(origin) {
                            siteURL = origin
                            lookup()
                        }
                    }
                }
            }
            .navigationTitle("Password vault")
        }
        .onAppear {
            if siteURL.isEmpty { siteURL = model.omnibox }
            refresh()
            _ = VaultSelfTest.run()
        }
    }

    private func create() {
        do {
            try model.vault.create(masterPassword: master)
            refresh("created")
        } catch {
            refresh("create failed")
        }
    }

    private func unlock() {
        refresh(model.vault.unlock(masterPassword: master) ? "unlocked" : "unlock failed")
    }

    private func lock() {
        model.vault.lock()
        recovered = ""
        refresh("locked")
    }

    private func save() {
        do {
            let entry = try model.vault.saveDerived(siteURL: siteURL, password: password)
            recovered = entry.password
            refresh("saved")
        } catch {
            refresh("save failed")
        }
    }

    private func lookup() {
        if model.vault.locked {
            recovered = ""
            refresh("vault is locked")
            return
        }
        if let entry = model.vault.lookup(siteURL) {
            recovered = entry.password
            refresh("found")
        } else {
            recovered = ""
            refresh("no entry")
        }
    }

    private func copy() {
        guard !recovered.isEmpty else { return }
        UIPasteboard.general.string = recovered
        refresh("copied")
    }

    private func autofill() {
        guard !recovered.isEmpty else { return }
        let escaped = recovered.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "'", with: "\\'")
        let script = "document.querySelectorAll('input[type=password]').forEach(function(el){el.value='\(escaped)';el.dispatchEvent(new Event('input',{bubbles:true}));});"
        model.webView.evaluateJavaScript(script, completionHandler: nil)
        refresh("filled")
    }

    private func deleteEntry() {
        do {
            try model.vault.remove(siteURL: siteURL)
            recovered = ""
            refresh("deleted")
        } catch {
            refresh("delete failed")
        }
    }

    private func refresh(_ message: String? = nil) {
        let base = model.vault.exists ? (model.vault.locked ? "Vault locked" : "Vault unlocked") : "No vault yet"
        status = message == nil ? base : "\(base) · \(message!)"
        entries = model.vault.listOrigins()
    }
}

enum VaultSelfTest {
    static func run() -> Bool {
        let empty = Md6.hash128Hex(Data())
        let abc = Md6.hash128Hex(Data("abc".utf8))
        let derived = try? VaultDerive.deriveSitePassword(password: "correct horse", siteUrl: "https://example.com/login")
        let other = try? VaultDerive.deriveSitePassword(password: "correct horse", siteUrl: "https://example.org")
        let ipv6 = try? VaultDerive.normalizeOrigin("https://[::1]:8443")
        let idn = try? VaultDerive.normalizeOrigin("https://bücher.example")
        let idnHash = try? VaultDerive.deriveSitePassword(password: "correct horse", siteUrl: "https://bücher.example")
        let punyHash = try? VaultDerive.deriveSitePassword(password: "correct horse", siteUrl: "https://xn--bcher-kva.example")
        var oversized = PasswordVault.seal(masterPassword: "master-password", entries: [])
        if oversized.count > 10 {
            oversized[6] = 0x3b
            oversized[7] = 0x9a
            oversized[8] = 0xca
            oversized[9] = 0x00
        }
        let started = Date()
        let rejected = PasswordVault.open(masterPassword: "master-password", raw: oversized) == nil
        let fast = Date().timeIntervalSince(started) < 0.5
        return empty == "032f75b3ca02a393196a818328bd32e8"
            && abc == "8db50d79cf42fe7d1807ebaa15329c61"
            && derived == "454b708c02ee1d9449f06270d45a6d3e"
            && other == "2902c1ae8b966f8f4851b5fc1ed17987"
            && derived != other
            && ipv6 == "https://[::1]:8443"
            && idn == "https://xn--bcher-kva.example"
            && idnHash == punyHash
            && rejected
            && fast
            && openInteropFixtures()
    }

    static func openInteropFixtures() -> Bool {
        let candidates = [
            "packages/password-vault/fixtures",
            "../packages/password-vault/fixtures",
            "../../packages/password-vault/fixtures",
            "../../../packages/password-vault/fixtures",
        ]
        for dir in candidates {
            let desktop = URL(fileURLWithPath: dir).appendingPathComponent("desktop-vault.bin")
            let android = URL(fileURLWithPath: dir).appendingPathComponent("android-vault.bin")
            if FileManager.default.fileExists(atPath: desktop.path) {
                guard let raw = try? Data(contentsOf: desktop),
                      let opened = PasswordVault.open(masterPassword: "master-password", raw: raw),
                      opened.first?.password == "454b708c02ee1d9449f06270d45a6d3e" else { return false }
            }
            if FileManager.default.fileExists(atPath: android.path) {
                guard let raw = try? Data(contentsOf: android),
                      let opened = PasswordVault.open(masterPassword: "master-password", raw: raw),
                      opened.first?.password == "454b708c02ee1d9449f06270d45a6d3e" else { return false }
            }
        }
        return true
    }
}
