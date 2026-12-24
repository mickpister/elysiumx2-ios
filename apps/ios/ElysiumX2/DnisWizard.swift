
// MARK: - DNIS Wizard Complete Script (iOS / iSH Shell), synchronized with elysiumx2-dnis-container
// The browser only PREPARES the DNIS identity, SSH keys and container parameters. It never installs,
// builds or starts the local container. The self-contained script produced here is what the user pastes
// into iSH Shell (Alpine) to install dependencies, place the keys, clone and build the container
// repository, write the prepared parameters, start the localhost 127.0.0.1:<port> SSH listener and connect.

struct DnisWizardParams {
    var label: String
    var distributedId: String
    var containerName: String
    var port: Int
    var flavor: String
    var tierMb: Int
    var privateKeyPem: String
    var publicKeyOpenSsh: String
    var sshConfigSnippet: String
    var bhcTokenId: String
    var genesisMerkleRoot: String
}

struct DnisKeyPlacement {
    var item: String
    var title: String
    var path: String
    var permissions: String
    var purpose: String
}

struct DnisExportFile {
    var filename: String
    var content: String
}

enum DnisWizard {
    static let shellName = "iSH Shell"
    static let repoUrl = "https://github.com/mickpister/elysiumx2-dnis-container.git"
    static let heredocMark = "ELYSIUM_DNIS_EOF"

    static let preparationNotice = "The browser only prepares the DNIS identity, SSH keys and container parameters. Nothing is installed, built or running on this device until you run the Wizard Complete Script in iSH Shell."

    static let upfrontBanner = "Nothing is installed, built or listening on 127.0.0.1:2222 (or any 2222+ port) until you paste and run the Wizard Complete Script at the bottom of this page in iSH Shell. The steps below only prepare your DNIS identity, SSH keys and container parameters."

    static let clipboardWarning = "Security Warning: This script auto-installs your private and public SSH key pair. Before copying and pasting, please go offline (or use the Export button instead of the clipboard), and immediately clear your clipboard cache after pasting into iSH Shell. Also clear your keyboard / OS clipboard history, which may keep a copy of the script."

    static let modules = [
        "DNIS daemon toggled & Genesis Anchor verified",
        "BHC network-wide token issued",
        "DNIS distributed ID & parameters prepared",
        "SSH keypair & config prepared (and private key exported if desired)",
        "Ready to run the Wizard Complete Script in iSH Shell",
    ]

    static func paramsFor(_ r: DnisOnboardingResult, flavor: String, tierMb: Int) -> DnisWizardParams {
        let c = r.sshCredentials
        let label = String(r.distributedId.split(separator: ".").first ?? "")
        return DnisWizardParams(
            label: label, distributedId: r.distributedId, containerName: c.nameCard.containerHandle,
            port: c.binding.port, flavor: flavor, tierMb: tierMb,
            privateKeyPem: c.clientPrivateKeyPem, publicKeyOpenSsh: c.clientAuthorizedKeyLine,
            sshConfigSnippet: c.sshConfigSnippet, bhcTokenId: r.networkToken.certificate.bhcId,
            genesisMerkleRoot: r.importDescriptor.merkleGenesisRootHex
        )
    }

    static func sanitizeLabel(_ label: String) throws -> String {
        var clean = ""
        for ch in label.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
            let v = ch.unicodeScalars.first!.value
            let ok = (v >= 0x61 && v <= 0x7a) || (v >= 0x30 && v <= 0x39) || v == 0x2d
            clean.append(ok ? ch : "-")
        }
        while clean.hasPrefix("-") { clean.removeFirst() }
        while clean.hasSuffix("-") { clean.removeLast() }
        clean = String(clean.prefix(32))
        while clean.hasSuffix("-") { clean.removeLast() }
        if clean.isEmpty { throw DnisWizardError.invalidLabel }
        return clean
    }

    static func canonicalFlavor(_ flavor: String?) -> String {
        switch (flavor ?? "alpine").trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "void", "void-musl": return "void-musl"
        case "debian", "debian-slim": return "debian-slim"
        case "ubuntu", "ubuntu-minimal": return "ubuntu-minimal"
        case "devuan", "devuan-slim": return "devuan-slim"
        default: return "alpine"
        }
    }

    private static func matches(_ s: String, _ pattern: String) -> Bool {
        s.range(of: pattern, options: .regularExpression) != nil
    }

    private static func safeToken(_ value: String?, _ fallback: String, _ pattern: String) -> String {
        let v = (value ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return (!v.isEmpty && matches(v, pattern)) ? v : fallback
    }

    static func toOpenSshPublicKey(_ publicKey: String, comment: String) -> String {
        let parts = publicKey.trimmingCharacters(in: .whitespacesAndNewlines).split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" })
        let body = parts.count > 1 ? String(parts[1]) : ""
        return "ssh-ed25519 \(body) \(comment)"
    }

    private static func normalizePem(_ pem: String) throws -> String {
        let body = pem.replacingOccurrences(of: "\r\n", with: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        guard matches(body, "-----BEGIN [A-Z ]*PRIVATE KEY-----"), matches(body, "-----END [A-Z ]*PRIVATE KEY-----") else { throw DnisWizardError.invalidKey }
        guard !body.contains(heredocMark) else { throw DnisWizardError.invalidKey }
        return body + "\n"
    }

    private struct N {
        var label: String
        var distributedId: String
        var containerName: String
        var port: Int
        var flavor: String
        var tierMb: Int
        var privateKeyPem: String
        var publicKey: String
        var sshConfigSnippet: String
        var bhcTokenId: String
        var genesisMerkleRoot: String
    }

    private static func normalize(_ p: DnisWizardParams) throws -> N {
        let label = try sanitizeLabel(p.label)
        let port = (p.port >= 1 && p.port <= 65535) ? p.port : 2222
        let distributedId = safeToken(p.distributedId, label, "^[A-Za-z0-9._-]{1,128}$")
        var snippet = p.sshConfigSnippet.replacingOccurrences(of: "\r\n", with: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        if snippet.isEmpty || snippet.contains(heredocMark) || !matches(snippet, "(?m)^Host\\s+") {
            snippet = [
                "# ElysiumX2 DNIS Localhost-Only SSH Binding for \(distributedId)",
                "Host elysium-\(label)", "  HostName 127.0.0.1", "  Port \(port)", "  User elysium",
                "  IdentityFile ~/.ssh/elysium_\(label)_ed25519", "  IdentitiesOnly yes",
                "  PasswordAuthentication no", "  KbdInteractiveAuthentication no", "  StrictHostKeyChecking accept-new",
                "  ServerAliveInterval 20", "  ServerAliveCountMax 3",
            ].joined(separator: "\n")
        }
        return N(
            label: label, distributedId: distributedId,
            containerName: safeToken(p.containerName, "elysium-\(label)", "^[A-Za-z0-9._-]{1,128}$"),
            port: port, flavor: canonicalFlavor(p.flavor), tierMb: p.tierMb,
            privateKeyPem: try normalizePem(p.privateKeyPem),
            publicKey: toOpenSshPublicKey(p.publicKeyOpenSsh, comment: "elysiumx2-dnis-\(label)"),
            sshConfigSnippet: snippet + "\n",
            bhcTokenId: safeToken(p.bhcTokenId, "", "^[A-Za-z0-9:._-]{0,200}$"),
            genesisMerkleRoot: safeToken(p.genesisMerkleRoot, "", "^[A-Fa-f0-9]{0,256}$")
        )
    }

    private static func jsonString(_ s: String) -> String {
        var out = "\""
        for ch in s.unicodeScalars {
            switch ch {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            default: out.unicodeScalars.append(ch)
            }
        }
        return out + "\""
    }

    private static func containerParamsJson(_ n: N) -> String {
        [
            "{",
            "  \"schema\": \"elysiumx2-dnis-container-params/1\",",
            "  \"preparedBy\": \"ElysiumX2 browser (parameters only; the browser does not install, build or start the container)\",",
            "  \"label\": \(jsonString(n.label)),",
            "  \"distributedId\": \(jsonString(n.distributedId)),",
            "  \"containerName\": \(jsonString(n.containerName)),",
            "  \"port\": \(n.port),",
            "  \"bindHost\": \"127.0.0.1\",",
            "  \"flavor\": \(jsonString(n.flavor)),",
            "  \"tierMb\": \(n.tierMb),",
            "  \"bhcTokenId\": \(jsonString(n.bhcTokenId)),",
            "  \"genesisMerkleRoot\": \(jsonString(n.genesisMerkleRoot)),",
            "  \"repository\": \(jsonString(repoUrl)),",
            "  \"authorizedKeys\": \(jsonString("~/.elysiumx2-dnis/\(n.label)/authorized_keys")),",
            "  \"flavorInstallCommand\": \(jsonString("./scripts/elysium-install.sh \(n.flavor) nginx none"))",
            "}",
            "",
        ].joined(separator: "\n")
    }

    private static func shQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    private static func heredoc(_ name: String, _ body: String) -> [String] {
        var b = body
        if b.hasSuffix("\n") { b.removeLast() }
        return ["cat > \"$TMPDIR_W/\(name)\" <<'\(heredocMark)'"] + b.components(separatedBy: "\n") + [heredocMark]
    }

    static func scriptFilename(_ label: String) -> String { "elysium-ish-setup-\((try? sanitizeLabel(label)) ?? "dnis").sh" }
    static func privateKeyFilename(_ label: String) -> String { "elysium_\((try? sanitizeLabel(label)) ?? "dnis")_ed25519" }
    static func publicKeyFilename(_ label: String) -> String { privateKeyFilename(label) + ".pub" }

    static func buildScript(_ p: DnisWizardParams) -> String {
        guard let n = try? normalize(p) else { return "# Unable to build the Wizard Complete Script: invalid DNIS parameters.\n" }
        var lines: [String] = [
            "#!/bin/sh",
            "# ============================================================================",
            "# ElysiumX2 DNIS - Wizard Complete Script (iOS - iSH Shell (Alpine))",
            "# Distributed ID: \(n.distributedId)",
            "# The ElysiumX2 browser only PREPARED the DNIS identity, SSH keys and container",
            "# parameters. This script is what actually installs dependencies, places the keys,",
            "# clones and builds the DNIS container repository, writes the parameters, starts",
            "# the localhost 127.0.0.1:\(n.port) SSH listener and connects.",
            "# Re-running it is safe: existing keys/config are kept and the repository is updated.",
            "# Security: this script contains your private key. Run it offline if possible and",
            "# clear your clipboard (and keyboard/OS clipboard history) right after pasting.",
            "# ============================================================================",
            "set -eu",
            "",
            "LABEL=\(shQuote(n.label))",
            "PORT=\(n.port)",
            "REPO_URL=\(shQuote(repoUrl))",
            "REPO_DIR=\"$HOME/elysiumx2-dnis-container\"",
            "DNIS_DIR=\"$HOME/.elysiumx2-dnis/$LABEL\"",
            "SSH_DIR=\"$HOME/.ssh\"",
            "KEY=\"$SSH_DIR/elysium_${LABEL}_ed25519\"",
            "PUB=\"$KEY.pub\"",
            "CONF=\"$SSH_DIR/config.d/elysium-$LABEL.conf\"",
            "TMPDIR_W=\"$(mktemp -d 2>/dev/null || { mkdir -p \"$HOME/.elysiumx2-dnis/.wizard-tmp\" && echo \"$HOME/.elysiumx2-dnis/.wizard-tmp\"; })\"",
            "trap 'rm -rf \"$TMPDIR_W\"' EXIT",
            "step() { printf '\\n==> %s\\n' \"$1\"; }",
            "",
            "step \"1/9 Installing iSH (Alpine) dependencies (openssh git nodejs npm busybox curl tar bash)\"",
            "apk update || true",
            "apk add openssh openssh-client-default git nodejs npm busybox curl tar bash 2>/dev/null || apk add openssh git nodejs npm busybox curl tar bash",
            "",
            "step \"2/9 Creating ~/.ssh and ~/.ssh/config.d (chmod 700)\"",
            "mkdir -p \"$SSH_DIR/config.d\" \"$DNIS_DIR\"",
            "chmod 700 \"$SSH_DIR\" \"$SSH_DIR/config.d\" \"$DNIS_DIR\" 2>/dev/null || true",
            "",
            "step \"3/9 Writing the private key to $KEY (chmod 600)\"",
        ]
        lines += heredoc("priv", n.privateKeyPem)
        lines += [
            "mv \"$TMPDIR_W/priv\" \"$KEY\"",
            "chmod 600 \"$KEY\"",
            "echo \"Reminder: clear your clipboard cache and your keyboard / OS clipboard history now.\"",
            "",
            "step \"4/9 Writing the public key to $PUB (chmod 644) and the container authorized_keys (chmod 600)\"",
        ]
        lines += heredoc("pub", n.publicKey + "\n")
        lines += [
            "mv \"$TMPDIR_W/pub\" \"$PUB\"",
            "chmod 644 \"$PUB\"",
            "touch \"$DNIS_DIR/authorized_keys\"",
            "PUB_BODY=\"$(awk '{print $2}' \"$PUB\")\"",
            "if ! awk -v k=\"$PUB_BODY\" '$2 == k { found = 1 } END { exit found ? 0 : 1 }' \"$DNIS_DIR/authorized_keys\"; then",
            "  cat \"$PUB\" >> \"$DNIS_DIR/authorized_keys\"",
            "fi",
            "chmod 600 \"$DNIS_DIR/authorized_keys\"",
            "",
            "step \"5/9 Writing $CONF (chmod 600) and ensuring ~/.ssh/config includes config.d/*.conf\"",
        ]
        lines += heredoc("conf", n.sshConfigSnippet)
        lines += [
            "mv \"$TMPDIR_W/conf\" \"$CONF\"",
            "# The localhost sshd logs in as YOUR local user (there is no separate \"elysium\" account on this device).",
            "LOCAL_USER=\"$(id -un 2>/dev/null || whoami)\"",
            "awk -v u=\"$LOCAL_USER\" '{ if ($1 == \"User\") { print \"  User \" u } else { print } }' \"$CONF\" > \"$CONF.tmp\" && mv \"$CONF.tmp\" \"$CONF\"",
            "chmod 600 \"$CONF\"",
            "touch \"$SSH_DIR/config\"",
            "if ! grep -Eq '^[[:space:]]*Include[[:space:]]+config\\.d/\\*\\.conf' \"$SSH_DIR/config\"; then",
            "  { printf '%s\\n' 'Include config.d/*.conf'; cat \"$SSH_DIR/config\"; } > \"$SSH_DIR/config.tmp\" && mv \"$SSH_DIR/config.tmp\" \"$SSH_DIR/config\"",
            "fi",
            "chmod 600 \"$SSH_DIR/config\"",
            "",
            "step \"6/9 Cloning or updating the DNIS container repository in $REPO_DIR and building it\"",
            "if [ -d \"$REPO_DIR/.git\" ]; then",
            "  git -C \"$REPO_DIR\" pull --ff-only || echo \"Could not update the repository (continuing with the existing copy).\"",
            "else",
            "  git clone \"$REPO_URL\" \"$REPO_DIR\"",
            "fi",
            "cd \"$REPO_DIR\"",
            "npm install",
            "npm run build",
            "",
            "step \"7/9 Writing the browser-prepared container parameters to $DNIS_DIR/container-params.json\"",
        ]
        lines += heredoc("params", containerParamsJson(n))
        lines += [
            "mv \"$TMPDIR_W/params\" \"$DNIS_DIR/container-params.json\"",
            "chmod 600 \"$DNIS_DIR/container-params.json\"",
            "",
            "step \"8/9 Starting the localhost 127.0.0.1:$PORT SSH listener\"",
            "if [ -f ./scripts/elysium-local-sshd.sh ]; then",
            "  chmod +x ./scripts/elysium-local-sshd.sh 2>/dev/null || true",
            "  sh ./scripts/elysium-local-sshd.sh --port \"$PORT\" --label \"$LABEL\" --authorized-keys \"$DNIS_DIR/authorized_keys\" --state-dir \"$DNIS_DIR/sshd\"",
            "else",
            "  echo \"scripts/elysium-local-sshd.sh not found in this repository copy; using the built-in localhost sshd fallback.\"",
            "  mkdir -p \"$DNIS_DIR/sshd\"",
            "  chmod 700 \"$DNIS_DIR/sshd\" 2>/dev/null || true",
            "  [ -f \"$DNIS_DIR/sshd/ssh_host_ed25519_key\" ] || ssh-keygen -q -t ed25519 -N \"\" -f \"$DNIS_DIR/sshd/ssh_host_ed25519_key\"",
            "  cat > \"$DNIS_DIR/sshd/sshd_config\" <<ELYSIUM_SSHD_EOF",
            "ListenAddress 127.0.0.1",
            "Port $PORT",
            "HostKey $DNIS_DIR/sshd/ssh_host_ed25519_key",
            "PidFile $DNIS_DIR/sshd/sshd.pid",
            "AuthorizedKeysFile $DNIS_DIR/authorized_keys",
            "PubkeyAuthentication yes",
            "PasswordAuthentication no",
            "PermitRootLogin no",
            "UsePAM no",
            "StrictModes no",
            "ELYSIUM_SSHD_EOF",
            "  chmod 600 \"$DNIS_DIR/sshd/sshd_config\"",
            "  if ! (command -v node >/dev/null 2>&1 && node -e 'const s=require(\"net\").connect({host:\"127.0.0.1\",port:Number(process.argv[1])});s.setTimeout(1500);s.on(\"connect\",()=>{s.destroy();process.exit(0)});s.on(\"timeout\",()=>{s.destroy();process.exit(1)});s.on(\"error\",()=>process.exit(1));' \"$PORT\" >/dev/null 2>&1); then",
            "    SSHD_BIN=\"\"; for c in \"${PREFIX:-}/bin/sshd\" /usr/sbin/sshd /usr/local/sbin/sshd \"$(command -v sshd 2>/dev/null || true)\"; do if [ -n \"$c\" ] && [ -x \"$c\" ]; then SSHD_BIN=\"$c\"; break; fi; done",
            "    [ -n \"$SSHD_BIN\" ] || { echo \"sshd not found. Install OpenSSH first.\"; exit 1; }",
            "    \"$SSHD_BIN\" -f \"$DNIS_DIR/sshd/sshd_config\"",
            "    sleep 1",
            "  fi",
            "fi",
            "",
            "step \"9/9 Ready\"",
            "echo \"Inside the SSH shell, install your Linux flavor with:\"",
            "echo \"    cd ~/elysiumx2-dnis-container && ./scripts/elysium-install.sh \(n.flavor) nginx none\"",
            "echo \"Reconnect later with:\"",
            "echo \"    ssh -F ~/.ssh/config.d/elysium-$LABEL.conf elysium-$LABEL\"",
            "if [ \"${ELYSIUM_DNIS_NO_CONNECT:-0}\" = \"1\" ]; then",
            "  echo \"Auto-connect skipped (ELYSIUM_DNIS_NO_CONNECT=1).\"",
            "elif [ -r /dev/tty ] && ( : < /dev/tty ) 2>/dev/null; then",
            "  echo \"Connecting to elysium-$LABEL ...\"",
            "  ssh -F \"$CONF\" \"elysium-$LABEL\" < /dev/tty",
            "else",
            "  ssh -F \"$CONF\" \"elysium-$LABEL\"",
            "fi",
            "",
        ]
        return lines.joined(separator: "\n")
    }

    static func publicKeyFile(_ p: DnisWizardParams) -> String {
        guard let n = try? normalize(p) else { return "" }
        return n.publicKey + "\n"
    }

    static func privateKeyFile(_ p: DnisWizardParams) -> String {
        (try? normalizePem(p.privateKeyPem)) ?? p.privateKeyPem
    }

    static func keyPlacementGuide(_ label: String) -> [DnisKeyPlacement] {
        let l = (try? sanitizeLabel(label)) ?? "dnis"
        return [
            DnisKeyPlacement(item: "private-key", title: "Private key (keep secret, never share)", path: "~/.ssh/elysium_\(l)_ed25519", permissions: "chmod 600 (owner read/write only)",
                             purpose: "Your SSH login key. Use Export Private Key to save it, or let the Wizard Complete Script write it here for you."),
            DnisKeyPlacement(item: "public-key", title: "Public key", path: "~/.ssh/elysium_\(l)_ed25519.pub", permissions: "chmod 644", purpose: "The matching public half of the key pair."),
            DnisKeyPlacement(item: "authorized-keys", title: "Container authorized_keys (server side)", path: "~/.elysiumx2-dnis/\(l)/authorized_keys", permissions: "chmod 600",
                             purpose: "The same public key, appended here so the localhost SSH listener accepts your private key."),
            DnisKeyPlacement(item: "ssh-config", title: "SSH client config for this container", path: "~/.ssh/config.d/elysium-\(l).conf", permissions: "chmod 600 (.ssh and config.d folders: chmod 700)",
                             purpose: "Defines the host alias elysium-\(l), which points to 127.0.0.1, and the private key to use."),
            DnisKeyPlacement(item: "ssh-config-include", title: "Main SSH config include line", path: "~/.ssh/config", permissions: "chmod 600",
                             purpose: "Must start with: Include config.d/*.conf (so the per-container config is loaded)."),
            DnisKeyPlacement(item: "container-params", title: "Container parameters prepared by the browser", path: "~/.elysiumx2-dnis/\(l)/container-params.json", permissions: "chmod 600",
                             purpose: "Distributed ID, container name, port, flavor, BHC token ID and Genesis Merkle root."),
            DnisKeyPlacement(item: "container-repo", title: "DNIS container repository (cloned by the script)", path: "~/elysiumx2-dnis-container", permissions: "your user",
                             purpose: "The local container code. It is only downloaded and built when the Wizard Complete Script runs in iSH Shell."),
        ]
    }

    static func exportFile(_ kind: String?, _ r: DnisOnboardingResult?, flavor: String, tierMb: Int) -> DnisExportFile? {
        guard let r else { return nil }
        let p = paramsFor(r, flavor: flavor, tierMb: tierMb)
        switch kind {
        case "private": return DnisExportFile(filename: privateKeyFilename(p.label), content: privateKeyFile(p))
        case "public": return DnisExportFile(filename: publicKeyFilename(p.label), content: publicKeyFile(p))
        case "script": return DnisExportFile(filename: scriptFilename(p.label), content: buildScript(p))
        default: return nil
        }
    }
}

enum DnisWizardError: Error {
    case invalidLabel
    case invalidKey
}
