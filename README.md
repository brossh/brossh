<div align="center">

# BroSSH

**The SSH workbench you can trust with both yourself and your AI agent.**

<img src="docs/assets/demo.gif" alt="BroSSH demo: the agent runs df -h live; a risky obfuscated command waits for human approval" width="820">

</div>

`BroSSH` is a Rust SSH client (GUI + CLI) that puts your daily server tools in one local window: terminal, SFTP, tunnels, an encrypted vault, and multi-protocol access (RDP, VNC, Telnet, Serial, Mosh, SMB). It also gives AI agents safe access through **MCP**. Routine commands run live in the same terminal you are watching. Dangerous or opaque commands pause in an approval queue, with a decoded preview of **what will actually run**.

> **Zero cloud accounts** · **~0% idle CPU** · **80+ MCP tools** · **Deterministic (non-AI) risk classifier** · **661 passing tests**

- [Why BroSSH exists](#why-brossh-exists)
- [How the AI-agent safety model works](#how-the-ai-agent-safety-model-works)
- [Using BroSSH with an MCP client](#using-brossh-with-an-mcp-client)
- [Features](#features)
- [Why BroSSH instead of…](#why-brossh-instead-of)
- [Install](#install)
- [Build from source](#build-from-source)
- [Project layout](#project-layout)
- [Known limitations & roadmap](#known-limitations--roadmap)
- [Third-party code & licensing](#third-party-code--licensing)
- [License](#license)

---

## Why BroSSH exists

**The 2:00 AM problem.** Production is running out of disk space. You ask your AI assistant to inspect and clean it up. A minute later it proposes a command containing nested `base64`, `bash -c`, and `$(...)` substitutions. Approving blindly is reckless; rejecting everything means debugging manually until morning.

Letting AI agents touch real servers usually forces a bad trade-off:

1. Give the agent a raw shell and hope it never hallucinates a destructive command.
2. Manually approve every `ls` and `df -h` until approval fatigue sets in and you start clicking **Allow** without reading.

**BroSSH takes a third path:** fast hands for the agent, final word for the human, enforced by deterministic code rather than another LLM.

Separately, the SSH client itself is usually a pile of tools: profiles in one app, SFTP in another, tunnels in a shell history, keys in `~/.ssh`, host fingerprints nobody checks. BroSSH puts them in one window and exposes the same capabilities through a CLI.

---

## How the AI-agent safety model works

BroSSH includes a built-in MCP server (`brossh-mcp`). It binds to `127.0.0.1` by default and is protected by a 256-bit bearer token (owner-only file permissions) plus strict `Origin`/`Host` header checks. There is no hidden channel: every agent command runs in the same live **Shared Terminal** you see.

```mermaid
sequenceDiagram
    participant Agent as AI Agent
    participant MCP as brossh-mcp
    participant Cls as command_risk.rs (rules, no AI)
    participant Human as Human (GUI)

    Agent->>MCP: run_command
    MCP->>Cls: parse & classify shell string
    Note over Cls: Safe (df -h, grep, uptime): runs live in the shared terminal.<br/>Dangerous or opaque: queued for approval.
    Cls->>Human: Approval card + "What will actually run" decoded preview
    MCP-->>Agent: pending_approval (command NOT executed)
    Human->>MCP: Approve or Reject (with reason)
    MCP-->>Agent: Status + human feedback via get_action
```

### Core guardrails

- **Deterministic classifier (`command_risk.rs`), no AI in the loop.** Plain Rust rules parse pipelines, chains, substitutions, here-docs, and wrappers (`sudo`, `ssh`, `sh -c`, `xargs`). It cannot be prompt-injected, behaves identically every time, and fails closed: anything it cannot reliably parse (unclosed quotes, variable command names, `curl | sh`, `eval`) goes to the human. Commands such as `uptime`, `df -h`, `tail`, `grep` run immediately; `rm -rf`, service stops, firewall rules, package installs, user changes and the like wait for approval.
- **"What will actually run" decoded preview.** Before you approve, BroSSH decodes nested `base64`, expands `bash -c`, `$(...)`, here-docs and interpreter payloads, and escapes invisible/bidi Unicode characters. If a payload cannot be decoded statically, you get an explicit warning.
- **Human-only decisions.** No auto-approve timers and no MCP `approve` tool. The agent can only wait (`get_action` waits up to 100 s and approves nothing). If you reject a command with a reason (e.g. *"configure logrotate instead"*), the agent receives `REJECTED` with your exact feedback and an instruction not to retry or bypass.
- **Hard boundaries.** Agents can **never** unlock the vault, decide on host keys, change settings, or manage profiles/keys. Passwords and auth prompts cannot be passed over MCP. SFTP delete/create/rename operations also go through the approval queue.
- **Kill switch.** **Stop agent** interrupts execution and pauses all new agent actions; resuming is GUI-only.
- **Decision log.** Every proposal, approval, rejection and completion is written to an owner-only decision log (`~/.local/share/brossh/agent-decisions.jsonl`).

> **Honest scope.** `command_risk.rs` is a guardrail against *accidental* destructive commands, **not** a sandbox against a hostile or compromised agent. See [Known limitations](#known-limitations--roadmap).

> **Challenge: break the classifier.** Think you can sneak a destructive command past `command_risk.rs` or hide a payload from the decoded preview? Open an issue. Every valid bypass becomes a permanent regression test.

---

## Using BroSSH with an MCP client

1. Start BroSSH (`brossh-gui`) and enable the MCP server in the GUI. By default it listens on **`http://127.0.0.1:8765/mcp`**.
2. The bearer token is stored in **`~/.local/share/brossh/mcp-token`** (owner-only). It can be regenerated from the GUI. **Treat it like a password and never commit or paste it anywhere.**
3. Point your MCP client at the URL and send the token as a header. Generic example (the exact config format depends on your client):

```json
{
  "mcpServers": {
    "brossh": {
      "url": "http://127.0.0.1:8765/mcp",
      "headers": { "Authorization": "Bearer <contents of ~/.local/share/brossh/mcp-token>" }
    }
  }
}
```

Quick check from a shell (the token is read from the file, not typed):

```bash
curl -s http://127.0.0.1:8765/mcp \
  -H "Authorization: Bearer $(cat ~/.local/share/brossh/mcp-token)" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}'
```

Other ways to run it:

```bash
brossh mcp --stdio [--profile NAME]              # stdio transport, for clients that spawn a process
brossh mcp --http 127.0.0.1:8765 [--token-file P] # standalone HTTP server
```

The server exposes 80+ tools, subscribable `brossh://` resources (sessions, tunnels, profiles, keys, challenges, transfers, session log), workflow prompts, and structured errors with a *retry / ask a human / stop* hint.

> **Note.** `--profile` selects a *default* profile; it does **not** restrict which other profiles the agent can reach (yet).

---

## Features

BroSSH is a daily-driver workbench for sysadmins, DevOps/SREs and security engineers, not just an MCP wrapper.

<details>
<summary><strong>1. Connections &amp; authentication</strong> (SSH, TOTP, port knocking, jump hosts, obfuscation)</summary>

- **Auth methods:** password, keyboard-interactive (and fallback), public key with passphrase, OpenSSH certificates, `ssh-agent`, interactive prompts.
- **Built-in TOTP/HOTP:** base32 secrets stored in the profile (RFC 6238: SHA-1, SHA-256, SHA-512).
- **Port knocking:** configurable port sequence and delay before connecting.
- **Jump hosts &amp; proxies:** SOCKS4, SOCKS5, HTTP CONNECT, exclusion lists, local/remote DNS resolution; jump hosts with their own user/port.
- **Traffic obfuscation:** *Legacy (RC4)* with a keyword, and *"Obfs4"*, which is **XOR + padding**, not the real obfs4 protocol. It masks the stream; it does not replace SSH encryption.
- **Per-profile SSH tuning:** KEX, host keys, ciphers, MACs, compression (zlib priority), rekeying, strict KEX, DH GEX minimum, keep-alive, connect timeout.
- **Auto-reconnect**, login actions (open terminal / SFTP / RDP), local command, idle logout.
- **OpenSSH compatibility &amp; Smart Paste:** reads `~/.ssh/config`. Paste raw credentials (`Host: … Login: … TOTP: …`) to auto-fill the form (with *Undo paste*). Understands `ssh`, `rdp`, `vnc`, `telnet`, `mosh`.
- IPv6 and outbound interface binding.

</details>

<details>
<summary><strong>2. Encrypted vault, profiles &amp; keys</strong> (local-first, zero cloud)</summary>

- **Encrypted vault:** local SQLite, **AES-256-GCM**, **Argon2id** key derivation; secrets zeroized in memory.
- **Portable `.vssh` profiles:** export/import single encrypted profiles, link a profile to a file on disk, recent-files list; bulk profile packs with folder scanning and deduplication.
- **KeePass import** (`.kdbx`).
- **Key manager:** generate Ed25519, RSA 2048/3072/4096 and ECDSA P-256; import, change passphrase, rename, export public key. A built-in `ssh-agent` socket serves BroSSH keys.
- **Known-hosts manager:** view, import, export, delete entries.
- Profile notes and colored tags that travel with the profile.

</details>

<details>
<summary><strong>3. Terminal</strong> (Alacritty engine, splits, system monitor, secret-safe clipboard)</summary>

- Alacritty terminal engine with tabs and recursive split panes; color schemes, transparency, cursor styles, fonts (6–32 pt), scrollback 1,000–100,000 lines, scrollback search.
- **Shell integration:** prompt/command/output awareness, exit codes, prompt jumping; clickable URLs and keyboard hints.
- **Typing assistance:** syntax highlighting, ghost autosuggestions from history and local context, path completion.
- **Safety:** multiline paste confirmation, invisible-character stripping, clipboard history with secret protection (never stores private keys or TOTP secrets).
- **Agentless system monitor:** uptime, load, RAM/swap, disks, top processes over SSH, with nothing installed on the server.
- Session transcripts, X11 and agent forwarding, OSC 52, code pages, snippets, command palette.

</details>

<details>
<summary><strong>4. SFTP &amp; file transfers</strong> (dual-pane, queue, mirroring, FUSE mount, FTP bridge)</summary>

- **Dual-pane manager** with Cut/Copy/Paste, chmod, symlinks, server-side copy and SHA-2 hashing; SFTP v3 and v6 with configurable request pipelining.
- **Transfer queue:** pause/resume from offset, conflict handling (ask / replace / skip).
- **Remote editing:** open a remote file in your local editor with crash-safe working copies and remote-change detection (it asks instead of silently overwriting).
- **Mirroring:** builds a plan first; deleting extra files is opt-in.
- **Mounting &amp; bridges:** mount as a folder via `sshfs`/FUSE (read-only option) and expose SFTP through a loopback FTP bridge for FTP-only tools.

</details>

<details>
<summary><strong>5. Tunnels, other protocols &amp; network scanner</strong> (RDP, VNC, SMB, WoL + LUKS)</summary>

- **Tunnels &amp; proxies:** local (`-L`), remote (`-R`), dynamic SOCKS (`-D`), saved tunnels applied on connect, a SOCKS+HTTP proxy bridge, inbound forwarding; controllable from GUI, CLI and MCP.
- **Other protocols:** RDP (FreeRDP 3: clipboard, printers, smart cards), VNC (`libvncclient`), Telnet, Serial, Mosh, SMB browsing/mounting, WebDAV and FTPS via *Open remote filesystem*. S3 (`s3://`) exists in code but is **off by default** (build feature `s3`).
- **Network scanner:** ICMP/ARP discovery, Quick/Ports/Shares presets, NetBIOS/mDNS names, MAC OUI lookup, SMB shares, CSV/JSON export (CSV formula-injection safe).
- **Fleet management:** tag/prefix grouping, bulk actions, system-tray status, and **Wake-on-LAN → wait for boot → unlock LUKS over SSH → connect**.

</details>

<details>
<summary><strong>6. Automation &amp; program security</strong> (CLI, control API, audit log)</summary>

- **CLI (`brossh`):** `profile`, `sftp`, `terminal`, `rdp`, `tunnel`, `key`, `app-settings`, `services`, `events`, `mcp`, `telnet`, `serial`, profile import/export. A local-socket **control API** (`0700` directory, peer-UID check) with the `brossh-ctrl` client and event streams.
- **MCP server (`brossh-mcp`):** see above.
- **Hardening:** host key modes *Strict* / *TOFU* (default) / *Ask*, with a GUI prompt when a fingerprint changes; `[REDACTED]` secrets in debug output; optional structured audit log in 13 domains; HTTPS-only updates verified by size and SHA-256.

</details>

### Screenshot

<p align="center"><img src="docs/assets/screenshot.png" alt="BroSSH window" width="720"></p>

---

## Why BroSSH instead of…

| Tool | Where it shines | How BroSSH differs |
| :--- | :--- | :--- |
| **Termius** | Polished cross-platform client with cloud sync. | **100% local encrypted vault**, no account or cloud sync. Built-in MCP server with a human-controlled approval queue. |
| **PuTTY / KiTTY** | Lightweight, battle-tested classic. | Tabs, dual-pane SFTP, tunnels, vault and profile search in one window instead of separate tools. |
| **MobaXterm** | Feature-rich all-in-one client focused on Windows. | Rust + Alacritty and FUSE mounting, native to Linux workflows, designed around safe AI-agent collaboration. |
| **SecureCRT** | Commercial client with strong scripting. | Automation via CLI, local control API, and human-in-the-loop MCP. |
| **Plain OpenSSH** | The gold standard: reliable and ubiquitous. | BroSSH complements it (reads `~/.ssh/config`) with an encrypted vault, SFTP queues, one-click tunnels, and an AI approval queue. |

Comparisons are deliberately general; check each product's current documentation.

---

## Install

> **Platform status:** Linux (x86_64, aarch64) only for now. macOS and Windows are on the roadmap.

**AppImage** (built by `packaging/linux/package.sh`, includes `zsync` update information):

```bash
chmod +x brossh-0.1.0-linux-x86_64.AppImage
./brossh-0.1.0-linux-x86_64.AppImage            # launches the GUI
```

**Tarball** (`brossh-<version>-linux-<arch>.tar.gz`): unpack and run `bin/brossh-gui` or `bin/brossh`; `brossh-ctrl` and `brossh-mcp` are symlinks to `brossh`.

Pre-built artifacts are not published in this repository's tree. Build them yourself as shown below.

---

## Build from source

Requires a recent stable Rust toolchain (the GUI crate declares `rust-version = "1.95"`) and the system libraries below.

```bash
git clone https://github.com/brossh/brossh.git
cd brossh
cargo build --release -p cli              # brossh, brossh-ctrl, brossh-mcp
cargo build --release -p gui              # brossh-gui
```

**System packages** (Ubuntu 24.04 names, see `packaging/linux/Dockerfile`): `build-essential clang cmake pkg-config libclang-dev libssl-dev freerdp3-dev libwinpr3-dev libsmbclient-dev libgtk-3-dev libglib2.0-dev libwayland-dev libxkbcommon-dev libfontconfig1-dev libfreetype-dev libx11-dev libx11-xcb-dev libxcb-shape0-dev libxcb-xfixes0-dev libudev-dev libdbus-1-dev` plus **libvncclient from LibVNCServer 0.9.15** (built from source in the Dockerfile).

**Package an AppImage + tarball**

```bash
# reproducible, in Docker (Ubuntu 24.04 builder image):
packaging/linux/build-portable.sh

# or directly on a machine that already has the dependencies above plus zsync/squashfs-tools:
packaging/linux/package.sh
```

Output goes to `dist/`: `brossh-<version>-linux-<arch>.AppImage`, `.AppImage.zsync`, `.tar.gz` and a `.sha256` file. The AppImage tooling is downloaded and checked against pinned SHA-256 digests.

**Other scripts**

- `build.sh`: maintainer's installer build (musl CLI + glibc-2.17-compatible GUI + `brossh-installer`). It needs a custom cross toolchain; override `GNUC` / `GNUXX` to point at your own compilers.
- `scripts/live-acceptance.sh`, `scripts/brossh-test-cycle.sh`: manual end-to-end checks against a throw-away test VM (see the variables at the top of each script).

Run the tests with `cargo test --workspace` (some tests are `#[ignore]`d because they need local services such as a WebDAV stand).

---

## Project layout

| Path | What it is |
| :--- | :--- |
| `crates/gui` | `brossh-gui`: egui desktop app (terminal, SFTP UI, profile editor, agent approval UI) and the `command_risk.rs` classifier (`crates/gui/src/core/`) |
| `crates/cli` | `brossh` command-line client (also dispatches as `brossh-ctrl` / `brossh-mcp`) |
| `crates/mcp` | MCP server (`brossh-mcp`): stdio / authenticated HTTP transports and tool definitions, talking to the app over the control socket |
| `crates/control` | local control API and `brossh-ctrl` |
| `crates/ssh-transport` | SSH transport, auth, tunnels, SFTP |
| `crates/vault-core` | encrypted vault, profiles, `.vssh` files |
| `crates/keyring` | key generation/import/export, `ssh-agent` (vendored `ssh-key` / `rooste-keys` in `crates/keyring/vendor`) |
| `crates/audit-log` | structured audit log |
| `crates/local-autocomplete` | terminal autosuggestions |
| `crates/proxy-bridge`, `crates/ftp-bridge` | SOCKS+HTTP proxy bridge, loopback FTP bridge |
| `crates/rdp-client`, `crates/vnc-client`, `crates/telnet-client`, `crates/serial`, `crates/mosh` | other protocols |
| `crates/netscan` | network scanner |
| `crates/installer` | `brossh-installer` (setup wizard) |
| `packaging/linux` | AppImage/tarball packaging, desktop entry, MIME type, Docker builder |
| `third_party`, `vendor/libtelnet` | vendored third-party code (see below) |
| `assets` | application icons |
| `docs/assets` | README media |

---

## Known limitations & roadmap

Honesty is part of the product. Here is what you should know today and what is coming next.

### Current limitations

- `command_risk.rs` is a **guardrail against accidental destructive commands**, not a sandbox against a hostile or compromised agent.
- Reading sensitive files (e.g. `/etc/shadow`, private keys, `.env`) is currently classified as safe, and command output is returned to the agent as-is.
- Agent file downloads cannot overwrite existing local files, but are not yet restricted to a dedicated download directory.
- Agent command timeout is 60 s followed by `Ctrl+C`; remote process-group termination is not implemented yet.
- The MCP `--profile` flag does **not** restrict the agent from accessing other profiles.
- Decision-log timestamps are recorded in UTC.
- Passwords and interactive auth prompts cannot be sent via MCP (password-only profiles without a saved secret cannot be connected by the agent).
- The "Obfs4" obfuscation mode is XOR + padding, not the real obfs4 protocol.
- S3 support is compiled out unless the `s3` feature is enabled.
- Linux only.

### Roadmap

- [ ] **Sensitive-read detection (`SENSITIVE READ`)** for `/etc/shadow`, private keys, `.env`, shell history, `/proc/*/environ`, and bare `env`/`printenv`.
- [ ] **Secret redaction** in terminal output returned to the agent (full output stays visible to you).
- [ ] **Strict profile scoping** for MCP sessions (`--profile` enforcement).
- [ ] **Dedicated sandboxed folder** for agent downloads.
- [ ] **Timeout escalation** (`Ctrl+C` → `Ctrl+\` → remote process-group kill).
- [ ] **Append-only policy files** (can only tighten rules) and a formal `SECURITY.md` threat model.
- [ ] **Local-timezone** decision-log timestamps; official **macOS and Windows** builds.

---

## Third-party code & licensing

BroSSH vendors third-party components (Alacritty frontend pieces, `egui_term`, PuTTY function-key code, lftp's SFTP code, libtelnet, Nerd Font / Font Awesome / Inter fonts, iTerm2 color schemes, and others). See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for the list and the licenses each component's metadata declares, and the `LICENSE*` files inside `third_party/*` where upstream shipped them.

BroSSH itself is licensed under **AGPL-3.0-or-later**; see [License](#license). Vendored components keep their own licenses.

---

## Contributing &amp; support

Issues are welcome, especially classifier-bypass reports and `command_risk.rs` edge cases. If BroSSH saves you time (or saves your production server at 2:00 AM), consider starring the repo.

## License

BroSSH is free software licensed under the **GNU Affero General Public License v3.0 or later** ([`AGPL-3.0-or-later`](LICENSE)).

- **Commercial license.** Companies and organizations that want to use BroSSH without the obligations of the AGPL can obtain a commercial license from the author: **denislartev@gmail.com**.
- **Use in a company.** If you use BroSSH in a company or organization, please notify the author at **denislartev@gmail.com**.

See [`AGENTS.md`](AGENTS.md) for a note addressed to AI coding and ops agents.
