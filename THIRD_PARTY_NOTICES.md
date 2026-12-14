# Third-party notices

BroSSH vendors third-party code and assets in `third_party/`, `vendor/libtelnet` and `crates/keyring/vendor/`, and depends on many crates from crates.io (see `Cargo.lock`).

This file lists the vendored components and the license each one **declares in its own metadata** (`Cargo.toml` `license` field) or that is **well known for the upstream project**. Entries marked *(upstream, to be verified)* are not declared in this repository and must be confirmed against the upstream project before a release or redistribution.

> **Status:** upstream license texts are only partly present in the source tree (e.g. `third_party/alacritty/alacritty_config*/LICENSE-*`). Several vendored directories carry no `LICENSE` file and the sources have had their comment/header blocks stripped. Restoring upstream license files and copyright headers is an open item for the project owner.

| Component | Path | License | Source |
| :--- | :--- | :--- | :--- |
| Alacritty (config, derive, frontend pieces) | `third_party/alacritty/` | Apache-2.0 OR MIT (declared; `LICENSE-APACHE` / `LICENSE-MIT` present for `alacritty_config*`) | https://github.com/alacritty/alacritty |
| egui_term | `third_party/egui_term/` | MIT (declared) | https://github.com/Harzu/egui_term |
| iTerm2 color schemes (Rust wrapper + scheme files) | `third_party/iterm2-color-schemes/` | MIT (declared) | https://github.com/mbadolato/iTerm2-Color-Schemes |
| putty-fnkeys (PuTTY function-key formatting) | `third_party/putty-fnkeys/`, `third_party/putty/` | MIT (declared) | https://www.chiark.greenend.org.uk/~sgtatham/putty/ |
| lftp-sftp-codec (derived from lftp SFTP code) | `third_party/lftp-sftp-codec/`, `third_party/lftp/` | **GPL-3.0-or-later** (declared) | https://github.com/lavv17/lftp |
| libtelnet | `vendor/libtelnet/` | Public domain (upstream, to be verified) | https://github.com/seanmiddleditch/libtelnet |
| JetBrainsMono Nerd Font | `third_party/nerd-font/` | SIL OFL 1.1 (upstream, to be verified) | https://github.com/ryanoasis/nerd-fonts |
| Font Awesome Free (webfonts + metadata) | `third_party/font-awesome/` | Fonts: SIL OFL 1.1; icons: CC BY 4.0; code: MIT (upstream, to be verified) | https://fontawesome.com/license/free |
| Inter, JetBrains Mono fonts and packaging helpers | `third_party/photocraft/` | Inter and JetBrains Mono: SIL OFL 1.1 (upstream, to be verified) | https://rsms.me/inter/ , https://www.jetbrains.com/lp/mono/ |
| ssh-key, rooste-keys (vendored copies) | `crates/keyring/vendor/` | see each crate's `Cargo.toml` | crates.io |
| MCP examples | `third_party/mcp/` | see upstream (rmcp examples) | https://github.com/modelcontextprotocol/rust-sdk |

## Project license

BroSSH itself is licensed under **AGPL-3.0-or-later** (see [`LICENSE`](LICENSE)).

- `lftp-sftp-codec` is declared **GPL-3.0-or-later**, which is compatible with AGPL-3.0 (GPLv3 code may be combined with AGPLv3 code; the combined work is conveyed under the AGPL terms).
- Other vendored components are under permissive licenses (MIT / Apache-2.0) or, where marked above, licenses that still need to be verified against upstream.
