<div align="center">

<img src="gui/share/vortex-gui.svg" width="84" height="84" alt="Vortex Logo" />

# Vortex

**Ultra-lightweight, security-hardened Linux VPN & Proxy Manager**
**Native Qt 6 Desktop GUI (582 KB) · `btop`-Grade Terminal TUI · Dual-Core `sing-box` + `Xray-core`**

[![CI](https://github.com/vispobish01-netizen/vortex/actions/workflows/ci.yml/badge.svg)](https://github.com/vispobish01-netizen/vortex/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vispobish01-netizen/vortex?color=22d3ee&label=release)](https://github.com/vispobish01-netizen/vortex/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-34d399.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/core-Rust-f97316.svg)](crates/)
[![Qt 6](https://img.shields.io/badge/GUI-C%2B%2B17%20%2F%20Qt%206-38bdf8.svg)](gui/)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Omarchy%20%7C%20Wayland-a78bfa.svg)](docs/DESKTOP.md)
[![Omarchy Plugin](https://img.shields.io/badge/Omarchy%20Plugin-vispobish.vortex-22d3ee.svg)](https://github.com/vispobish01-netizen/omarchy-vortex)

[Quick Install](#-quick-install) •
[Why Vortex?](#-why-vortex) •
[Screenshots](#-screenshots) •
[Protocols](#-supported-protocols) •
[CLI & Shortcuts](#%EF%B8%8F-cli--keyboard-shortcuts) •
[Hyprland & Waybar](#%EF%B8%8F-hyprland--waybar-integration) •
[Security](#%EF%B8%8F-security-by-design)

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/dashboard-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/dashboard-light.png" />
  <img src="docs/assets/dashboard-dark.png" alt="Vortex Desktop Dashboard — Live Throughput, RTT Jitter, and Node Switcher" width="960" />
</picture>

</div>

---

## ⚡ Quick Install

You don't need to manually hunt for proxy cores, configure systemd units, or set capabilities. **`install.sh` bootstraps everything automatically** across **Arch Linux / Omarchy**, **Debian / Ubuntu**, and **Fedora**:

### Option 1 — Clone & Auto-Install (Recommended)

```bash
git clone https://github.com/vispobish01-netizen/vortex.git
cd vortex
./install.sh
```

### Option 2 — Single-Command Bootstrap

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/vispobish01-netizen/vortex/master/install.sh)
```

> **Launch right away:** Open **Vortex** from your App Launcher (`Super + Space`) or run `vortex-gui` (desktop app) / `vortex` (terminal TUI).

<details>
<summary><strong>What <code>./install.sh</code> installs automatically &amp; available flags</strong></summary>

<br />

| Step | What happens automatically |
| :--- | :--- |
| **System dependencies** | Uses `pacman` (Arch/Omarchy), `apt` (Debian/Ubuntu), or `dnf` (Fedora) to install build tools, `nftables`, `curl`, `wl-clipboard`, Rust (via distro or `rustup`), and Qt 6 (`cmake`, `qt6-base`, `qt6-declarative`, `qt6-svg`). |
| **Vortex binaries** | Compiles and installs `vortex` (CLI + TUI), `vortexd` (background daemon), and `vortex-gui` (native Qt 6 app + `.desktop` + SVG icon) into `/usr/local`. |
| **Dual proxy cores** | Ensures `sing-box` is installed (system package or SHA256-verified managed binary via `vortex core install sing-box`) and downloads **SHA256-verified `Xray-core`** (`vortex xray install`) for VLESS REALITY / XHTTP / Post-Quantum. |
| **Passwordless TUN** | Runs `vortex setup` to grant `CAP_NET_ADMIN` so TUN mode works without `sudo` prompts. |
| **Daemon & completions** | Enables and starts `vortexd.service` (`systemd --user`) and installs `bash`, `zsh`, and `fish` autocompletions. |

**Installer flags:**
```bash
./install.sh --no-gui       # Headless / server / terminal-only install (skip Qt 6 GUI)
./install.sh --no-xray      # Skip automatic Xray-core download
./install.sh --no-setup     # Skip CAP_NET_ADMIN capability setup
./install.sh --uninstall    # Cleanly remove binaries, desktop files, and service (keeps ~/.config/vortex)
```

> *Why aren't `sing-box` and `Xray-core` committed directly inside Git?* Keeping external core binaries out of Git keeps the repository tiny, supports both `x86_64` and `aarch64`, and guarantees you always get fresh, cryptographically verified upstream releases with instant rollback (`vortex core rollback`).

</details>

### First 30 Seconds

```bash
vortex-gui                         # Launch native Qt 6 desktop dashboard
vortex                             # Launch btop-grade terminal TUI cockpit
vortex add "vless://..."           # Import link, subscription URL, Clash YAML, or raw JSON
vortex best                        # Probe all nodes in parallel & connect to the fastest
vortex toggle                      # Instant toggle on/off (ideal for Hyprland hotkeys)
vortex doctor                      # Verify sing-box, Xray-core, TUN, DNS, and nftables health
```

---

## 🚀 Why Vortex?

Most Linux VPN/proxy clients either force you into a 200 MB Electron window or leave you writing raw JSON configs by hand. Vortex gives you **both** a razor-sharp native GUI and a `btop`-grade TUI over one hardened Rust daemon:

| Capability | Vortex | Typical Electron Clients |
| :--- | :--- | :--- |
| **App Footprint** | **582 KB** Qt 6 GUI · **6.4 MB** Rust TUI/CLI · **5.1 MB** `vortexd` | 150–300 MB bundle + Chromium RAM overhead |
| **Proxy Engine** | **Dual-Core `sing-box` + `Xray-core`** (seamless auto-routing) | Single core or manual external wrapper |
| **Censorship Resistance** | VLESS REALITY, Vision, XHTTP, XDrive, **Post-Quantum (`mlkem768x25519plus`)**, ECH, TLS Fragment, Hysteria 2, TUIC v5 | Varies; often lags behind Xray-core features |
| **Kill-Switch** | **Atomic `nftables` `table inet vortex`** (IPv4 + IPv6 leak shield) | Usually none or basic route-only |
| **Secret Security** | **`age::x25519`** encrypted storage (`0600`), `SO_PEERCRED` UDS auth, zero plaintext leaks | Plaintext SQLite / JSON on disk |
| **Desktop & Theme Sync** | **Live Omarchy Dark/Light theme & Hyprland radius sync**, Waybar JSON, Fuzzel/Rofi picker | Hardcoded theme, poor Wayland integration |
| **Localization** | **English (`en`), full Persian RTL (`fa`), Danish (`da`)** | Rarely true native RTL |

---

## 📸 Screenshots

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/dashboard-light.png" alt="Vortex Light Theme" />
      <br /><sub><strong>Live Light Theme</strong> — auto-syncs with Omarchy / Catppuccin Latte</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/dashboard-fa-rtl.png" alt="Vortex Persian RTL UI" />
      <br /><sub><strong>Native Persian RTL (فارسی)</strong> — full layout mirroring &amp; localized labels</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/nodes.png" alt="Vortex Nodes Matrix" />
      <br /><sub><strong>Nodes Matrix</strong> — parallel RTT probing, country flags, filters &amp; inline Recon</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/routing.png" alt="Vortex Routing and Split Tunneling" />
      <br /><sub><strong>Split Tunneling &amp; Presets</strong> — 7 one-click presets, route explainer &amp; custom rules</sub>
    </td>
  </tr>
</table>

<p align="center">
  <img src="docs/assets/diagnostics.png" alt="Vortex Security Leak Audit and Bandwidth Benchmark" width="840" />
  <br /><sub><strong>Diagnostics</strong> — IP / DNS / IPv6 / WebRTC leak audit, multi-stream speed benchmark, managed core lifecycle &amp; live logs</sub>
</p>

---

## 🌐 Supported Protocols

Paste any share link, **Clash / Mihomo YAML**, **raw Xray / sing-box JSON**, **subscription URL**, or **QR code** (even directly from your clipboard):

| Protocol | Capabilities & Transports | Engine | Ingestion |
| :--- | :--- | :--- | :--- |
| **VLESS** | REALITY, XTLS-Vision, XHTTP, XDrive, Post-Quantum `mlkem768x25519plus`, ECH, TLS Fragment | `sing-box` + `Xray-core` bridge | `vless://`, JSON, Clash YAML, subs |
| **VMess** | TCP, WebSocket, HTTPUpgrade, gRPC, HTTP/2, TLS | `sing-box` / `Xray-core` | `vmess://`, JSON, Clash YAML, subs |
| **Trojan** | TLS, REALITY, WS, gRPC | `sing-box` / `Xray-core` | `trojan://`, JSON, Clash YAML, subs |
| **Shadowsocks** | AEAD, SIP002, Shadowsocks 2022 | `sing-box` / `Xray-core` | `ss://`, JSON, Clash YAML, subs |
| **Hysteria 2** | QUIC, Salamander obfuscation, port hopping | `sing-box` native | `hy2://`, `hysteria2://`, JSON, YAML |
| **TUIC v5** | QUIC, configurable congestion control & ALPN | `sing-box` native | `tuic://`, JSON, Clash YAML |
| **AnyTLS** | TLS padding & multiplexing | `sing-box` native | `anytls://`, JSON |

### Managed Core Lifecycle (SHA256-Verified + Instant Rollback)

```bash
vortex core install sing-box       # Install/verify managed sing-box core
vortex xray install                # Install/verify managed Xray-core + geo databases
vortex core update all             # Upgrade both cores + refresh .srs / geoip / geosite rules
vortex core rollback sing-box      # Instant atomic rollback to previous version
vortex xray rollback               # Instant atomic rollback for Xray-core
```

---

## ⌨️ CLI & Keyboard Shortcuts

### Native Desktop GUI (`vortex-gui`)
| Key | Action |
| :--- | :--- |
| `Space` | Toggle connect / disconnect |
| `1` – `6` | Switch views (`Dashboard`, `Nodes`, `Flows`, `Routing`, `Subscriptions`, `Diagnostics`) |
| `M` / `K` | Toggle `TUNNEL ⇄ PROXY` mode / Toggle `nftables` Kill-Switch Shield |
| `A` / `T` / `F` | Import link or subscription / Probe all nodes / Cycle failover strategy |
| `/` / `?` / `Q` | Filter nodes / Shortcuts overlay / Quit |

### Terminal TUI (`vortex`) — `btop`-Grade Braille Telemetry
| Key | Action |
| :--- | :--- |
| `j` / `k` / `Enter` / `Space` | Navigate nodes, connect selected, or toggle active tunnel |
| `a` / `v` / `s` | Import payload, paste link/QR from clipboard, or display terminal QR code |
| `/` / `o` / `p` | Live search, cycle sort (`Name → Latency → Transport`), filter transport (`ALL → TCP → UDP`) |
| `t` / `T` / `w` / `i` | Ping selected / ping all / live speed benchmark / deep ASN & TLS recon |
| `f` / `l` / `L` / `H` / `R` | Active flows (`x` kills socket), core logs, leak audit, analytics, routing presets |
| `m` / `K` / `S` / `u` | Mode (`TUN/PROXY`), Kill-Switch shield, subscriptions, sync all subscriptions |
| `:` / `?` / `q` | Command palette (`:connect`, `:mode`, `:shield`, `:failover`, `:core`, `:theme`) / Help / Safe quit |

<details>
<summary><strong>Full CLI Command Reference</strong></summary>

```bash
vortex                               # Launch btop-grade terminal TUI cockpit
vortex status [--json|--waybar]      # Query tunnel status (human-readable or Waybar JSON)
vortex toggle                        # Instant toggle: disconnect if up, connect fastest if down
vortex pick [query]                  # Fuzzy node picker (fuzzel / rofi / wofi / zenity / CLI)
vortex up [n|name]                   # Connect to profile (index, name, or last used)
vortex down                          # Disconnect active tunnel
vortex best                          # Parallel-probe all nodes and connect to the fastest
vortex mode [tunnel|proxy]           # Switch whole-system TUN vs rootless SOCKS5/HTTP proxy
vortex exec [node] -- <cmd>          # Run a single command through an isolated ephemeral proxy
vortex ping [--json]                 # Measure latency of every profile
vortex shield [status|on|off|toggle] # Control atomic nftables stealth kill-switch
vortex leaks                         # IP, DNS, IPv6, and WebRTC/STUN leak audit
vortex flows                         # Live active socket sniffer
vortex history [--json|--csv]        # Cumulative traffic accounting & usage analytics
vortex route                         # Split tunneling presets, domain/app rules & route explainer
vortex recon [n|name]                # Deep node reconnaissance (ASN, GeoIP, TLS cert, jitter)
vortex speed                         # Live multi-stream throughput & loaded latency benchmark
vortex qr [n|name]                   # Render compact terminal QR code for mobile import
vortex conf [n|name]                 # View / export raw config (--copy, --export)
vortex sub list|add|update|rm        # Manage remote subscription endpoints
vortex doctor                        # Full preflight diagnostics (cores, TUN, firewall, DNS)
vortex completion <shell>            # Generate shell completions (bash, zsh, fish)
```

</details>

---

## 🖥️ Omarchy Shell Plugin, Hyprland & Waybar

Vortex is a first-class Linux / Omarchy desktop citizen. See [docs/DESKTOP.md](docs/DESKTOP.md) for full recipes.

### Native Omarchy Shell Bar Plugin ([`vispobish.vortex`](https://github.com/vispobish01-netizen/omarchy-vortex))
Add Vortex directly to your Omarchy top bar with a keyboard-driven control panel, live Bezier throughput sparkline, 7 split-tunneling presets, inline leak audit, and 10 live languages (including Persian & Arabic RTL):

```bash
omarchy plugin add https://github.com/vispobish01-netizen/omarchy-vortex --enable
```

### Waybar Module (`~/.config/waybar/config.jsonc`)
```jsonc
"custom/vortex": {
    "format": "{}",
    "return-type": "json",
    "interval": 2,
    "exec": "vortex status --json",
    "on-click": "vortex toggle",
    "on-click-right": "vortex pick",
    "tooltip": true
}
```

### Hyprland Keybindings (`~/.config/hypr/bindings.conf`)
```conf
bind = $mainMod, V, exec, vortex toggle
bind = $mainMod SHIFT, V, exec, vortex pick
bind = $mainMod ALT, V, exec, vortex shield toggle
```

---

## 🛡️ Security by Design

- **Encrypted at Rest**: Profiles and credentials are encrypted with `age::x25519` (`0600`, atomic writes, `flock` exclusive locking) and zeroized in memory (`ZeroizeOnDrop`).
- **Authenticated Local IPC**: `vortexd` binds `$XDG_RUNTIME_DIR/vortex.sock` atomically with `0600` permissions, refuses live-socket hijacking, and enforces `SO_PEERCRED` peer UID/group checks.
- **Atomic `nftables` Kill-Switch**: Enforces allowlisted IPv4/IPv6 egress rules via stdin (`nft -f -`) with zero firewall gap during transitions.
- **Leak Auditing**: Built-in IP, split-horizon DNS, IPv6, and STUN/WebRTC leak detection.
- **Redacted Telemetry**: Secrets are stripped from all IPC broadcasts, logs, and `vortex list --json` output.

See [docs/SECURITY.md](docs/SECURITY.md) for the full threat model.

---

## 📚 Documentation

- [UI Guide — TUI & Native Qt 6 Desktop App](docs/UI.md)
- [Architecture & Dual-Core Design](docs/ARCHITECTURE.md)
- [Protocols & Engines](docs/PROTOCOLS.md)
- [Desktop, Hyprland & Waybar Integration](docs/DESKTOP.md)
- [Security & Threat Model](docs/SECURITY.md)
- [Changelog](CHANGELOG.md)

---

## 🤝 Contributing & Support

Contributions, bug reports, protocol edge cases, and translations (see [`gui/src/i18n/`](gui/src/i18n)) are always welcome!

```bash
cargo test --workspace --all-targets    # 134 Rust unit & integration tests
cd gui && ./bin/test                    # 15 Qt 6 / IPC / QML tests (offscreen)
```

<div align="center">
  <br />
  <strong>If Vortex keeps your Linux connection fast, lightweight, and private, consider giving it a ⭐ on GitHub!</strong>
</div>
