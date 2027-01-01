# Vortex

[![CI](https://github.com/vispobish01-netizen/vortex/actions/workflows/ci.yml/badge.svg)](https://github.com/vispobish01-netizen/vortex/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vispobish01-netizen/vortex)](https://github.com/vispobish01-netizen/vortex/releases)
[![License](https://img.shields.io/github/license/vispobish01-netizen/vortex)](LICENSE)

Terminal-native Linux VPN and anti-censorship proxy cockpit powered by `sing-box` and `Xray-core`, paired with an isolated background daemon (`vortexd`) and a zero-lag `ratatui` TUI/CLI (`vortex`).

```bash
vortex                                # Launch interactive TUI cockpit
vortex proxy add 127.0.0.1:1080       # Add a SOCKS5/HTTP proxy by host & port
vortex custom new --engine xray       # Create a validated custom JSON config in $EDITOR
vortex best                           # Probe nodes via HTTPS/204 and connect to the fastest
```

![Vortex TUI Dashboard](docs/assets/tui-dashboard.png)

## Features

- **Zero-lag terminal cockpit (`ratatui`)**: High-resolution Braille throughput & RTT jitter charts, proportional TCP/UDP split bars, SGR button-only mouse tracking (no passive hover flood), non-blocking daemon event streaming over framed Unix-socket IPC, and cached `O(1)` profile lookup.
- **Anti-censorship & heavy-filtering stack**: One-click `stealth` preset (`TLS Fragment` + `UDP Noise` + `FakeDNS` + encrypted DoH), default `chrome` uTLS fingerprinting on TCP TLS outbounds, native `sing-box` `tls.fragment` + `record_fragment`, anti-poisoning DNS bogon filtering (`10.10.34.*`) with DoH JSON fallback, real HTTPS/204 tunnel probes, and fast `vortexd` auto-failover.
- **First-class upstream proxies & custom JSON configs**:
  - Import `VLESS` (TCP/REALITY/Vision/XHTTP/XDrive/WS/gRPC/H2/HTTPUpgrade), `VMess`, `Trojan`, `Shadowsocks`, `Hysteria2`, `TUIC`, `AnyTLS`, `SOCKS5`/`SOCKS4`, and `HTTP`/`HTTPS` proxies (`host:port`, `host:port:user:pass`, `user:pass@host:port`, `tg://socks` / `t.me/socks`, Base64 subscriptions, Clash/Mihomo YAML, QR images).
  - Author, validate (`sing-box check` / `xray run -test`), import, and live-edit lossless raw `sing-box` and `Xray-core` JSON configs in `$EDITOR` (`0600` zeroed temp files, retry-on-validation-error, automatic live reconnect).
- **Security & rootless Linux TUN**: `age::x25519` encrypted profile store (`0600` + `ZeroizeOnDrop`), redacted IPC profile responses, `SO_PEERCRED` peer authorization on `vortexd`, `nftables` fail-closed kill-switch shield (`table inet vortex`), DNS/IPv6/WebRTC leak auditing, and `CAP_NET_ADMIN` + `systemd-resolved` Polkit provisioning via `vortex setup`.
- **Built-in live themes & OSC 52 clipboard**: Cycle `auto` (`theme.toml` / Omarchy / `pywal`), `midnight`, `tokyo-night`, `catppuccin`, and `terminal-ansi` via `F6`, `:theme`, or `--theme`. Clipboard copy works natively on Wayland/X11 and over SSH via OSC 52.

## Requirements

- Linux (`x86_64` or `aarch64`) with `curl`.
- Tunnel engine: `sing-box` (`>= 1.12`, installed automatically by `./install.sh` or `vortex core install`) and optionally `xray` (`vortex xray install`).
- Optional: `nftables` (kill-switch shield), `openssl` (TLS recon), `wl-clipboard` / `xclip` (native clipboard alongside OSC 52).
- Building from source requires Rust `1.89+` (Edition 2024, `resolver = "3"`).

## Install

### Prebuilt release binary (`x86_64` / `aarch64`)

```bash
TAG="v0.6.0"
ARCH="$(uname -m)" # x86_64 or aarch64
PKG="vortex-${TAG}-linux-${ARCH}"
URL="https://github.com/vispobish01-netizen/vortex/releases/download/${TAG}"

curl -fsSLO "${URL}/${PKG}.tar.gz" -fsSLO "${URL}/SHA256SUMS.txt"
grep "${PKG}.tar.gz" SHA256SUMS.txt | sha256sum -c -
tar -xzf "${PKG}.tar.gz"
sudo install -Dm0755 "${PKG}/vortex" /usr/local/bin/vortex
sudo install -Dm0755 "${PKG}/vortexd" /usr/local/bin/vortexd
install -Dm0644 "${PKG}/vortexd.service" ~/.config/systemd/user/vortexd.service
systemctl --user daemon-reload && systemctl --user enable --now vortexd.service
vortex setup   # optional: grant passwordless CAP_NET_ADMIN for rootless TUN mode
```

### Universal installer (Arch / Omarchy, Debian / Ubuntu, Fedora)

```bash
git clone https://github.com/vispobish01-netizen/vortex.git
cd vortex
./install.sh   # builds release binaries, bootstraps sing-box/xray, enables vortexd, runs vortex setup
```

### Cargo (from Git)

```bash
cargo install --git https://github.com/vispobish01-netizen/vortex vortex vortexd
# Minimal CLI/TUI build without QR/image dependencies:
cargo install --git https://github.com/vispobish01-netizen/vortex vortex --no-default-features
```

### Arch Linux (`PKGBUILD`)

```bash
git clone https://github.com/vispobish01-netizen/vortex.git
cd vortex
makepkg -si
```

### Uninstall

```bash
./install.sh --uninstall
# optional: remove encrypted profiles, routing rules, and cached cores
rm -rf ~/.config/vortex ~/.local/share/vortex
```

## Usage

```bash
vortex                                # Launch interactive TUI cockpit
vortex --theme tokyo-night            # Launch TUI with a specific theme preset
vortex --no-mouse                     # Launch TUI with mouse reporting disabled
vortex status [--json|--waybar]       # Active tunnel/proxy telemetry & throughput
vortex mode [tunnel|proxy|toggle]     # Live-switch between TUN (vx0) and local proxy (:1080)
vortex add <uri|host:port|url|file|-> # Import URI, proxy, JSON, Clash YAML, sub, or private stdin
vortex proxy add <host:port|host port> [--type socks5|socks4|http|https] [--user U] [--pass P] [--name N]
vortex custom new|import|template|check [--engine xray|sing-box]
vortex edit <profile> [--json]        # Edit any profile in $EDITOR with live validation & reload
vortex up [index|name] / down / best  # Connect, disconnect, or auto-pick lowest-latency node
vortex exec [--node X] -- <cmd...>    # Run a single command through an isolated ephemeral proxy
vortex route preset stealth on|off    # Toggle anti-DPI stealth preset (Fragment + Noise + FakeDNS)
vortex shield [on|off|toggle]         # Manage nftables fail-closed kill-switch
vortex ping / leaks / speed / flows   # Real HTTPS/204 probes, leak audit, benchmark, live flows
vortex logs [-f] [-n N]               # Stream sing-box / xray core logs
vortex core status|install|update     # Manage sing-box engine & geosite/geoip rules
vortex xray install|update|doctor     # Manage Xray-core engine
vortex setup / doctor [--json]        # Provision rootless CAP_NET_ADMIN & run system diagnostics
vortex completion bash|zsh|fish       # Generate shell completions
```

### Common Workflows

- **Upstream proxy by IP & port**: run `vortex proxy add 203.0.113.10 1080 --type socks5 --user alice --pass secret --name office`, or press `P` inside the TUI to open the interactive Host & Port modal.
- **Custom anti-DPI JSON config**: run `vortex custom new --engine xray --name stealth-node` (or press `C` in the TUI) to open a ready-to-edit Xray/sing-box template in `$EDITOR`; Vortex validates it with the real core before saving and live-reloads if currently connected.
- **Heavy-censorship hardening**: run `vortex route preset stealth on` (or press `R` -> `8` in the TUI) to enable TLS fragmentation, UDP noise, FakeDNS, and direct-IP DoH bootstrap together.
- **Private stdin import (no secrets in `argv`)**: pipe links or JSON into `vortex add -` (used by the Omarchy Shell plugin and scripts).

### Flags & Environment Variables

| Option | Description |
| :--- | :--- |
| `--theme <THEME>` | TUI color theme: `auto`, `midnight`, `tokyo-night`, `catppuccin`, `terminal-ansi` |
| `--no-mouse` | Disable TUI SGR mouse tracking (pure keyboard mode) |
| `--json` | Emit structured JSON output (`status`, `list`, `ping`, `leaks`, `speed`, `flows`, `doctor`) |
| `--waybar` | Emit Waybar-compatible status JSON (`vortex status --waybar`) |
| `--engine <ENGINE>` | Force custom config engine (`auto`, `sing-box`, `xray`) on `add`, `custom`, and `edit` |

| Environment variable | Description |
| :--- | :--- |
| `VORTEX_MODE` | Override operational mode (`tunnel` or `proxy`) |
| `VORTEX_SOCK` / `VORTEX_SOCKET` | Override `vortexd` Unix socket path |
| `VORTEX_DIRECT` | Set to `1` to bypass `vortexd` IPC and operate directly |
| `VORTEX_NO_MOUSE` | Set to `1` to disable TUI mouse tracking |
| `VORTEX_XRAY_STANDALONE` | Set to `1` to run Xray profiles directly on Xray TUN instead of the `sing-box` bridge |
| `EDITOR` / `VISUAL` | Terminal editor launched by `vortex custom new`, `vortex edit`, and TUI `C` / `E` |

## TUI Keybindings

| Key | Action |
| :--- | :--- |
| `j` / `k` / `↑` / `↓` / `g` / `G` | Navigate node list (or scroll focused Logs/Help panel) |
| `Enter` / `Space` / `r` | Connect selected node / toggle connection / reconnect |
| `m` / `F2` / `M` | Quick-toggle `TUNNEL ⇄ PROXY` (`m`/`F2`) or open mode selector (`M`) |
| `K` | Toggle `nftables` kill-switch shield |
| `a` / `P` / `C` / `v` | Add URI/JSON (`a`), Add Proxy by Host & Port (`P`), New Custom JSON (`C`), Paste/QR (`v`) |
| `e` / `E` / `d` | Rename (`e`), Edit raw/JSON in `$EDITOR` (`E`), Delete with confirm (`d`) |
| `y` / `s` | Copy share URI via native clipboard + OSC 52 (`y`) / QR & export modal (`s`) |
| `t` / `T` / `w` / `i` | Ping selected (`t`) / Ping all (`T`) / Speed benchmark (`w`) / Deep TLS recon (`i`) |
| `f` / `l` / `L` / `H` | Live flows (`f`, `x` kills) / Core logs (`l`, `z` pauses) / Leak audit (`L`) / Analytics (`H`) |
| `R` / `S` / `u` | Routing rules & presets (`R`, `8` = Stealth) / Subscriptions (`S`) / Sync all subs (`u`) |
| `/` / `o` / `p` | Filter nodes (`/`) / Cycle sort (`o`: Name -> Latency -> Transport) / Transport filter (`p`) |
| `Tab` / `1` / `2` / `3` | Switch panel focus (`Nodes`, `Telemetry & Logs`, `Active Flows`) |
| `F6` | Cycle live TUI theme (`auto` -> `midnight` -> `tokyo-night` -> `catppuccin` -> `terminal-ansi`) |
| `:` / `?` / `q` | Command palette (`:`) / Shortcuts help (`?`) / Quit (`q`) |

Override normal-mode bindings in `~/.config/vortex/keys.toml`.

## Themes

Built-in themes: `midnight`, `tokyo-night`, `catppuccin`, `terminal-ansi`.
In default `auto` mode, `vortex` resolves in order:
1. `~/.config/vortex/theme.toml`
2. Active Omarchy palette (`~/.local/state/omarchy/current/theme/colors.toml`) or `pywal`
3. `midnight` fallback (`--theme terminal-ansi` inherits the terminal's 16-color palette)

## Workspace Layout

- `crates/vortex-core` — Shared library (`thiserror` 2, no `anyhow`): models, modular parsers (`parser/{uri,singbox,metadata,clash}`), custom config templates & validator (`custom.rs`), `age::x25519` encrypted storage with cached `load_by_id`, `sing-box` / `sing-box+xray` bridge / standalone `xray` backends, split-tunnel routing (`rules.toml`), `nftables` kill-switch, anti-poisoning DNS fallback, shared `HttpRequest` / `run_openssl_probe` helpers, HTTPS/204 probing, and framed Unix-socket IPC.
- `crates/vortexd` — `Type=notify` background daemon (`auth.rs`, `server.rs`, `dispatch.rs`, `main.rs`) with `SO_PEERCRED` checks, live custom-profile hot-reload, real HTTPS/204 health monitoring, and auto-failover.
- `crates/vortex` — `clap` CLI (`cli/`), modular zero-lag `ratatui` TUI cockpit (`ui/{state,actions,event_loop,tty,view,modals,theme}`), and optional `qr`-gated share/export/OSC 52 helpers (`share.rs`).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Protocols](docs/PROTOCOLS.md)
- [Security](docs/SECURITY.md)
- [Desktop & Bar Integration](docs/DESKTOP.md)
- [TUI Reference](docs/UI.md)
- [Changelog](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE).
