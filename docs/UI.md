# Vortex UI Guide (Terminal TUI Cockpit)

This guide documents **`vortex`** — a zero-lag Terminal User Interface (`ratatui`) with high-resolution Braille throughput/RTT charts, live theme presets, and first-class custom JSON config editing.

---

## 1. Protocol vs Transport vs Security

Vortex separates the proxy protocol, underlying transport framing, and cryptographic security layer directly from parsed link/JSON/YAML parameters:

| Protocol | Transport Display | Security Display | Notes |
| :--- | :--- | :--- | :--- |
| **VLESS** | `TCP`, `TCP+WS`, `TCP+gRPC`, `TCP+XHTTP`, `TCP+XDrive`, `TCP+Reality` | `TLS`, `TLS 1.3`, `Reality`, `none (warn)` | Supports Vision, REALITY, XHTTP, XDrive, PQ `mlkem768x25519plus`, ECH, and TLS Fragment. |
| **VMess** | `TCP`, `TCP+WS`, `TCP+gRPC`, `TCP+H2` | `TLS`, `none (warn)` | Parsed from VMess JSON payload (`net`, `tls`). |
| **Trojan** | `TCP`, `TCP+WS`, `TCP+gRPC` | `TLS` (default), `Reality` | Mandatory TLS/REALITY encapsulation. |
| **Shadowsocks** | `TCP`, `UDP` | `AEAD` / `2022` | SIP002, legacy base64, and Shadowsocks 2022. |
| **Hysteria 2** | `UDP/QUIC` | `TLS` | QUIC-native with optional Salamander obfuscation and port hopping. |
| **TUIC v5** | `UDP/QUIC` | `TLS` | QUIC-native with configurable congestion control and ALPN. |
| **AnyTLS** | `TCP` | `TLS` | TLS padding & multiplexing via `sing-box`. |
| **Xray / sing-box JSON** | *Per Outbound* | *Per Outbound* | Lossless raw JSON configuration preserved across edits and restarts. |

---

## 2. Responsive Layout, Braille Telemetry & Theme Sync

- **Minimum Terminal Size**: Renders a clean size-guard notice below `52×14` instead of clipping or panicking.
- **Narrow Terminals (`52–83` cols)**: Displays the active panel; press `Tab` or `1`/`2`/`3` to switch between `Nodes`, `Telemetry & Logs`, and `Active Flows`.
- **Wide Terminals (`≥ 100` cols)**: Shows the 11-column Transport column in `Nodes` using `unicode-width` display-width alignment (handles country flags, signal bars `▂▄▆█`, Persian, and CJK cleanly).
- **High-Resolution Braille Charts**: Renders dual-series Download/Upload throughput and RTT jitter curves using `ratatui::widgets::canvas::Canvas` (`Marker::Braille`), plus proportional TCP/UDP split meters and visual quota/benchmark gauges.
- **Live Themes (`F6`, `:theme`, `--theme`)**: Supports `auto` (`~/.config/vortex/theme.toml`, Omarchy `colors.toml`, or `pywal`), `midnight`, `tokyo-night`, `catppuccin`, and `terminal-ansi` with accessible accent contrast.
- **Custom Configs & Clipboard**: Press `C` to create an anti-DPI `Xray-core` or `sing-box` JSON config in `$EDITOR`, `E` to edit any profile in place with live core validation, and `y` to copy via Wayland/X11 clipboard or OSC 52.

---

## 3. TUI Keybindings & Modals

- **Navigation**: `j`/`k`/`↑`/`↓`, `g`/`G`, `Tab`, `1`/`2`/`3`, `/` live search (`Ctrl+W` deletes word, `Ctrl+U` clears).
- **Connection**: `Enter` connect, `Space` toggle connect/disconnect, `r` reconnect, `K` toggle `nftables` shield, `m`/`F2` toggle `TUNNEL ⇄ PROXY`, `M` mode menu.
- **Nodes & Subs**: `a` add payload (`URI` / `host:port` / `JSON` / sub), `P` add `SOCKS5`/`HTTP`/`HTTPS`/`SOCKS4` proxy by host & port, `C` new custom JSON config, `v` paste/QR clipboard, `e` rename, `E` edit raw/JSON in `$EDITOR`, `d` delete (with confirm modal), `y` copy link (native + OSC 52), `s` QR & export, `o` sort (`Name → Latency → Transport`), `p` transport filter (`ALL → TCP → UDP`), `u` sync all subs, `S` manage subs.
- **Telemetry & Security**: `t`/`T` ping selected/all, `w` speed benchmark, `i` deep recon, `f` active flows (`x` kills selected flow), `l` core logs (`z` pauses, `PgUp`/`PgDn` scrolls), `L` live leak audit, `H` traffic analytics & sub quotas, `R` routing presets (`1-8`, including `8 Stealth`) & custom rules.
- **Command Palette (`:`)**: `:connect <node>`, `:mode tunnel|proxy`, `:shield on|off`, `:stealth on|off`, `:custom [xray|sing-box]`, `:edit [--json]`, `:failover manual|auto|fallback|lb`, `:rule add ...`, `:explain <host>`, `:leaks`, `:analytics`, `:core [version|update|install|doctor]`, `:theme [auto|midnight|tokyo-night|catppuccin|terminal-ansi]`, `:quit`.
- **Custom Keymap**: Override normal-mode keys in `~/.config/vortex/keys.toml` (supports multi-modifier specs like `ctrl+shift+k` and `f1`–`f12`).
