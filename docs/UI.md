# Vortex UI Guide (TUI & Native Desktop GUI)

This guide documents both Vortex interfaces:
1. **`vortex`** — a `btop`-grade Terminal User Interface (`ratatui`) with high-resolution Braille throughput/RTT charts.
2. **`vortex-gui`** — a native C++ / Qt Quick 6 desktop app (`gui/`) built for Omarchy with smooth anti-aliased Bezier telemetry charts, live dark/light theme sync, and full Persian RTL support.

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
- **Live Omarchy Palette**: Reads `~/.local/state/omarchy/current/theme/colors.toml` first (falling back to `~/.config/omarchy/current/theme/colors.toml`), auto-computes accessible button foreground contrast from accent luminance, and reloads live via `:theme` or `SIGHUP`.

---

## 3. Native Desktop App (`vortex-gui`)

Built with C++17 and Qt Quick 6 (`gui/`) following Omarchy desktop app conventions:

- **Live Daemon IPC**: Connects directly to `vortexd` over `$XDG_RUNTIME_DIR/vortex.sock` using Vortex's framed 4-byte big-endian JSON IPC with persistent `SubscribeEvents` streaming and automatic reconnect.
- **Six Engineering Views**:
  1. **Dashboard**: Four live KPI telemetry cards (Download, Upload, Latency & Jitter, Perimeter & Flows), anti-aliased dual-series `TrafficChart` throughput canvas, RTT jitter canvas, and Quick Switch node strip.
  2. **Nodes**: Live search, transport/sort filters, clipboard paste, protocol badges, RTT indicators, and inline `Connect` / `Ping` / `Recon` / `Rename` / `Delete` actions.
  3. **Flows**: Live TCP/UDP split bar, per-socket destination/process/traffic list, and instant flow termination.
  4. **Routing**: One-click preset cards (`Bypass LAN`, `Block Ads`, `Direct Domestic`, `Global Proxy`, `TLS Fragment`, `IPv6 Stack`, `FakeDNS`), live route explainer, and custom rule editor.
  5. **Subscriptions**: Visual quota usage bars, node counts, and one-click sync/management.
  6. **Diagnostics**: Security leak audit (`IP`, `DNS`, `IPv6`, `WebRTC`), multi-stream bandwidth benchmark, analytics & managed `sing-box`/`Xray-core` controls, and filterable live core logs.
- **Live Theme & Localization**: Tracks `~/.local/state/omarchy/current/theme/colors.toml`, Hyprland corner radius, and `~/.config/omarchy/current/language` live with full English (`en`), Persian RTL (`fa`), and Danish (`da`) catalogs.
- **Build & Test Locally**:
  ```bash
  cd gui
  ./bin/test                                      # Build & run 15 Qt Test + IPC + QML tests
  cmake --install build --prefix ~/.local         # Install into user launcher (~/.local)
  ```

---

## 4. TUI Keybindings & Modals

- **Navigation**: `j`/`k`/`↑`/`↓`, `g`/`G`, `Tab`, `1`/`2`/`3`, `/` live search (`Ctrl+W` deletes word, `Ctrl+U` clears).
- **Connection**: `Enter` connect, `Space` toggle connect/disconnect, `r` reconnect, `K` toggle `nftables` shield, `m`/`F2` toggle `TUNNEL ⇄ PROXY`, `M` mode menu.
- **Nodes & Subs**: `a` add payload, `v` paste/QR clipboard, `e` rename, `d` delete (with confirm modal), `y` copy link, `s` QR & export, `o` sort (`Name → Latency → Transport`), `p` transport filter (`ALL → TCP → UDP`), `u` sync all subs, `S` manage subs.
- **Telemetry & Security**: `t`/`T` ping selected/all, `w` speed benchmark, `i` deep recon, `f` active flows (`x` kills selected flow), `l` core logs (`z` pauses, `PgUp`/`PgDn` scrolls), `L` live leak audit, `H` traffic analytics & sub quotas, `R` routing presets (`1-7`) & custom rules.
- **Command Palette (`:`)**: `:connect <node>`, `:mode tunnel|proxy`, `:shield on|off`, `:failover manual|auto|fallback|lb`, `:rule add ...`, `:explain <host>`, `:leaks`, `:analytics`, `:core [version|update|install|doctor]`, `:theme`, `:quit`.
- **Custom Keymap**: Override normal-mode keys in `~/.config/vortex/keys.toml` (supports multi-modifier specs like `ctrl+shift+k` and `f1`–`f12`).
