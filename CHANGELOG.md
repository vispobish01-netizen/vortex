# Changelog

All notable changes to `vortex` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0] - 2027-01-02

### Removed
- **Desktop GUI (`gui/` / `vortex-gui`):** Removed the Qt 6 desktop app, GUI CI/Release jobs, Qt/CMake installer steps, and GUI screenshots so Vortex ships as a pure, ultra-fast Rust terminal cockpit (`vortex` + `vortexd`). `install.sh` continues to remove stale `vortex-gui` binaries/desktop files on upgrade and `--uninstall`.

### Performance & TUI Polish
- **Fixed 1–5s TUI arrow-key lag:** Switched `event_loop.rs` to an initial `15ms` `crossterm::event::poll` budget on `InputReady` (matching `safe-run`) and drained queued events on all wakeups so multi-byte ESC arrow sequences never stall inside `crossterm`'s userspace buffer.
- **No more passive mouse hover flood:** Switched from `EnableMouseCapture` (`?1003h`) to SGR button/wheel/drag tracking (`?1000h/?1002h/?1006h`) and added `--no-mouse` / `VORTEX_NO_MOUSE=1`.
- **Non-blocking IPC & `O(1)` profile lookup:** Removed synchronous `Ping` roundtrips from TUI `active_ipc()`, avoided per-frame URI/JSON re-parsing in `share::details`, and added cached `storage::load_by_id` across `vortexd` and `vortex`.
- **Built-in live themes & OSC 52 clipboard:** Added `auto` (`theme.toml` / Omarchy / `pywal`), `midnight`, `tokyo-night`, `catppuccin`, and `terminal-ansi` presets (`--theme`, `F6`, `:theme`), plus OSC 52 clipboard copy fallback in `share.rs` (renamed from `desktop.rs`).

### Added — Custom Configs & Heavy-Censorship Hardening
- **First-class upstream proxy import (`SOCKS5`/`SOCKS4`/`HTTP`/`HTTPS`):** Added `Kind::Socks` & `Kind::Http`, parsers for `socks5://`/`socks4://`/`http://`/`https://`, Telegram `t.me/socks` & `tg://socks`, and bare `host:port` / `host:port:user:pass` / `user:pass@host:port` inputs, CLI `vortex proxy add <host:port | host port> [--type ...] [--user ...] [--pass ...] [--name ...]`, `vortex add <host> <port>`, and TUI `P` (`Shift+p`) interactive Add Proxy modal (`:proxy add`).
- **First-class custom `sing-box` / `Xray-core` JSON configs:** Added `vortex-core::custom`, `vortex custom new|import|template|check`, `vortex edit <profile> [--json]`, `vortex add --name --engine`, IPC `AddCustomProfile` / `UpdateProfile` (with live reconnect on active edit), and TUI `C` / `E` modals launching `$EDITOR` with zeroed `0600` temp files and retry-on-validation-error.
- **Heavy-filtering anti-DPI stack:** Added `stealth` preset (`TLS Fragment` + `UDP Noise` + `FakeDNS` + encrypted DoH, `8` in Rules modal, `:stealth on|off`, `vortex route preset stealth on|off`), tightened default Xray fragment to `10-50` / `5-15`, added `tcpKeepAliveInterval`/`tcpNoDelay` & XHTTP params, defaulted TCP+TLS `utls` fingerprint to `chrome` (stripping `utls` on QUIC `tuic`), enabled native `sing-box` `tls.fragment` + `record_fragment`, filtered poisoned DNS bogons (`10.10.34.*`) with DoH JSON fallback, and switched bootstrap DNS to direct-IP DoH (`https://1.1.1.1/dns-query`).
- **Real HTTPS/204 probing & failover:** Added `probe_singbox_custom_delay` using ephemeral non-colliding ports, prevented fake TCP/TLS handshakes from masking dead tunnels in `RunProbe`, fixed `ping::probe()` for `gvisor` TUN stacks, and sped up `vortexd` auto-failover to 2 failed HTTPS/204 checks.

### Code Quality, Architecture & Packaging
- **Modularized monolithic source files:** Split `crates/vortex-core/src/parser.rs` into `parser/{mod,uri,singbox,metadata,clash}.rs` and split `crates/vortex/src/ui/event_loop.rs` (`3,339` lines) into `ui/{state,actions,event_loop}.rs`.
- **Slimmer dependencies & optional `qr` feature:** Narrowed `vortex-core`'s `tokio` features to `["rt", "net", "io-util", "time", "sync"]` (moving `rt-multi-thread` + `macros` to `dev-dependencies`) and gated `qrcode`/`rqrr`/`image` behind an optional `qr` feature on `vortex` (enabled by default; `--no-default-features` builds a slimmer binary with clean fallbacks).
- **Unified subprocess helpers:** Replaced duplicated raw `curl` and `timeout + openssl s_client` calls in `tunnel.rs`, `storage.rs`, `probe.rs`, and `recon.rs` with shared `vortex_core::http::HttpRequest` and `http::run_openssl_probe`.
- **Stricter workspace lints & Arch packaging:** Replaced 48 blanket `clippy` overrides in `Cargo.toml` with clean `safe-run`-style workspace lint groups, enabled `undocumented_unsafe_blocks = "deny"` with `// SAFETY:` documentation on every `unsafe` block, added `clippy.toml`, added an Arch Linux `PKGBUILD` (installing `vortex`, `vortexd`, `vortexd.service`, and shell completions), and refreshed `README.md`.

## [0.5.0] - 2026-12-29

### Security & Correctness
- **Xray `xdrive` transport fix:** Automatically enables `mux` (with non-negative concurrency and non-`skip` `xudpProxyUDP443`) on `Transport::Xdrive` outbounds so real `xray` validation succeeds.
- **Redacted IPC profiles:** `IpcRequest::GetProfiles` now returns redacted profiles (`data`, `reality_public_key`, `reality_short_id`, `obfs`, `ech`, `post_quantum`, `fragment`). Local CLI/TUI secret operations (`qr`, `conf`, clipboard copy, export) read the target profile directly from encrypted local storage.
- **Cancel-safe framed IPC:** Split `UnixStream` in `vortexd` into separate read/write halves with a dedicated broadcast writer task so incoming events never cancel `read_frame_async` mid-frame.
- **Fail-closed kill-switch lifecycle:** Removed firewall disarm and subprocess execution from the `vortexd` panic hook; graceful shutdown preserves active kill-switch rules when persistent shield preference is enabled.
- **Unified TUN subnets:** Consolidated `SINGBOX_TUN_*` and `XRAY_TUN_*` constants in `vortex_core::net`, fixing the DNS-leak check flagging `172.27.0.2` / `fdfe:dcba:9877::1` as private LAN leaks.
- **Privilege & crypto hardening:** Replaced predictable `/tmp` paths in `privilege.rs` with random `create_new(true)` files and RAII unlink guards; replaced non-thread-safe `getpwnam`/`getpwuid`/`getgrnam` with `getpwnam_r`/`getpwuid_r`/`getgrnam_r`; replaced raw `libc::flock` with `std::fs::File::lock()`; made `Profile::drop` zeroize all secret fields; failed closed on `clash_secret` and STUN transaction ID entropy failures; tightened subscription URL SSRF checks (RFC1918, CGNAT, IPv4-mapped IPv6); enforced `--proto`/`--proto-redir` and `https://` in shared `vortex_core::http`.
- **Failover & mode-switch reporting:** Emit `DaemonEvent::FailoverTriggered` only after reconnect succeeds; report rollback/restore errors on `SetMode` failure; check `VORTEX_SOCK` before `VORTEX_SOCKET` in Qt GUI.

### Architecture & Hygiene
- Migrated workspace to **Rust Edition 2024**, `resolver = "3"`, `rust-version = "1.89"`, `[workspace.dependencies]`, and `[workspace.lints]`.
- Upgraded `thiserror` to `2`, removed `anyhow`, `regex`, `qrcode`/`rqrr`/`image`, and the `store.rs` facade from `vortex-core` (moved desktop QR/clipboard/export helpers to `crates/vortex/src/desktop.rs`).
- Added shared `core_install`, `http`, and `net` modules in `vortex-core`, typed `CoreTarget`/`HistoryFormat` IPC enums, boxed large IPC variants, and `Session::backend_label`.
- Replaced the hand-rolled Clash YAML parser with `serde_yaml_ng` and unified standard URI parsing in `parser.rs`.
- Migrated `vortex` CLI to `clap` + `clap_complete`, moved formatting helpers to `crates/vortex/src/fmt.rs`, and split `vortexd` (`auth`, `server`, `dispatch`, `main`), `cli/diagnostics.rs` (`network`, `ops`), and `ui/event_loop.rs` (`tty`, `view`).
- Added terminal TUI screenshot (`docs/assets/tui-dashboard.png`) and removed stale `docs/PLAN.md` and `docs/BACKEND_AUDIT.md`.

## [0.4.2] - 2026-12-12

### Added
- **Private `stdin` Profile Import (`vortex add -` / `vortex add --stdin`):** Allows CLI callers and desktop/shell integrations (such as the Omarchy Shell plugin) to import VPN/proxy links and configs over private `stdin` instead of process arguments (`argv`), preventing credentials from appearing in process listings or command telemetry.

## [0.4.1] - 2026-12-07

### Fixed — Rootless Linux TUN Mode, Live Speed Telemetry & Seamless Mode Switching
- **UFW / Default-Deny Firewall Compatibility (`stack: "gvisor"`):** Switched sing-box TUN inbound default stack from `mixed` to `gvisor` (whenever the installed `sing-box` binary includes `with_gvisor`), preventing default-deny firewalls such as UFW on Omarchy/Ubuntu/Arch from dropping re-injected local TCP SYNs on `IN=vx0`.
- **TUN DNS Hijacking (`sniff` Preservation & Port 53 Logical Rule):** Fixed `sanitize_singbox_rules()` stripping the matcher-less `{"action": "sniff"}` rule before sing-box startup, and upgraded DNS hijacking to `protocol: "dns" || port: 53` so every UDP/EDNS0/TCP DNS query sent to `172.27.0.2:53` resolves cleanly through the tunnel.
- **Rootless `systemd-resolved` Polkit Rule & Non-Colliding Subnet:** Moved `vx0` from `172.19.0.1/30` to `172.27.0.1/30` (`fdfe:dcba:9877::1/126`), disabled `auto_redirect`, added active third-party TUN conflict detection (`throne-tun`, `nekoray-tun`, `hiddify-tun`, `singbox_tun`, `mihomo`), and taught `vortex setup` to install `/etc/polkit-1/rules.d/50-vortex-resolved.rules` covering all `org.freedesktop.resolve1.*` link-DNS actions without Polkit password prompts.
- **User Namespace Capability Fix (`vortexd.service`):** Removed `ReadWritePaths=` from `packaging/vortexd.service` so `systemd --user` no longer launches `vortexd` in an unprivileged user namespace (`CLONE_NEWUSER`) that stripped `CAP_NET_ADMIN` on `vx0`.
- **Live `PROXY ⇄ TUN` Mode Switching:** `IpcRequest::SetMode` (and `vortex mode`) now atomically reconnects an active session into the requested mode (`vx0` or `127.0.0.1:1080`) with automatic rollback on failure, and status reporting derives the live mode from the active interface so UI/bar clients never display a stale mode.
- **Real-Time Bar & IPC Throughput Stats:** Added `rx_bytes_sec`, `tx_bytes_sec`, `rx_bytes`, and `tx_bytes` to `DaemonStatus` and `vortex status --json`, eliminating `0 B/s` readings in the Omarchy Shell plugin and Waybar.
- **Cleaner Daemon Logs:** Eliminated idle/startup `sudo -n true` auth-log spam when kill-switch shield is unarmed and added explicit `warn!` logging on daemon connection failures.

## [0.4.0] - 2026-12-06

### Added — Native Desktop GUI (`vortex-gui`), `btop`-Grade TUI & Universal Installer
- **Native Desktop App (`vortex-gui`, C++17 & Qt Quick 6 — 582 KB)**:
  - Six-page engineering dashboard (`Dashboard`, `Nodes`, `Flows`, `Routing`, `Subscriptions`, `Diagnostics`) wired live to `vortexd` over framed Unix domain socket IPC (`SubscribeEvents` streaming + auto-reconnect).
  - Smooth anti-aliased Bezier throughput & RTT jitter charts (`TrafficChart.qml`), live Omarchy dark/light theme & Hyprland corner-radius tracking, and full English (`en`), Persian RTL (`fa`), and Danish (`da`) localization.
  - 15 automated Qt Test checks covering real `QLocalServer` framed IPC roundtrips, i18n parity, theme sync, and offscreen QML keyboard interaction.
- **Complete TUI Visual Redesign (`ratatui`)**:
  - High-resolution **Braille Canvas** dual-series throughput & RTT jitter charts, proportional TCP/UDP split bars, visual quota & speed gauges, signal quality bars (`▂▄▆█`), and live `~/.local/state/omarchy/current/theme/colors.toml` theme discovery with automatic accent luminance contrast.
- **Universal Self-Bootstrapping Installer (`install.sh`)**:
  - Supports **Arch / Omarchy** (`pacman`), **Debian / Ubuntu** (`apt`), and **Fedora** (`dnf`), plus single-line `bash <(curl ...)` execution, automatic SHA256-verified `sing-box` & `Xray-core` bootstrap, `vortex setup` (`CAP_NET_ADMIN`), systemd user service enablement, and `--no-gui` / `--no-xray` / `--no-setup` / `--uninstall` flags.

### Changed — Focused `sing-box` + `Xray-core` (v2ray) Platform
- **Removed Legacy Non-V2Ray/Sing-Box Backends**: Dropped `wireguard`, `amnezia`, `openvpn`, standalone `hysteria`, and OpenVPN auth/credential vaults (`vortex auth`, `ManageAuth`, `Credentials`) to dramatically slim attack surface, dependencies, and binary weight.
- **Slimmed Dependency Graph**:
  - Dropped unused `keyring`, `flate2`, and duplicate `qrcode` crates; narrowed `tokio` to only required features.
  - Gated QR code encoding/decoding (`qrcode`, `image`, `rqrr`) behind an optional `qr` feature on `vortex-core` (enabled for `vortex`, excluded from `vortexd`).
- **Streamlined Architecture**: Standardized on `sing-box` (native TUN, DNS, routing, Hysteria2, TUIC, AnyTLS, Clash API) + `Xray-core` (VLESS Reality/Vision/XHTTP/XDrive/PQ/TLS Fragment/raw JSON bridge & standalone TUN fallback).

### Security
- **Cryptographic Storage Hardening**:
  - Migrated profile encryption at rest to `age::x25519` identity keys (`0600`, atomic write, `fs::File::lock_exclusive`) with transparent backward-compatible decryption of legacy `age::scrypt` profiles and automatic `ZeroizeOnDrop` on `Profile`.
  - Fixed UTF-8 panics in `redact_link` and `parse_hex_color`; added path traversal protection (`validate_safe_id`) across storage and subscriptions.
  - Redacted all secrets from `vortex list --json`, `DaemonStatus` IPC broadcasts, and logs.
- **Daemon (`vortexd`) Hardening**:
  - Atomic Unix socket creation with `UmaskGuard` (`0o177`/`0o117`) and live-socket hijack refusal before unlink.
  - Enforced `SO_PEERCRED` peer authorization (same UID, root, or `vortex` group membership).
  - Refused daemon-side local filesystem reads on `AddProfile` (`store::import_str` only; CLI/TUI resolve local files & QR images client-side).
  - Replaced `exit(0)` and `waitpid(-1)` with clean `watch::channel` graceful shutdown and `Type=notify` `sd_notify` readiness signaling.
- **Kill-Switch (`nftables`) & Installer Hardening**:
  - Fixed `nftables` `table inet vortex` IPv4/IPv6 endpoint allowlisting, added `input` chain protection, and applied rules atomically via stdin (`nft -f -`).
  - Hardened `install.sh` to refuse running as `root`, removed world-readable `/etc/vortex/profiles`, and removed duplicate `~/.local/bin` installs.
- **Leak & DNS Safety**:
  - Fixed RFC1918 private-LAN resolver matching (`172.16.0.0/12`), validated STUN transaction IDs & magic cookie, enforced `curl --proto =http,https` and `--noproxy` on local API/bootstrap calls, and bound `vortex exec` cleanup on `SIGINT`/`SIGTERM`.

### Fixed
- **Sing-Box 1.14 & Xray Config Generation**:
  - Fixed sing-box 1.14 DNS schema (preserving DoH paths/ports, omitting unused/dead servers, properly wiring `direct_domestic` & `fake_dns`), Clash YAML TUIC/quoted secret parsing, IPv6 bracket handling, Hysteria2 port ranges, and SIP002 percent-encoded passwords.
  - Fixed Xray `freedom` dialerProxy for TLS fragmentation and routing fallback tag (`direct`).
- **TUI & Keymap**:
  - Added RAII `TerminalGuard`, `SIGWINCH` wakeup handling, buffered crossterm event draining, and auto-reconnecting daemon event stream with exponential backoff (no double-counted traffic or false kernel-drop alerts).
  - Moved blocking IPC, clipboard, and core operations off the UI thread with bounded workers; fixed cursor jump on background probes, `SortMode::Name` sorting, confirmation modals for subscription & rule deletion, `Ctrl+W` delete-word, Unicode display-width truncation/alignment (`unicode-width`), pixel-exact mouse hit-testing, modal clipping (`QuitWhileConnected`, Command Palette, Telemetry card), and `:core` command palette support.
- **CLI**:
  - Fixed `vortex status` country-flag false positives via word-boundary matching, read-only default `vortex shield` status when invoked without arguments, `VORTEX_DIRECT=1` loop prevention on `reexec_sudo`, Bash profile completion, and non-zero exit codes on leak/preflight failures.

## [0.3.1] - 2026-11-19

### Added
- Split-horizon DNS, TLS ClientHello fragmentation, Clash/Mihomo YAML parser, parallel probing (`JoinSet`), and `vortex route preset` CLI controls.

### Fixed
- `SUDO_UID`/`SUDO_GID` file ownership restoration, sing-box 1.14 `gso` removal, duplicate node disambiguation, and atomic signal handling.

## [0.3.0] - 2026-10-08

### Added
- First-class Xray-core backend, dynamic `vortex xray install/update/version/doctor/rollback/test` lifecycle manager, VLESS REALITY/Vision/XHTTP/PQ/ECH support, and integration test suite.

## [0.2.0] - 2026-10-01

### Added
- Tactical Ratatui TUI cockpit, Waybar/Hyprland desktop integration, age-encrypted storage, nftables kill-switch, and active failover probing.

## [0.1.0] - 2026-09-28

### Added
- Initial release of Vortex daemon (`vortexd`) and terminal client (`vortex`).
