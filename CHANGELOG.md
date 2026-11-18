# Changelog

All notable changes to `vortex` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-11-19

### Added
- **Anti-Censorship & Anti-Poisoning Split-Horizon DNS**:
  - Overhauled sing-box DNS engine: domestic queries (`.ir`, `.cn`, `local`, `lan`) route through `local-dns` over `direct`, completely shielding domestic services from DNS poisoning.
  - Remote queries route over encrypted DoH (`1.1.1.1`, `8.8.8.8`) through proxy tunnel with `local-dns` bootstrap, preventing UDP 53 poisoning.
  - Integrated `systemd-resolved` route revert (`resolvectl revert vx0`) and cache flush on tunnel teardown.
- **TLS ClientHello Fragmentation (Anti-DPI)**:
  - Added Xray-core `sockopt.fragment` generation (`packets`, `length`, `interval`) for VLESS, VMess, and Trojan to bypass DPI SNI throttling and filtering.
  - Profile link support (`fragment=100-200,10-20,tlshello` or `fragment=1`), stored metadata, and global CLI presets (`vortex route preset fragment on/off`).
- **Clash & Mihomo YAML Subscription Ingestion**:
  - Zero-dependency parser for Clash and Mihomo YAML proxy definitions supporting VLESS (Reality, WS, gRPC), VMess, Trojan, Shadowsocks, Hysteria 2, TUIC, and WireGuard.
  - Integrated into `parse_any` for local `.yaml`/`.yml` files, raw text, and base64 subscription feeds.
- **High-Performance Parallel Probing Engine**:
  - Replaced sequential node probing in `vortexd` with `tokio::task::JoinSet`, dropping probe latency for 10+ nodes from ~22s down to <1.5s.
  - Wired `vortex ping` and `vortex best` to display genuine end-to-end multi-layer HTTP delay.
- **Route Preset CLI Controls**:
  - Added `vortex route preset <lan|ads|domestic|fragment|proxy_all> <on|off>` for direct toggling without manual TOML editing.

### Fixed
- **Privilege & File Ownership Safety**:
  - Fixed permission lockout when alternating between `sudo vortex` and user daemon: implemented `fix_file_ownership` inspecting `SUDO_UID`/`SUDO_GID` on all config and state writes (`.key`, `last`, `mode`, `rules.toml`).
  - Added real user runtime socket detection for `sudo vortex` (`/run/user/<SUDO_UID>/vortex.sock`).
- **Sing-Box 1.14 Schema Compliance**:
  - Removed deprecated `gso` option from tun inbound.
  - Guarded `geoip-ir` / `geoip-cn` rule-set references in DNS rules when direct domestic mode is toggled.
- **Subscription Node Disambiguation**:
  - Subscriptions with identical node names auto-index (`node 2`, `node 3`), and CLI `vortex connect` presents an exact disambiguation table instead of arbitrarily picking the first match.
- **TUI Signal Safety**:
  - Replaced unsafe C signal handler with atomic shutdown flag preventing terminal lockups on Ctrl+C.

## [0.3.0] - 2026-10-08

### Added
- **First-Class Xray-Core Backend**:
  - `XrayBackend` implementation supporting system TUN inbound (`vx0`), gRPC stats query over internal local IPC, supervised child process lifecycle, and auto-restart with backoff.
  - Automatic detection of system `xray` binary (e.g. from Arch Linux package) or self-managed binaries in `~/.local/share/vortex/xray/current/`.
- **Dynamic Xray Lifecycle Management (`vortex xray`)**:
  - `vortex xray install`: Dynamically discovers the newest release from GitHub releases API (including pre-release tags, e.g. `v26.9.30`), verifies SHA256/SHA512 checksums from `.dgst` file, and installs atomically with a `current` symlink. Downloads run unprivileged (never as root).
  - `vortex xray update`: Checks and upgrades to newer releases, and updates `geoip.dat` and `geosite.dat`.
  - `vortex xray version`: Displays the detected or active Xray version, managed/system status, and executable path.
  - `vortex xray doctor`: Runs comprehensive diagnostics verifying binary integrity, execution permissions, Linux kernel TUN module (`/dev/net/tun`), and network connectivity.
  - `vortex xray rollback`: Instantly switches back to the previously installed version without downtime.
  - `vortex xray test <config.json>`: Syntax-checks raw Xray configuration files via `xray run -test -config`.
- **Advanced Protocol & Transport Ingestion**:
  - Full link parsing and Xray JSON generation for VLESS, VMess, Trojan, Shadowsocks, and Hysteria 2.
  - Support for VLESS `xtls-rprx-vision` flow and REALITY transport (`publicKey`, `shortId`, `serverName`, `fingerprint`, `spiderX`).
  - Support for XHTTP, WebSocket, gRPC, TCP, and TLS with Encrypted Client Hello (ECH) and certificate pinning.
  - Support for post-quantum key exchange (`mlkem768x25519plus`).
  - Raw Xray JSON import and validation.
- **Routing & Leak Protection**:
  - Remote proxy server IP exclusion from tunnel routes to prevent routing loops.
  - Atomic nftables kill-switch shield integration (`vortex_shield`).
  - DoH and tunnel-directed DNS protection preventing DNS/IPv6 leakage.
  - Multi-layer active probing and latency measurement through isolated ephemeral Xray instances.
- **TUI & CLI Integration**:
  - Protocol badge, Xray version, and live throughput indicators in TUI cockpit and status headers.
  - Full headless CLI support for all Xray operations.
- **Comprehensive Test Suite**:
  - Unit tests for link parsing, malformed inputs, URL encodings, snapshot testing of Xray config generation, and `.dgst` checksum verification.
  - Integration tests with mock GitHub release server and mock Xray binary execution.

## [0.2.0] - 2026-10-01

### Added
- Multi-protocol support (sing-box, WireGuard, AmneziaWG, OpenVPN).
- Tactical Ratatui TUI cockpit with packet traffic sniffer and live flows.
- Ambient desktop integration (Waybar module, Hyprland hotkeys, Rofi/Fuzzel node picker).
- Age-encrypted profile storage with 0600 permissions.
- Atomic nftables kill-switch and active failover probing.

## [0.1.0] - 2026-09-28

### Added
- Initial release of Vortex daemon (`vortexd`) and terminal client (`vortex`).
