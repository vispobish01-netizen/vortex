# Vortex

Linux VPN and proxy manager built on `sing-box` and `Xray-core`, with a background daemon (`vortexd`), terminal CLI/TUI (`vortex`), and optional Qt 6 desktop client (`gui/`).

## Screenshots

### Terminal UI (`vortex`)

![Vortex TUI Dashboard](docs/assets/tui-dashboard.png)

### Desktop GUI (`vortex-gui`)

| Dark | Light | Persian (RTL) |
|---|---|---|
| ![Dashboard Dark](docs/assets/dashboard-dark.png) | ![Dashboard Light](docs/assets/dashboard-light.png) | ![Dashboard FA RTL](docs/assets/dashboard-fa-rtl.png) |

| Nodes | Routing | Diagnostics |
|---|---|---|
| ![Nodes](docs/assets/nodes.png) | ![Routing](docs/assets/routing.png) | ![Diagnostics](docs/assets/diagnostics.png) |

## Workspace Layout

- `crates/vortex-core` — shared library (`thiserror` 2, no `anyhow`, no desktop/QR deps): profile models, share-link/JSON/Clash-YAML parsers (`serde_yaml_ng`), `age::x25519` encrypted storage, `sing-box` / `sing-box+xray` bridge / standalone `xray` backends, split-tunnel routing (`rules.toml`), `nftables` kill-switch (`output`/`forward` chains), leak checks, probing, HTTP helper, lifecycle core installer, and framed Unix-socket IPC protocol.
- `crates/vortexd` — `Type=notify` background daemon split across `auth.rs`, `server.rs`, `dispatch.rs`, and `main.rs`. Enforces `SO_PEERCRED` peer checks (reentrant `getgrnam_r`/`getpwuid_r`), cancel-safe framed reads over split Unix streams, serialized mutations, auto-failover, and graceful shutdown.
- `crates/vortex` — `clap` CLI (with `clap_complete` shell completions), `ratatui` TUI (`ui/tty.rs`, `ui/view.rs`, `ui/event_loop.rs`, etc.), and desktop QR/clipboard/export helpers (`desktop.rs`).
- `gui/` — optional Qt 6 / QML desktop client communicating over the same versioned length-prefixed JSON IPC socket (`VORTEX_SOCK`, falling back to `VORTEX_SOCKET`).

## Supported Protocols & Formats

- Protocols: `VLESS` (TCP/REALITY/XHTTP/XDrive/WS/gRPC/H2/HTTPUpgrade), `VMess`, `Trojan`, `Shadowsocks`, `Hysteria2`, `TUIC`, `AnyTLS`.
- Inputs: share URIs, Base64 subscriptions, Clash/Mihomo YAML, raw `sing-box` and `Xray-core` JSON, and QR images (via CLI/TUI).

## Security Model

- **Encrypted local storage:** profiles are encrypted at rest with `age::x25519` (legacy `scrypt` decrypt supported).
- **Redacted IPC:** `IpcRequest::GetProfiles` redacts credentials and sensitive fields (`data`, `reality_public_key`, `reality_short_id`, `obfs`, `ech`, `post_quantum`, `fragment`). CLI/TUI copy, QR, and export read the single target profile locally.
- **Memory scrubbing:** `Profile`'s `Drop` implementation zeroizes `data`, `reality_public_key`, `reality_short_id`, `ech`, `post_quantum`, `pinned_peer_cert`, `obfs`, and `fragment`.
- **Kill-switch:** `nftables` `table inet vortex` rules on `output` and `forward` chains (with `iptables` fallback). The `vortexd` panic hook does not disarm active rules; graceful shutdown preserves rules when the persistent shield preference is enabled.
- **Subscription & HTTP hardening:** `validate_subscription_url` rejects loopback, RFC1918, CGNAT, link-local, unspecified, and IPv4-mapped IPv6 literals unless `VORTEX_ALLOW_LOCAL_SUB=1`. Shared `vortex_core::http::HttpRequest` enforces `--proto` and `--proto-redir` restrictions.
- **Safe core & privilege handling:** `core_install` verifies SHA-256/SHA-512 checksums before atomic symlink swaps. Rootless Polkit rule staging uses random `create_new(true)` temporary files with RAII unlink guards.

## Build & Install

Requirements: Rust `1.89+` (Edition 2024, `resolver = "3"`), `sing-box` (with `gvisor` stack recommended for UFW compatibility), and optionally `xray`.

```bash
cargo build --release --workspace
./install.sh
```

To build and test the optional Qt 6 desktop client:

```bash
./gui/bin/test
```

## Common Commands

```bash
vortex                         # interactive TUI
vortex status [--json|--waybar]
vortex mode [tunnel|proxy|toggle]
vortex add <uri|url|file|->    # `-` / `--stdin` avoids placing secrets in argv
vortex list [--json]
vortex up [index|name]
vortex down
vortex toggle
vortex best
vortex ping [--json]
vortex exec [--node X] -- CMD
vortex shield [on|off|toggle]
vortex leaks [--json]
vortex speed [--json]
vortex flows [--kill ID|--json]
vortex logs [-f] [-n N]
vortex route ...
vortex core status|install|update|rollback|rules-update
vortex xray install|update|version|doctor|rollback|test
vortex setup
vortex doctor [--json]
vortex completion bash|zsh|fish|elvish|powershell
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Protocols](docs/PROTOCOLS.md)
- [Security](docs/SECURITY.md)
- [Desktop Integration](docs/DESKTOP.md)
- [TUI Reference](docs/UI.md)
- [Changelog](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE).
