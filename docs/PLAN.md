# Vortex Implementation & Verification Plan

**Version:** 0.4.0  
**Project:** Vortex VPN & Proxy Manager (Linux / Arch / Omarchy)  
**Workspace:** `vortex-core`, `vortexd`, `vortex`

---

## 1. Executive Summary

Vortex is a lean, security-hardened VPN/proxy manager focused exclusively on **sing-box** and **Xray-core (v2ray)**:
1. **`vortex-core`**: Shared models (`Profile` with `ZeroizeOnDrop`), lossless parsers (share links, Xray/sing-box JSON, Clash YAML), `age::x25519` encrypted storage, `SingBoxBackend` / `ThroneBridgeBackend` / `XrayBackend`, split-horizon DNS & routing (`rules.toml`), atomic `nftables` kill-switch, leak audit, probing, and framed IPC types. Optional `qr` feature keeps `vortexd` free of image/QR dependencies.
2. **`vortexd`**: `Type=notify` background daemon with atomic `0600`/`0660` socket binding, `SO_PEERCRED` peer authorization, serialized mutations, parallel `JoinSet` probing, multi-candidate failover, and graceful `watch::channel` shutdown.
3. **`vortex`**: Unified CLI + `ratatui` TUI with Omarchy theme sync, RAII terminal restoration, `SIGWINCH` resize handling, off-thread IPC/clipboard workers, and Waybar/Hyprland integration.

---

## 2. Architecture Matrix

| Area | Summary | Key Files |
|---|---|---|
| **Daemon & IPC** | `Type=notify`, `UmaskGuard` socket bind, `SO_PEERCRED` auth, bounded clients/probes, `SIGHUP` reload | `crates/vortex-core/src/ipc.rs`, `crates/vortexd/src/main.rs`, `packaging/vortexd.service` |
| **Dual-Core Backends** | `SingBoxBackend`, `ThroneBridgeBackend`, `XrayBackend` (bridge + standalone TUN) | `crates/vortex-core/src/backend.rs`, `crates/vortex-core/src/backends/singbox.rs`, `crates/vortex-core/src/xray/` |
| **Parsers & Subs** | VLESS, VMess, Trojan, SS, Hysteria2, TUIC, AnyTLS, raw Xray/sing-box JSON, Clash YAML, subscriptions, optional QR | `crates/vortex-core/src/parser.rs`, `crates/vortex-core/src/storage.rs` |
| **Routing & Shield** | Split-horizon DoH/FakeIP DNS, `rules.toml` engine, atomic `nft -f -` `table inet vortex` kill-switch | `crates/vortex-core/src/routing.rs`, `crates/vortex-core/src/shield.rs`, `crates/vortex-core/src/leak.rs` |
| **Crypto & Security** | `age::x25519` + legacy `scrypt` read, `ZeroizeOnDrop`, `validate_safe_id`, redacted IPC/CLI JSON | `crates/vortex-core/src/crypto.rs`, `crates/vortex-core/src/model.rs` |
| **CLI & TUI** | Full CLI subcommands, shell completions, responsive Unicode-width `ratatui` TUI, Command Palette (`:`) | `crates/vortex/src/cli/`, `crates/vortex/src/ui/`, `crates/vortex/src/keymap.rs` |
| **Packaging & CI** | Non-root `install.sh`, `vortexd.service`, Hyprland/Waybar configs, GitHub Actions CI (`fmt`, `clippy`, `test`, `deny`, `audit`) | `install.sh`, `packaging/`, `.github/workflows/ci.yml` |

---

## 3. Verification Criteria
- `cargo fmt --all -- --check` passes cleanly.
- `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --workspace --all-targets` passes all unit & integration tests (including live `sing-box check`).
- `cargo build --release --workspace` produces lean `vortex` and `vortexd` release binaries.
