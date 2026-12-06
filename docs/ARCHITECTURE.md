# Vortex Architecture & System Design

Vortex is a lightweight VPN and proxy manager engineered for Linux systems (Arch Linux / Omarchy), written in Rust (`tokio`, `ratatui`) and built exclusively on **sing-box** and **Xray-core (v2ray)**.

---

## 1. High-Level Workspace Architecture

The repository is organized as a Cargo workspace with three crates:

```mermaid
graph TD
    User([User / Shell / Waybar]) --> Client["vortex CLI & TUI (ratatui)"]

    subgraph "Unprivileged Client Domain"
        Client
    end

    subgraph "Authenticated IPC"
        UDS["$XDG_RUNTIME_DIR/vortex.sock or /run/vortex/vortex.sock<br/>Length-Prefixed JSON + SO_PEERCRED Auth"]
    end

    Client <-->|UDS Requests / Event Stream| UDS

    subgraph "Daemon (vortexd · Type=notify)"
        UDS <--> IPC["IPC Server & Bounded Dispatcher"]
        IPC --> CoreMgr["Backend Resolver & Core Lifecycle"]
        IPC --> NetMgr["Routing & Split-Horizon DNS"]
        IPC --> ShieldMgr["nftables Kill-Switch Engine"]
        IPC --> ProbeMgr["Parallel Health Probe & Failover"]
    end

    subgraph "Dual-Core Proxy Stack"
        CoreMgr --> Bridge["ThroneBridgeBackend (sing-box Master -> Xray SOCKS5 Bridge)"]
        CoreMgr --> SingBox["SingBoxBackend (Hysteria2 / TUIC / AnyTLS / Native Proxy)"]
        CoreMgr --> Xray["XrayBackend (Standalone TUN Fallback / XHTTP / XDrive / PQ / Raw JSON)"]

        Bridge --> TUN["TUN Device (vx0) + Clash API (:9090) + Mixed Proxy (:1080)"]
        SingBox --> TUN
        Xray --> TUN
        ShieldMgr --> NFT["nftables (table inet vortex)"]
    end

    subgraph "Shared Library (vortex-core)"
        CoreTypes["Data Models (Profile w/ ZeroizeOnDrop, CoreEngine, RulesConfig)"]
        Parsers["Unified Parsers (Share URIs, Xray/sing-box JSON, Clash YAML)"]
        CryptoStorage["Encrypted Storage (age X25519 + legacy scrypt migration)"]
    end

    Client -.-> CoreTypes
    vortexd -.-> CoreTypes
```

---

## 2. Workspace Crates

### `vortex-core`
- **Purpose**: Shared library containing domain models, protocol parsers, encryption, `sing-box` + `Xray-core` backends, routing, leak detection, probing, and IPC framing.
- **Optional Feature (`qr`)**: QR code encoding/decoding (`qrcode`, `image`, `rqrr`) is opt-in and enabled only by `vortex`, keeping `vortexd` lean.
- **Key Modules**:
  - `model`: Strongly-typed `Profile` (with `ZeroizeOnDrop`), `Kind` (`Vless`, `Vmess`, `Trojan`, `Ss`, `Hy2`, `Tuic`, `AnyTls`, `Xray`), `CoreEngine` (`Auto`, `SingBox`, `Xray`), `OperationalMode` (`Tunnel`, `Proxy`), `Transport`, `Security`, and secret redaction.
  - `error`: Typed `VortexError` hierarchy via `thiserror`.
  - `ipc`: Length-prefixed JSON protocol (`IpcRequest`, `IpcResponse`, `DaemonEvent`) with strict frame limits.
  - `backend` & `backends/singbox.rs`: `Backend` trait, `SingBoxBackend`, and `ThroneBridgeBackend` generating sing-box 1.14 compliant TUN, split-horizon DNS, FakeIP, Clash API, and route-exclusion configs.
  - `xray/`: `XrayBackend` (local SOCKS5 bridge sidecar & standalone TUN fallback), lossless Xray JSON generator, and SHA-256/512 `.dgst`-verified GitHub release installer (`vortex xray`).
  - `core_mgr`: Managed `sing-box` binary downloads and `.srs` geo-ruleset caching.
  - `parser` & `routing`: Lossless parsers for share links, raw Xray/sing-box JSON, and Clash/Mihomo YAML; `RulesConfig` (`rules.toml`) with domain/CIDR/GeoIP/process rules and route explanation.
  - `tunnel`: Orchestration, Clash API & `ss` flow inspection, sysfs telemetry, and zombie-free process teardown.
  - `shield`: Atomic `nftables` kill-switch (`table inet vortex`) applied via stdin (`nft -f -`).
  - `crypto` & `storage` & `store`: `age` X25519 identity encryption (`0600`, exclusive file locks, atomic writes) with legacy scrypt auto-decryption.

### `vortexd`
- **Purpose**: `Type=notify` background daemon managing tunnel lifecycles, firewall rules, serialized mutations (`op_lock`), parallel health probing, auto-failover, and traffic history.
- **Security**: Atomic socket binding with `UmaskGuard`, hijack refusal on live sockets, `SO_PEERCRED` UID/group verification, bounded concurrent client & probe semaphores, redacted `DaemonStatus` broadcasts, and zero daemon-side local file reads on `AddProfile`.

### `vortex` (CLI & Interactive TUI)
- **Purpose**: Unified CLI and `ratatui` TUI cockpit with live Omarchy theme palette syncing, RAII terminal restoration, `SIGWINCH` resize handling, off-thread IPC/clipboard workers, and auto-reconnecting daemon event stream.

---

## 3. Tunneling & Bridge Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant CLI as vortex CLI / TUI
    participant Daemon as vortexd
    participant SingBox as SingBoxBackend (Master Router)
    participant Xray as XrayBackend (SOCKS5 Bridge)
    participant Kernel as Linux Kernel (vx0 / nftables)

    User->>CLI: vortex up <profile>
    CLI->>Daemon: IpcRequest::Connect { profile_id }
    Daemon->>Xray: start_bridge(profile, sockopt.interface)
    Xray-->>Daemon: 127.0.0.1:<socks_port> ready
    Daemon->>SingBox: start_bridged(profile, socks_port, exclude_cidrs)
    SingBox->>Kernel: Create vx0 TUN + split-horizon DNS + Clash API :9090
    Daemon->>Kernel: Atomic nftables table inet vortex (if shield armed)
    Daemon-->>CLI: IpcResponse::Status(Connected [redacted])

    Note over User,Kernel: Traffic -> vx0 -> sing-box Rules -> Xray Bridge -> Remote Server

    User->>CLI: vortex down
    CLI->>Daemon: IpcRequest::Disconnect
    Daemon->>SingBox: stop(session) [terminates & reaps sing-box + xray PIDs]
    Daemon->>Kernel: Disarm kill-switch, revert resolvectl vx0, delete vx0
    Daemon-->>CLI: IpcResponse::Status(Disconnected)
```

---

## 4. Teardown Safety & Crash Recovery

1. **Idempotent Startup Cleanup**: `vortexd` clears orphaned `table inet vortex` rules and stale TUN devices on startup and graceful shutdown.
2. **Graceful Signals**: `SIGINT` and `SIGTERM` trigger coordinated `watch::channel` shutdown (`STOPPING=1`), tearing down active sessions and removing the socket cleanly; `SIGHUP` reloads `rules.toml` and reconnects the active session with updated routing.
3. **Panic Safety**: Custom panic hooks in `vortexd` and `vortex` disarm temporary firewall rules and restore terminal state before unwinding.
