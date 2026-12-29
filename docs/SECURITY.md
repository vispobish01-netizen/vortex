# Vortex Security & Threat Model

Vortex is designed to operate safely in adversarial environments characterized by deep packet inspection (DPI), active probing, DNS poisoning, and hostile local networks.

---

## 1. Threat Model

1. **Network Adversary (ISP / State Firewall)**:
   - DPI targeting TLS handshakes, SNI, and traffic fingerprinting.
   - Active probing of proxy endpoints.
   - UDP/53 DNS hijacking, spoofing, and IPv6 leaks.
2. **Local Network Adversary (Public Wi-Fi / Untrusted LAN)**:
   - Gateway eavesdropping, DHCP/DNS manipulation, clear-net fallback on tunnel drop.
3. **Local Host Adversary (Other Local Users / Malicious Processes)**:
   - Reading stored VPN profiles containing UUIDs, passwords, or private keys.
   - Connecting to the daemon IPC socket or tricking the daemon into reading arbitrary local files.

---

## 2. Security Countermeasures

### 2.1 Encryption at Rest
- Profile payloads are encrypted on disk with `age::x25519` using a per-user X25519 identity key (`~/.config/vortex/.identity`, mode `0600`) created atomically under an exclusive file lock (`std::fs::File::lock`).
- Legacy `age::scrypt` profiles remain transparently readable for backward compatibility.
- Profile IDs and subscription IDs are strictly validated against path traversal (`validate_safe_id`) before constructing file paths.
- Runtime configs (`singbox.json`, `xray.json`) are written atomically with `0600` permissions inside `active_run_dir()` (`$XDG_RUNTIME_DIR/vortex` or `/run/vortex`) and deleted on teardown.

### 2.2 In-Memory Secret Zeroization & Redaction
- `Profile` implements `Drop` to zeroize `data`, `reality_public_key`, `reality_short_id`, `ech`, `post_quantum`, `pinned_peer_cert`, `obfs`, and `fragment` in memory via `zeroize::Zeroize`.
- `IpcRequest::GetProfiles`, `DaemonStatus` IPC broadcasts, `vortex list --json`, and log output redact secrets via `Profile::redacted()` and UTF-8-safe `redact_link()`. Local CLI/TUI copy, QR, and export actions read the single target profile from encrypted local storage.

### 2.3 Authenticated IPC & Privilege Separation
- `vortexd` binds its Unix domain socket atomically inside a `UmaskGuard` (`0o177` for user mode, `0o117` for group-shared root mode) and refuses to unlink a live socket owned by another running daemon.
- Every incoming IPC client connection is verified via `SO_PEERCRED`: only the daemon's own UID, `root`, or members of the `vortex` group (when running in system mode, resolved via reentrant `getgrnam_r`/`getpwuid_r`) are authorized.
- `vortexd` splits each accepted `UnixStream` into separate read and write halves with a dedicated event writer task so broadcast events never cancel `read_frame_async` mid-frame.
- The `vortexd` panic hook never shells out or disarms an active kill-switch; graceful shutdown preserves firewall rules when persistent shield preference is enabled.
- `vortexd` uses `store::import_str` for `AddProfile` and **never reads arbitrary local filesystem paths** requested by IPC clients; CLI/TUI resolve local files and QR images client-side.
- `vortex setup` grants minimal Linux capabilities (`cap_net_admin,cap_net_raw,cap_net_bind_service+ep`) directly to `sing-box` and `xray`, allowing passwordless TUN creation without running interactive TUI sessions as `root`.

### 2.4 Atomic `nftables` Kill-Switch (`table inet vortex`)
- Firewall rules are loaded atomically from stdin via `nft -f -` (no temp files or command-line argument races).
- Default `output` policy is `drop`, allowing only:
  1. Loopback (`oifname "lo"`),
  2. Active tunnel interface (`oifname "vx0"`),
  3. DHCP client traffic (`udp sport 68 udp dport 67`),
  4. Explicit IPv4 and/or IPv6 remote proxy endpoint address and port,
  5. Optional RFC1918 LAN subnets (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`) when `bypass_lan` is enabled.
- `input` chain blocks unsolicited external ingress while permitting `established,related`, loopback, tunnel traffic, and DHCP replies.

### 2.5 Anti-Leak Verification & Supply-Chain Integrity
- `vortex leaks` audits exit IP vs ISP baseline, system DNS resolvers (RFC1918-accurate check), IPv6 routing isolation, and STUN/WebRTC reflexive addresses (verifying STUN magic cookie and transaction ID).
- All `curl` invocations enforce `--proto =http,https --proto-redir =http,https` and bypass proxies for loopback addresses.
- `vortex xray install` / `update` verifies `.dgst` SHA-256/SHA-512 checksums before extracting, and refuses to install unverified binaries.
