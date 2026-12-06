# Vortex Backend Architecture: `sing-box` + `Xray-core` (v2ray)

**Document Version:** 2.0.0  
**Date:** December 2026  
**Status:** Implemented in Vortex `0.4.0`

---

## 1. Architectural Decision

In `0.4.0`, Vortex removed all legacy non-v2ray/sing-box drivers (`wireguard`, `amnezia`, `openvpn`, standalone `hysteria`, and OpenVPN auth vaults) and standardized exclusively on a **Throne-style dual-core bridge** pairing **`sing-box`** and **`Xray-core`**.

This cut the codebase, dependency graph, and security surface while preserving 100% of modern anti-censorship proxy capabilities.

---

## 2. Responsibility Split

| Capability | `sing-box` (`SingBoxBackend`) | `Xray-core` (`XrayBackend`) | Combined (`ThroneBridgeBackend`) |
| :--- | :---: | :---: | :---: |
| **Linux TUN (`vx0`) + Split-Horizon DNS + FakeIP** | **Primary** | Fallback (`protocol: "tun"`) | `sing-box` owns `vx0` & DNS |
| **Clash API (`:9090`) Flows & Connection Kill** | **Primary** | — | `sing-box` exposes `:9090` |
| **Hysteria 2 / TUIC v5 / AnyTLS** | **Native** | — | Handled directly by `SingBoxBackend` |
| **VLESS Reality (`mldsa65`), Vision, XHTTP, XDrive** | Partial | **Full Native** | `sing-box` -> local Xray SOCKS5 bridge |
| **Post-Quantum `mlkem768x25519plus` & ECH** | — | **Full Native** | `sing-box` -> local Xray SOCKS5 bridge |
| **TLS ClientHello Fragmentation & `dialerProxy`** | — | **Full Native** | `sing-box` -> local Xray SOCKS5 bridge |
| **Raw Xray JSON (`CustomConfig` / `CustomOutbound`)** | — | **Lossless** | `sing-box` -> local Xray SOCKS5 bridge |
| **Standard VMess / Trojan / Shadowsocks / VLESS** | **Native** | **Native** | `SingBoxBackend` by default, bridged when Xray-only features are present |

---

## 3. Loop Prevention & Teardown Guarantees

1. **Outbound Host Exclusion**: Before starting a bridged tunnel, `extract_xray_outbound_hosts()` collects every remote proxy server host (including multi-hop chains) and passes them to `sing-box` as `route_exclude_address` alongside Xray's physical egress `sockopt.interface`.
2. **Zombie-Free Supervision**: Both `sing-box` and bridged `xray` child PIDs are tracked in `Session` and gracefully terminated (`SIGTERM` -> bounded wait -> `SIGKILL` -> `waitpid`) without global `waitpid(-1)` interference.
3. **Schema Compliance**: Generated `sing-box` JSON is continuously verified against live `sing-box check` (1.14+) across standard, `direct_domestic`, `fake_dns`, Clash YAML TUIC, and bridged Xray configurations.
