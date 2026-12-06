# Vortex Protocol Specification & Dual-Core Architecture

Vortex focuses exclusively on modern proxy and anti-censorship protocols powered by **sing-box** and **Xray-core (v2ray)**.

---

## 1. Protocol Backend Matrix

| Protocol | Backend Driver | Transports & Features | Binary / Core Management | Traffic Accounting |
|---|---|---|---|---|
| **VLESS** | `ThroneBridgeBackend` (or `XrayBackend` standalone TUN) | TCP, REALITY (`mldsa65`), XTLS-Vision, WS, HTTPUpgrade, gRPC, XHTTP, XDrive, PQ (`mlkem768x25519plus`), ECH, TLS `fragment`, `dialerProxy` | `sing-box` (TUN master) + managed `xray` (`~/.local/share/vortex/xray`) | Clash API (`:9090`) & sysfs `vx0` |
| **VMess** | `SingBoxBackend` / `ThroneBridgeBackend` | TCP, WS, HTTPUpgrade, gRPC, H2, AEAD, TLS, TLS `fragment` | `sing-box` + optional `xray` bridge | Clash API / sysfs |
| **Trojan** | `SingBoxBackend` / `ThroneBridgeBackend` | TCP, WS, HTTPUpgrade, gRPC, TLS, REALITY, TLS `fragment` | `sing-box` + optional `xray` bridge | Clash API / sysfs |
| **Shadowsocks** | `SingBoxBackend` / `ThroneBridgeBackend` | AEAD, SIP002 (percent-encoded credentials), Shadowsocks 2022, UDP relay | `sing-box` + optional `xray` bridge | Clash API / sysfs |
| **Hysteria 2** | `SingBoxBackend` | QUIC, Salamander obfuscation, port hopping (`mport`) | `sing-box` native | Clash API / sysfs |
| **TUIC (v5)** | `SingBoxBackend` | QUIC, congestion control (`bbr`/`cubic`/`new_reno`), ALPN, UDP relay mode | `sing-box` native | Clash API / sysfs |
| **AnyTLS** | `SingBoxBackend` | TLS padding & multiplexing | `sing-box` native | Clash API / sysfs |
| **Custom Xray / sing-box JSON** | `ThroneBridgeBackend` / `SingBoxBackend` | Lossless preservation of `outbounds`, `routing`, `fragment`, `dialerProxy`, `balancers`, `observatory` | Bridged behind `sing-box` (`vortex-bridge-in` + `route_exclude_address`) or direct `sing-box` | Clash API / sysfs |

---

## 2. Share Link & Config Ingestion

`vortex-core::parser` parses share links, raw JSON, Clash/Mihomo YAML, and subscription bundles into typed `Profile` entries tagged with `CoreEngine` (`Auto`, `SingBox`, `Xray`) and `ProfilePayloadKind` (`Standard`, `CustomOutbound`, `CustomConfig`):

- **VLESS (`vless://`)**: Full REALITY (`pbk`, `sid`, `sni`, `fp`, `spx`, `pqv`), `flow=xtls-rprx-vision`, `type=xhttp|xdrive|ws|grpc|httpupgrade|h2|tcp`, post-quantum `encryption=mlkem768x25519plus.*`, `ech`, `fragment`, and IPv6 bracketed hosts.
- **VMess (`vmess://`)**: Base64 JSON payloads (`add`, `port`, `id`, `aid`, `net`, `tls`, `sni`, `host`, `path`, `fp`, `alpn`).
- **Trojan (`trojan://`)**: Password (including embedded colons), TLS/REALITY, WS/gRPC/HTTPUpgrade.
- **Shadowsocks (`ss://`)**: SIP002 & legacy Base64 forms with percent-decoded userinfo and plugin options.
- **Hysteria 2 (`hy2://`, `hysteria2://`)**: Password, `sni`, `obfs=salamander`, `obfs-password`, `insecure`, `mport` port-hopping ranges.
- **TUIC (`tuic://`)**: UUID, password, `congestion_control`, `alpn`, `sni`, `udp_relay_mode`.
- **AnyTLS (`anytls://`)**: Password, `sni`, `insecure`, `fp`, `alpn`.
- **Clash / Mihomo YAML**: Zero-dependency parser for `proxies:` blocks (VLESS, VMess, Trojan, SS, Hysteria2, TUIC) including quoted numeric secrets.
- **Raw Xray & sing-box JSON**: Full documents and outbound snippets preserved losslessly.

---

## 3. Subscriptions & QR Codes

- Remote HTTP/HTTPS subscription sync with `Subscription-Userinfo` quota tracking, duplicate-name indexing, and atomic refresh.
- Optional `qr` feature in `vortex` supports terminal QR rendering (`vortex qr`) and client-side QR image decoding (`rqrr` / clipboard scan).
