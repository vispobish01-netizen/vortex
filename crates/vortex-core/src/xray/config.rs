use crate::error::{Result, ResultExt, VortexError};
use crate::model::{Kind, Profile, ProfilePayloadKind, Security, Transport};
use crate::routing::RulesConfig;
use crate::shield::{parse_endpoint, resolve_server_ips};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

pub const DEFAULT_XRAY_TUN_IFACE: &str = "vx0";
pub const DEFAULT_XRAY_PROXY_PORT: u16 = 1080;

/// Extracts all server host/IP strings embedded in an Xray JSON config or outbound.
pub fn extract_xray_outbound_hosts(val: &Value) -> Vec<String> {
    let mut hosts = Vec::new();
    let mut push_host = |addr: &str| {
        let trimmed = addr.trim();
        if !trimmed.is_empty() && !hosts.iter().any(|h| h == trimmed) {
            hosts.push(trimmed.to_string());
        }
    };

    let mut collect_ob = |ob: &Value| {
        let proto = ob
            .get("protocol")
            .and_then(|p| p.as_str())
            .unwrap_or_default();
        if matches!(proto, "freedom" | "blackhole" | "dns" | "loopback") {
            return;
        }
        if let Some(arr) = ob["settings"]["vnext"].as_array() {
            for v in arr {
                if let Some(addr) = v["address"].as_str() {
                    push_host(addr);
                }
            }
        }
        if let Some(arr) = ob["settings"]["servers"].as_array() {
            for s in arr {
                if let Some(addr) = s["address"].as_str() {
                    push_host(addr);
                }
            }
        }
        if let Some(addr) = ob["settings"]["address"].as_str() {
            push_host(addr);
        }
    };

    if let Some(arr) = val.get("outbounds").and_then(|o| o.as_array()) {
        for ob in arr {
            collect_ob(ob);
        }
    } else {
        collect_ob(val);
    }
    hosts
}

fn extract_primary_xray_outbound(val: &Value) -> Option<Value> {
    if let Some(arr) = val.get("outbounds").and_then(|a| a.as_array()) {
        let chosen = arr
            .iter()
            .find(|ob| {
                let proto = ob
                    .get("protocol")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                !proto.is_empty() && !matches!(proto, "freedom" | "blackhole" | "dns" | "loopback")
            })
            .or_else(|| arr.first())
            .cloned();
        return chosen;
    }
    if val.get("protocol").is_some() {
        return Some(val.clone());
    }
    None
}

fn decode_vmess_json(uri: &str) -> Option<Value> {
    let body = uri.trim().strip_prefix("vmess://")?;
    let body = body.split('#').next().unwrap_or(body).trim();
    if body.contains('@') {
        return None;
    }
    let decoded = crate::parser::decode_base64_flexible(body).ok()?;
    let val: Value = serde_json::from_slice(&decoded).ok()?;
    if val.is_object() { Some(val) } else { None }
}

fn vmess_str<'a>(val: Option<&'a Value>, key: &str) -> Option<&'a str> {
    val.and_then(|v| v.get(key))
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Generates valid Xray outbound settings for a Profile.
pub fn generate_xray_outbound(p: &Profile) -> Result<Value> {
    let trimmed_data = p.data.trim();
    // Preserve custom Xray outbound / config JSON losslessly when present
    if trimmed_data.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed_data)
        && let Some(mut ob) = extract_primary_xray_outbound(&val)
    {
        ob["tag"] = json!("proxy");
        return Ok(ob);
    }

    let (host, port_opt) = parse_endpoint(&p.server);
    let port = p.port.or(port_opt).unwrap_or(443);

    let vmess_json = if p.kind == Kind::Vmess {
        decode_vmess_json(&p.data)
    } else {
        None
    };

    // Stream settings (transport and security)
    let stream_settings = generate_stream_settings(p, vmess_json.as_ref())?;

    let outbound = match p.kind {
        Kind::Vless => {
            let uuid = extract_credential_from_uri(&p.data)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    VortexError::Config(format!("VLESS profile '{}' is missing UUID", p.name))
                })?;
            let encryption = extract_query_param(&p.data, "encryption")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    p.post_quantum
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| s.starts_with("mlkem768") || s.contains('.'))
                        .map(String::from)
                })
                .unwrap_or_else(|| "none".to_string());
            let allow_vision = matches!(p.transport, Transport::Tcp | Transport::Unknown)
                && matches!(
                    p.security,
                    Security::Tls | Security::Reality | Security::Unknown
                )
                && encryption == "none";
            let flow = if allow_vision {
                p.flow.clone().unwrap_or_else(|| {
                    if p.data.contains("xtls-rprx-vision") {
                        "xtls-rprx-vision".to_string()
                    } else {
                        String::new()
                    }
                })
            } else {
                String::new()
            };

            json!({
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [{
                            "id": uuid,
                            "encryption": encryption,
                            "flow": flow
                        }]
                    }]
                },
                "streamSettings": stream_settings
            })
        }
        Kind::Vmess => {
            let uuid = vmess_str(vmess_json.as_ref(), "id")
                .map(String::from)
                .or_else(|| extract_credential_from_uri(&p.data))
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    VortexError::Config(format!("VMess profile '{}' is missing UUID", p.name))
                })?;
            let alter_id = vmess_json
                .as_ref()
                .and_then(|v| v.get("aid"))
                .and_then(|a| {
                    a.as_u64()
                        .or_else(|| a.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                })
                .unwrap_or(0);
            let security = vmess_str(vmess_json.as_ref(), "scy").unwrap_or("auto");

            json!({
                "tag": "proxy",
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [{
                            "id": uuid,
                            "alterId": alter_id,
                            "security": security
                        }]
                    }]
                },
                "streamSettings": stream_settings
            })
        }
        Kind::Trojan => {
            let password = extract_full_userinfo_from_uri(&p.data)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    VortexError::Config(format!("Trojan profile '{}' is missing password", p.name))
                })?;
            json!({
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": host,
                        "port": port,
                        "password": password
                    }]
                },
                "streamSettings": stream_settings
            })
        }
        Kind::Ss => {
            let (method, password) = extract_shadowsocks_auth(&p.data).ok_or_else(|| {
                VortexError::Config(format!(
                    "Shadowsocks profile '{}' is missing method or password",
                    p.name
                ))
            })?;
            let mut srv = json!({
                "address": host,
                "port": port,
                "method": method,
                "password": password
            });
            if matches!(
                extract_query_param(&p.data, "uot").as_deref(),
                Some("1" | "true")
            ) {
                srv["uot"] = json!(true);
            }
            json!({
                "tag": "proxy",
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [srv]
                },
                "streamSettings": stream_settings
            })
        }
        Kind::Hy2 | Kind::Tuic | Kind::AnyTls => {
            return Err(VortexError::Config(format!(
                "{} is handled by sing-box, not Xray-core",
                p.kind.tag()
            )));
        }
        Kind::Socks | Kind::Http => {
            let proto = if p.kind == Kind::Socks {
                "socks"
            } else {
                "http"
            };
            let mut srv = json!({
                "address": host,
                "port": port,
            });
            if let Ok(u) = url::Url::parse(trimmed_data)
                && !u.username().is_empty()
            {
                let user = percent_encoding::percent_decode_str(u.username())
                    .decode_utf8_lossy()
                    .into_owned();
                let pass = u
                    .password()
                    .map(|pw| {
                        percent_encoding::percent_decode_str(pw)
                            .decode_utf8_lossy()
                            .into_owned()
                    })
                    .unwrap_or_default();
                srv["users"] = json!([{
                    "user": user,
                    "pass": pass,
                }]);
            }
            json!({
                "tag": "proxy",
                "protocol": proto,
                "settings": { "servers": [srv] },
                "streamSettings": stream_settings
            })
        }
        Kind::Xray => {
            if let Ok(mut val) = serde_json::from_str::<Value>(trimmed_data) {
                if val.get("tag").is_none() {
                    val["tag"] = json!("proxy");
                }
                val
            } else {
                return Err(VortexError::Config(
                    "Xray profile data must be valid JSON or standard proxy URI".to_string(),
                ));
            }
        }
    };

    let mut outbound = outbound;
    if p.transport == Transport::Xdrive {
        ensure_xdrive_mux(&mut outbound);
    }

    Ok(outbound)
}

/// Xray requires `mux.enabled = true` with non-negative concurrency and no
/// `xudpProxyUDP443: "skip"` whenever the `xdrive` transport is used.
fn ensure_xdrive_mux(outbound: &mut Value) {
    let Some(obj) = outbound.as_object_mut() else {
        return;
    };
    let mux = obj
        .entry("mux")
        .or_insert_with(|| json!({ "enabled": true, "concurrency": 8 }));
    let Some(m) = mux.as_object_mut() else {
        *mux = json!({ "enabled": true, "concurrency": 8 });
        return;
    };
    m.insert("enabled".into(), json!(true));
    if m.get("concurrency").and_then(Value::as_i64).unwrap_or(0) <= 0 {
        m.insert("concurrency".into(), json!(8));
    }
    if m.get("xudpConcurrency")
        .and_then(Value::as_i64)
        .is_some_and(|v| v < 0)
    {
        m.insert("xudpConcurrency".into(), json!(8));
    }
    if m.get("xudpProxyUDP443").and_then(Value::as_str) == Some("skip") {
        m.insert("xudpProxyUDP443".into(), json!("reject"));
    }
}

fn resolve_fragment_settings(p: &Profile) -> Option<Value> {
    let raw_frag = p
        .fragment
        .clone()
        .or_else(|| extract_query_param(&p.data, "fragment"))
        .or_else(|| extract_query_param(&p.data, "frag"));

    let rules_cfg = RulesConfig::load();
    let enabled = raw_frag.is_some() || rules_cfg.presets.tls_fragment || rules_cfg.presets.stealth;
    if !enabled {
        return None;
    }

    let mut packets = "tlshello".to_string();
    let mut length = rules_cfg.presets.fragment_length.clone();
    let mut interval = rules_cfg.presets.fragment_interval.clone();

    if let Some(frag_str) = raw_frag {
        let frag_str = frag_str.trim();
        if !frag_str.is_empty() && frag_str != "true" && frag_str != "1" {
            let parts: Vec<&str> = frag_str.split(',').map(str::trim).collect();
            let mut got_len = false;
            for part in parts {
                if part.eq_ignore_ascii_case("tlshello")
                    || part.eq_ignore_ascii_case("1-3")
                    || part.eq_ignore_ascii_case("all")
                {
                    packets = part.to_string();
                } else if part.contains('-') {
                    if got_len {
                        interval = part.to_string();
                    } else {
                        length = part.to_string();
                        got_len = true;
                    }
                }
            }
        }
    }

    Some(json!({
        "packets": packets,
        "length": length,
        "interval": interval
    }))
}

/// Builds the full Xray outbounds array, attaching a proper `fragment` freedom outbound
/// + `sockopt.dialerProxy = "fragment"` chain whenever TLS fragmentation is active.
fn build_xray_outbounds(p: &Profile, egress_iface: Option<&str>) -> Result<Vec<Value>> {
    let mut proxy_ob = generate_xray_outbound(p)?;
    let mut outbounds = Vec::new();

    let sec = proxy_ob
        .get("streamSettings")
        .and_then(|s| s.get("security"))
        .and_then(|s| s.as_str())
        .unwrap_or("none");

    let rules_cfg = RulesConfig::load();
    let use_noise = rules_cfg.presets.udp_noise || rules_cfg.presets.stealth;
    let mut frag_outbound = None;
    if (sec == "tls" || sec == "reality")
        && !has_dialer_proxy(&proxy_ob)
        && let Some(frag) = resolve_fragment_settings(p)
    {
        if let Some(ob_obj) = proxy_ob.as_object_mut() {
            let stream = ob_obj
                .entry("streamSettings")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Some(stream_obj) = stream.as_object_mut() {
                let sockopt = stream_obj
                    .entry("sockopt")
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
                if let Some(so) = sockopt.as_object_mut() {
                    so.insert("dialerProxy".to_string(), json!("fragment"));
                    so.entry("tcpKeepAliveInterval")
                        .or_insert_with(|| json!(15));
                    so.entry("tcpNoDelay").or_insert_with(|| json!(true));
                }
            }
        }
        let mut settings = json!({
            "domainStrategy": "UseIP",
            "fragment": frag
        });
        if use_noise {
            settings["noises"] = json!([{
                "type": "rand",
                "packet": "10-30",
                "delay": "10-16"
            }]);
        }
        frag_outbound = Some(json!({
            "tag": "fragment",
            "protocol": "freedom",
            "settings": settings,
            "streamSettings": {
                "sockopt": {
                    "tcpKeepAliveInterval": 15,
                    "tcpNoDelay": true
                }
            }
        }));
    }

    outbounds.push(proxy_ob);
    if let Some(frag_ob) = frag_outbound {
        outbounds.push(frag_ob);
    }
    outbounds.push(json!({
        "tag": "direct",
        "protocol": "freedom",
        "settings": {
            "domainStrategy": "UseIP"
        }
    }));
    outbounds.push(json!({
        "tag": "block",
        "protocol": "blackhole"
    }));

    apply_sockopt_interface(&mut outbounds, egress_iface);
    Ok(outbounds)
}

/// Generates Xray streamSettings (network, security, TLS/REALITY settings).
fn generate_stream_settings(p: &Profile, vmess_json: Option<&Value>) -> Result<Value> {
    let mut stream = json!({});

    // Network / Transport
    let network = match p.transport {
        Transport::Xhttp => "xhttp",
        Transport::Xdrive => "xdrive",
        Transport::Ws => "ws",
        Transport::Grpc => "grpc",
        Transport::H2 => "h2",
        Transport::HttpUpgrade => "httpupgrade",
        Transport::Tcp | Transport::Unknown => match vmess_str(vmess_json, "net") {
            Some("ws") => "ws",
            Some("grpc") => "grpc",
            Some("h2") => "h2",
            Some("httpupgrade") => "httpupgrade",
            Some("xhttp" | "splithttp") => "xhttp",
            Some("quic") => "quic",
            _ => "tcp",
        },
        Transport::Quic | Transport::Udp => "quic",
    };
    stream["network"] = json!(network);

    let get_path = || {
        extract_query_param(&p.data, "path")
            .or_else(|| vmess_str(vmess_json, "path").map(String::from))
            .unwrap_or_else(|| "/".to_string())
    };
    let get_host = || {
        extract_query_param(&p.data, "host")
            .or_else(|| vmess_str(vmess_json, "host").map(String::from))
            .or_else(|| p.sni.clone())
    };

    // Transport specific settings
    match network {
        "xhttp" => {
            let mode = extract_query_param(&p.data, "mode").unwrap_or_else(|| "auto".to_string());
            let mut xhttp_settings = json!({
                "mode": mode,
                "path": get_path(),
            });
            if let Some(host) = get_host() {
                xhttp_settings["host"] = json!(host);
            }
            let mut extra_obj = extract_query_param(&p.data, "extra")
                .and_then(|extra| serde_json::from_str::<Value>(&extra).ok())
                .unwrap_or_else(|| json!({}));
            if let Some(map) = extra_obj.as_object_mut() {
                for key in [
                    "scMaxEachPostBytes",
                    "scMinPostsIntervalMs",
                    "xPaddingBytes",
                    "noGRPCHeader",
                ] {
                    if let Some(raw) = extract_query_param(&p.data, key) {
                        if key == "noGRPCHeader" {
                            map.entry(key).or_insert_with(|| {
                                json!(raw == "1" || raw.eq_ignore_ascii_case("true"))
                            });
                        } else {
                            map.entry(key).or_insert_with(|| json!(raw));
                        }
                    }
                }
            }
            if extra_obj.as_object().is_some_and(|m| !m.is_empty()) {
                xhttp_settings["extra"] = extra_obj;
            }
            stream["xhttpSettings"] = xhttp_settings;
        }
        "xdrive" => {
            if let Some(extra) = extract_query_param(&p.data, "extra")
                && let Ok(extra_val) = serde_json::from_str::<Value>(&extra)
            {
                stream["xdriveSettings"] = extra_val;
            }
        }
        "httpupgrade" => {
            let mut hu = json!({ "path": get_path() });
            if let Some(h) = get_host() {
                hu["host"] = json!(h);
            }
            stream["httpupgradeSettings"] = hu;
        }
        "ws" => {
            let mut ws_settings = json!({ "path": get_path() });
            if let Some(h) = get_host() {
                ws_settings["headers"] = json!({ "Host": h });
            }
            stream["wsSettings"] = ws_settings;
        }
        "grpc" => {
            let service_name = extract_query_param(&p.data, "serviceName")
                .or_else(|| extract_query_param(&p.data, "path"))
                .or_else(|| vmess_str(vmess_json, "path").map(String::from))
                .unwrap_or_default();
            stream["grpcSettings"] = json!({
                "serviceName": service_name,
                "multiMode": false
            });
        }
        "h2" => {
            let host = get_host();
            stream["httpSettings"] = json!({
                "path": get_path(),
                "host": host.map(|h| vec![h]).unwrap_or_default()
            });
        }
        _ => {}
    }

    // Security Settings
    let security = match p.security {
        Security::Reality => "reality",
        Security::Tls => "tls",
        Security::None => "none",
        Security::Unknown => {
            if p.data.contains("security=reality") {
                "reality"
            } else if p.data.contains("security=tls")
                || p.data.contains("tls=1")
                || vmess_str(vmess_json, "tls")
                    .is_some_and(|t| t.eq_ignore_ascii_case("tls") || t == "1")
            {
                "tls"
            } else {
                "none"
            }
        }
    };
    stream["security"] = json!(security);

    if security == "reality" {
        let (host, _) = parse_endpoint(&p.server);
        let sni = p
            .sni
            .clone()
            .or_else(|| extract_query_param(&p.data, "sni"))
            .unwrap_or(host);
        let pbk = p
            .reality_public_key
            .clone()
            .or_else(|| extract_query_param(&p.data, "pbk"))
            .or_else(|| extract_query_param(&p.data, "password"))
            .unwrap_or_default();
        let sid = p
            .reality_short_id
            .clone()
            .or_else(|| extract_query_param(&p.data, "sid"))
            .unwrap_or_default();
        let fp = p
            .fingerprint
            .clone()
            .or_else(|| extract_query_param(&p.data, "fp"))
            .unwrap_or_else(|| "chrome".to_string());
        let spx = p
            .reality_spider_x
            .clone()
            .or_else(|| extract_query_param(&p.data, "spx"))
            .unwrap_or_default();

        let mut reality_settings = json!({
            "serverName": sni,
            "fingerprint": fp,
            "show": false,
            "publicKey": pbk,
            "shortId": sid
        });
        if !spx.is_empty() {
            reality_settings["spiderX"] = json!(spx);
        }
        if let Some(pqv) = extract_query_param(&p.data, "pqv")
            && !pqv.trim().is_empty()
        {
            reality_settings["mldsa65Verify"] = json!(pqv);
        }
        stream["realitySettings"] = reality_settings;
    } else if security == "tls" {
        let (host, _) = parse_endpoint(&p.server);
        let sni = p
            .sni
            .clone()
            .or_else(|| extract_query_param(&p.data, "sni"))
            .or_else(|| vmess_str(vmess_json, "sni").map(String::from))
            .or_else(|| vmess_str(vmess_json, "host").map(String::from))
            .unwrap_or(host);
        let fp = p
            .fingerprint
            .clone()
            .or_else(|| extract_query_param(&p.data, "fp"))
            .or_else(|| vmess_str(vmess_json, "fp").map(String::from))
            .unwrap_or_else(|| "chrome".to_string());

        let mut alpn: Vec<String> = Vec::new();
        if let Some(a) = &p.alpn {
            alpn.extend(
                a.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            );
        } else if let Some(a) = extract_query_param(&p.data, "alpn")
            .or_else(|| vmess_str(vmess_json, "alpn").map(String::from))
        {
            alpn.extend(
                a.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            );
        }
        if alpn.is_empty() {
            alpn.push("h2".to_string());
            alpn.push("http/1.1".to_string());
        }

        let mut tls_settings = json!({
            "serverName": sni,
            "alpn": alpn,
            "fingerprint": fp
        });

        // AllowInsecure when explicitly requested in URI/VMess JSON
        let insecure = matches!(
            extract_query_param(&p.data, "allowInsecure")
                .or_else(|| extract_query_param(&p.data, "insecure"))
                .as_deref(),
            Some("1" | "true" | "TRUE")
        ) || vmess_json
            .as_ref()
            .and_then(|v| v.get("allowInsecure").or_else(|| v.get("skip-cert-verify")))
            .and_then(|x| {
                x.as_bool()
                    .or_else(|| x.as_u64().map(|n| n != 0))
                    .or_else(|| {
                        x.as_str()
                            .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                    })
            })
            .unwrap_or(false);
        if insecure {
            tls_settings["allowInsecure"] = json!(true);
        }

        // ECH support (Xray-core field name is `echConfigList`)
        if let Some(ech) = p
            .ech
            .clone()
            .or_else(|| extract_query_param(&p.data, "ech"))
            .filter(|s| !s.trim().is_empty())
        {
            tls_settings["echConfigList"] = json!(ech);
        }

        // Certificate Pinning (Xray-core field name is `pinnedPeerCertSha256`)
        if let Some(pin) = p
            .pinned_peer_cert
            .clone()
            .or_else(|| extract_query_param(&p.data, "pinnedPeerCertSha256"))
            .or_else(|| extract_query_param(&p.data, "pinnedPeerCertificateChainSha256"))
            .filter(|s| !s.trim().is_empty())
        {
            tls_settings["pinnedPeerCertSha256"] = json!(pin);
        }

        // Only pass explicit TLS cipher suite specifications (never VLESS ML-KEM tokens)
        if let Some(cs) = p
            .post_quantum
            .as_deref()
            .map(str::trim)
            .filter(|s| s.starts_with("TLS_"))
        {
            tls_settings["cipherSuites"] = json!(cs);
        }

        stream["tlsSettings"] = tls_settings;
    }

    Ok(stream)
}

fn resolve_profile_server_ip_strings(profile: &Profile) -> Vec<String> {
    fn push_host_ips(host: &str, port: u16, ips_out: &mut Vec<String>) {
        let trimmed = host.trim();
        if trimmed.is_empty() || trimmed == "custom" {
            return;
        }
        for ip in resolve_server_ips(trimmed, port) {
            let s = ip.to_string();
            if !ips_out.contains(&s) {
                ips_out.push(s);
            }
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            let s = ip.to_string();
            if !ips_out.contains(&s) {
                ips_out.push(s);
            }
        }
    }

    let mut ips_out = Vec::new();
    let (host, port_opt) = parse_endpoint(&profile.server);
    let port = profile.port.or(port_opt).unwrap_or(443);
    push_host_ips(&host, port, &mut ips_out);

    if profile.data.trim().starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(profile.data.trim())
    {
        for h in extract_xray_outbound_hosts(&val) {
            push_host_ips(&h, port, &mut ips_out);
        }
    }

    ips_out
}

fn build_xray_log_config(log_path: Option<&Path>) -> Value {
    let log_level = "warning";
    if let Some(lp) = log_path {
        json!({
            "access": "",
            "error": lp.to_string_lossy(),
            "loglevel": log_level
        })
    } else {
        json!({
            "loglevel": log_level
        })
    }
}

fn has_dialer_proxy(ob: &Value) -> bool {
    ob.get("streamSettings")
        .and_then(|s| s.get("sockopt"))
        .and_then(|so| so.get("dialerProxy"))
        .and_then(|dp| dp.as_str())
        .is_some_and(|s| !s.trim().is_empty())
}

fn apply_sockopt_interface(outbounds: &mut [Value], egress_iface: Option<&str>) {
    let Some(iface) = egress_iface.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    for ob in outbounds {
        let proto = ob
            .get("protocol")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if matches!(proto, "blackhole" | "dns" | "api" | "loopback") || has_dialer_proxy(ob) {
            continue;
        }
        let Some(ob_obj) = ob.as_object_mut() else {
            continue;
        };
        let stream = ob_obj
            .entry("streamSettings")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if !stream.is_object() {
            *stream = Value::Object(serde_json::Map::new());
        }
        let Some(stream_map) = stream.as_object_mut() else {
            continue;
        };
        let sockopt = stream_map
            .entry("sockopt")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if !sockopt.is_object() {
            *sockopt = Value::Object(serde_json::Map::new());
        }
        let Some(sockopt_map) = sockopt.as_object_mut() else {
            continue;
        };
        if !sockopt_map.contains_key("interface") {
            sockopt_map.insert("interface".to_string(), json!(iface));
        }
    }
}

fn patch_custom_xray_config(
    mut cfg: Value,
    inbounds: Vec<Value>,
    log_path: Option<&Path>,
    egress_iface: Option<&str>,
) -> Result<Value> {
    let obj = cfg.as_object_mut().ok_or_else(|| {
        VortexError::Config("Custom Xray configuration must be a JSON object".into())
    })?;

    // Preserve existing log fields while directing errors to Vortex log_path if provided
    let log_val = obj
        .entry("log")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !log_val.is_object() {
        *log_val = build_xray_log_config(log_path);
    } else if let Some(log_obj) = log_val.as_object_mut() {
        log_obj
            .entry("loglevel")
            .or_insert_with(|| json!("warning"));
        if let Some(lp) = log_path {
            log_obj.insert("error".to_string(), json!(lp.to_string_lossy()));
        }
    }

    obj.entry("stats").or_insert_with(|| json!({}));

    let api_val = obj
        .entry("api")
        .or_insert_with(|| json!({"tag": "api", "services": ["StatsService"]}));
    let api_tag = api_val
        .get("tag")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("api")
        .to_string();
    if let Some(api_obj) = api_val.as_object_mut() {
        api_obj.entry("tag").or_insert_with(|| json!(api_tag));
        let services = api_obj
            .entry("services")
            .or_insert_with(|| json!(["StatsService"]));
        if let Some(arr) = services.as_array_mut()
            && !arr.iter().any(|s| s.as_str() == Some("StatsService"))
        {
            arr.push(json!("StatsService"));
        }
    }

    let policy_val = obj
        .entry("policy")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if let Some(policy_obj) = policy_val.as_object_mut() {
        let sys = policy_obj
            .entry("system")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(sys_obj) = sys.as_object_mut() {
            for flag in [
                "statsInboundUplink",
                "statsInboundDownlink",
                "statsOutboundUplink",
                "statsOutboundDownlink",
            ] {
                sys_obj.entry(flag).or_insert_with(|| json!(true));
            }
        }
    }

    let old_inbound_tags: Vec<String> = obj
        .get("inbounds")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|i| i.get("tag").and_then(Value::as_str))
                .filter(|t| !t.is_empty() && *t != "api-in")
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let new_proxy_tags: Vec<String> = inbounds
        .iter()
        .filter_map(|i| i.get("tag").and_then(Value::as_str))
        .filter(|t| !t.is_empty() && *t != "api-in")
        .map(String::from)
        .collect();
    let has_tun_in = inbounds
        .iter()
        .any(|i| i.get("tag").and_then(Value::as_str) == Some("tun-in"));

    obj.insert("inbounds".to_string(), Value::Array(inbounds));

    let mut direct_tag: Option<String> = None;
    let mut server_ips = Vec::new();
    if let Some(outbounds) = obj.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
        apply_sockopt_interface(outbounds, egress_iface);
        direct_tag = outbounds
            .iter()
            .find(|o| matches!(o["protocol"].as_str(), Some("freedom" | "direct")))
            .and_then(|o| o.get("tag").and_then(Value::as_str))
            .map(String::from);
        if has_tun_in {
            for ob in outbounds.iter() {
                for h in extract_xray_outbound_hosts(ob) {
                    for ip in resolve_server_ips(&h, 443) {
                        let s = ip.to_string();
                        if !server_ips.contains(&s) {
                            server_ips.push(s);
                        }
                    }
                }
            }
        }
    }

    let routing = obj
        .entry("routing")
        .or_insert_with(|| json!({"domainStrategy": "AsIs", "rules": []}));
    if let Some(routing_obj) = routing.as_object_mut() {
        routing_obj
            .entry("domainStrategy")
            .or_insert_with(|| json!("AsIs"));
        let rules = routing_obj.entry("rules").or_insert_with(|| json!([]));
        if let Some(arr) = rules.as_array_mut() {
            // Rewrite stale user inboundTag references so custom rules keep matching Vortex inbounds.
            if !old_inbound_tags.is_empty() && !new_proxy_tags.is_empty() {
                for rule in arr.iter_mut() {
                    if let Some(tags) = rule.get_mut("inboundTag").and_then(Value::as_array_mut) {
                        let references_old = tags.iter().any(|t| {
                            t.as_str()
                                .is_some_and(|s| old_inbound_tags.iter().any(|o| o == s))
                        });
                        if references_old {
                            let mut rewritten: Vec<Value> = tags
                                .iter()
                                .filter(|t| {
                                    t.as_str()
                                        .is_none_or(|s| !old_inbound_tags.iter().any(|o| o == s))
                                })
                                .cloned()
                                .collect();
                            for nt in &new_proxy_tags {
                                if !rewritten.iter().any(|v| v.as_str() == Some(nt.as_str())) {
                                    rewritten.push(json!(nt));
                                }
                            }
                            *tags = rewritten;
                        }
                    }
                }
            }
            if has_tun_in
                && !server_ips.is_empty()
                && let Some(dtag) = direct_tag
            {
                arr.insert(
                    0,
                    json!({
                        "type": "field",
                        "ip": server_ips,
                        "outboundTag": dtag
                    }),
                );
            }
            let has_api_in = arr.iter().any(|r| {
                r.get("inboundTag")
                    .and_then(|v| v.as_array())
                    .is_some_and(|tags| tags.iter().any(|t| t.as_str() == Some("api-in")))
            });
            if !has_api_in {
                arr.insert(
                    0,
                    json!({
                        "type": "field",
                        "inboundTag": ["api-in"],
                        "outboundTag": api_tag
                    }),
                );
            }
        }
    }

    Ok(cfg)
}

fn build_xray_routing_rules(
    server_ip_strings: &[String],
    include_user_rules: bool,
    rules_cfg: &RulesConfig,
) -> Vec<Value> {
    let mut routing_rules = Vec::new();
    let has_geo_assets = crate::xray::install::geo_assets_dir().is_some();

    // 1. API traffic rule
    routing_rules.push(json!({
        "type": "field",
        "inboundTag": ["api-in"],
        "outboundTag": "api"
    }));

    // 2. Prevent routing loops: exempt remote VPN server endpoint
    if !server_ip_strings.is_empty() {
        routing_rules.push(json!({
            "type": "field",
            "ip": server_ip_strings,
            "outboundTag": "direct"
        }));
    }

    if !include_user_rules {
        // Bridge / ephemeral mode: sing-box already applied all routing rules.
        // Always forward inbound bridge/ephemeral traffic to the proxy outbound.
        routing_rules.push(json!({
            "type": "field",
            "network": "tcp,udp",
            "outboundTag": "proxy"
        }));
        return routing_rules;
    }

    // 3. LAN bypass
    if rules_cfg.presets.bypass_lan {
        let lan_ips = if has_geo_assets {
            vec!["geoip:private"]
        } else {
            vec![
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "fc00::/7",
                "::1/128",
            ]
        };
        routing_rules.push(json!({
            "type": "field",
            "ip": lan_ips,
            "outboundTag": "direct"
        }));
    }

    // 4. Block ads preset
    if rules_cfg.presets.block_ads && has_geo_assets {
        routing_rules.push(json!({
            "type": "field",
            "domain": ["geosite:category-ads-all"],
            "outboundTag": "block"
        }));
    }

    // 5. Direct domestic preset
    if rules_cfg.presets.direct_domestic && has_geo_assets {
        routing_rules.push(json!({
            "type": "field",
            "domain": ["geosite:ir"],
            "outboundTag": "direct"
        }));
        routing_rules.push(json!({
            "type": "field",
            "ip": ["geoip:cn", "geoip:ir"],
            "outboundTag": "direct"
        }));
    }

    // 6. Custom User Rules from RulesConfig
    for r in &rules_cfg.custom_rules {
        if !r.enabled {
            continue;
        }
        let tag = match r.action {
            crate::routing::RuleAction::Direct => "direct",
            crate::routing::RuleAction::Block => "block",
            crate::routing::RuleAction::Proxy | crate::routing::RuleAction::ProxyGroup => "proxy",
        };
        let mut domains = Vec::new();
        for d in &r.domains {
            match d {
                crate::routing::DomainMatcher::Exact(e) => domains.push(format!("full:{e}")),
                crate::routing::DomainMatcher::Suffix(s) => domains.push(format!("domain:{s}")),
                crate::routing::DomainMatcher::Keyword(k) => domains.push(format!("keyword:{k}")),
                crate::routing::DomainMatcher::Regex(rx) => domains.push(format!("regexp:{rx}")),
            }
        }
        if has_geo_assets {
            for gs in &r.geosite {
                domains.push(format!("geosite:{gs}"));
            }
        }
        let mut ips = r.ip_cidrs.clone();
        if has_geo_assets {
            for gi in &r.geoip {
                ips.push(format!("geoip:{gi}"));
            }
        }

        let push_rule =
            |rules_vec: &mut Vec<Value>, dom: Option<&[String]>, ip: Option<&[String]>| {
                let mut rule_obj = serde_json::Map::new();
                rule_obj.insert("type".into(), json!("field"));
                rule_obj.insert("outboundTag".into(), json!(tag));
                if let Some(d) = dom {
                    rule_obj.insert("domain".into(), json!(d));
                }
                if let Some(i) = ip {
                    rule_obj.insert("ip".into(), json!(i));
                }
                if !r.ports.is_empty() {
                    rule_obj.insert("port".into(), json!(r.ports.join(",")));
                }
                if !r.protocols.is_empty() {
                    rule_obj.insert("network".into(), json!(r.protocols.join(",")));
                }
                rules_vec.push(Value::Object(rule_obj));
            };

        // Xray ANDs `domain` and `ip` within the same rule object. Split into two
        // rules when both are specified so semantics stay consistent with sing-box.
        if !domains.is_empty() && !ips.is_empty() {
            push_rule(&mut routing_rules, Some(&domains), None);
            push_rule(&mut routing_rules, None, Some(&ips));
        } else if !domains.is_empty() {
            push_rule(&mut routing_rules, Some(&domains), None);
        } else if !ips.is_empty() {
            push_rule(&mut routing_rules, None, Some(&ips));
        } else if !r.ports.is_empty() || !r.protocols.is_empty() {
            push_rule(&mut routing_rules, None, None);
        }
    }

    // 7. Default fallback rule honoring presets.proxy_all (tag is "direct", never "freedom")
    routing_rules.push(json!({
        "type": "field",
        "network": "tcp,udp",
        "outboundTag": if rules_cfg.presets.proxy_all { "proxy" } else { "direct" }
    }));

    routing_rules
}

fn build_xray_document(
    profile: &Profile,
    inbounds: Vec<Value>,
    log_path: Option<&Path>,
    egress_iface: Option<&str>,
    is_tun: bool,
    dns: Option<Value>,
    domain_strategy: &str,
    rules_cfg: &RulesConfig,
) -> Result<Value> {
    if profile.payload_kind == ProfilePayloadKind::CustomConfig {
        let cfg: Value = serde_json::from_str(profile.data.trim()).err_ctx(
            VortexError::Config,
            "Failed to parse custom Xray JSON config",
        )?;
        return patch_custom_xray_config(cfg, inbounds, log_path, egress_iface);
    }

    let outbounds = build_xray_outbounds(profile, egress_iface)?;
    let server_ip_strings = resolve_profile_server_ip_strings(profile);
    let routing_rules = build_xray_routing_rules(&server_ip_strings, is_tun, rules_cfg);

    let mut doc = json!({
        "log": build_xray_log_config(log_path),
        "stats": {},
        "api": { "tag": "api", "services": ["StatsService"] },
        "policy": {
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "domainStrategy": domain_strategy, "rules": routing_rules }
    });
    if let Some(d) = dns {
        doc["dns"] = d;
    }
    Ok(doc)
}

/// Generates a local Xray SOCKS5 bridge sidecar config for Throne-style execution behind sing-box.
pub fn generate_xray_bridge_config(
    profile: &Profile,
    socks_port: u16,
    api_port: u16,
    log_path: Option<&Path>,
    egress_iface: Option<&str>,
) -> Result<Value> {
    let inbounds = vec![
        json!({
            "tag": "vortex-bridge-in",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": { "udp": true },
            "sniffing": { "enabled": false }
        }),
        json!({
            "tag": "api-in",
            "listen": "127.0.0.1",
            "port": api_port,
            "protocol": "dokodemo-door",
            "settings": { "address": "127.0.0.1" }
        }),
    ];
    let rules_cfg = RulesConfig::load();
    build_xray_document(
        profile,
        inbounds,
        log_path,
        egress_iface,
        false,
        None,
        "AsIs",
        &rules_cfg,
    )
}

/// Generates an ephemeral local Xray config exposing both SOCKS5 and HTTP inbounds for `vortex exec`.
pub fn generate_xray_ephemeral_config(
    profile: &Profile,
    socks_port: u16,
    http_port: u16,
    api_port: u16,
    log_path: Option<&Path>,
) -> Result<Value> {
    let inbounds = vec![
        json!({
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": { "udp": true },
            "sniffing": { "enabled": false }
        }),
        json!({
            "tag": "http-in",
            "listen": "127.0.0.1",
            "port": http_port,
            "protocol": "http"
        }),
        json!({
            "tag": "api-in",
            "listen": "127.0.0.1",
            "port": api_port,
            "protocol": "dokodemo-door",
            "settings": { "address": "127.0.0.1" }
        }),
    ];
    let rules_cfg = RulesConfig::load();
    build_xray_document(
        profile, inbounds, log_path, None, false, None, "AsIs", &rules_cfg,
    )
}

/// Generates a complete standalone Xray JSON configuration (TUN fallback / Proxy-only).
pub fn generate_xray_config(
    profile: &Profile,
    tun_interface: &str,
    mixed_proxy_port: u16,
    api_port: u16,
    log_path: Option<&Path>,
    is_proxy_only: bool,
) -> Result<Value> {
    let http_port = mixed_proxy_port.checked_add(1).ok_or_else(|| {
        VortexError::Config(format!("mixed proxy port {mixed_proxy_port} overflow"))
    })?;
    let rules_cfg = RulesConfig::load();
    let enable_ipv6 = rules_cfg.presets.ipv6 && crate::tunnel::ipv6_supported();

    let mut inbounds = Vec::new();
    if !is_proxy_only {
        let mut gateways = vec![crate::net::XRAY_TUN_CIDR_V4];
        let mut routes = vec!["0.0.0.0/0"];
        if enable_ipv6 {
            gateways.push(crate::net::XRAY_TUN_CIDR_V6);
            routes.push("::/0");
        }
        inbounds.push(json!({
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "name": tun_interface,
                "mtu": rules_cfg.presets.tun_mtu.clamp(1280, 9000),
                "gateway": gateways,
                "autoSystemRoutingTable": routes,
                "autoOutboundsInterface": "auto"
            },
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic", "fakedns"]
            }
        }));
    }
    inbounds.push(json!({
        "tag": "socks-in",
        "listen": "127.0.0.1",
        "port": mixed_proxy_port,
        "protocol": "socks",
        "settings": { "udp": true }
    }));
    inbounds.push(json!({
        "tag": "http-in",
        "listen": "127.0.0.1",
        "port": http_port,
        "protocol": "http"
    }));
    inbounds.push(json!({
        "tag": "api-in",
        "listen": "127.0.0.1",
        "port": api_port,
        "protocol": "dokodemo-door",
        "settings": { "address": "127.0.0.1" }
    }));

    let has_geo_assets = crate::xray::install::geo_assets_dir().is_some();
    let query_strategy = if enable_ipv6 { "UseIP" } else { "UseIPv4" };
    let dns_config = if has_geo_assets {
        json!({
            "servers": [
                { "address": "https://1.1.1.1/dns-query", "domains": ["geosite:geolocation-!cn"] },
                "https://1.1.1.1/dns-query",
                "https://8.8.8.8/dns-query"
            ],
            "queryStrategy": query_strategy
        })
    } else {
        json!({
            "servers": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
            "queryStrategy": query_strategy
        })
    };

    build_xray_document(
        profile,
        inbounds,
        log_path,
        None,
        true,
        Some(dns_config),
        "IPIfNonMatch",
        &rules_cfg,
    )
}

/// Validates raw Xray JSON or generated config file via `xray run -test -config <file>`.
pub fn validate_xray_config_file(xray_bin: &Path, config_path: &Path) -> Result<()> {
    let geo_dir = crate::xray::install::geo_assets_dir();

    let mut cmd = Command::new(xray_bin);
    cmd.args(["run", "-test", "-config"]).arg(config_path);
    if let Some(ref dir) = geo_dir {
        cmd.env("XRAY_LOCATION_ASSET", dir);
    }

    let out = cmd
        .output()
        .or_else(|_| {
            let mut fallback = Command::new(xray_bin);
            fallback.args(["-test", "-config"]).arg(config_path);
            if let Some(ref dir) = geo_dir {
                fallback.env("XRAY_LOCATION_ASSET", dir);
            }
            fallback.output()
        })
        .err_ctx(VortexError::Config, "Failed to execute Xray test command")?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let error_msg = if stderr.trim().is_empty() {
            stdout
        } else {
            stderr
        };

        let lines: Vec<&str> = error_msg.lines().filter(|l| !l.trim().is_empty()).collect();
        let last_err = lines
            .last()
            .copied()
            .unwrap_or("Xray rejected the configuration");

        return Err(VortexError::Config(format!(
            "Xray configuration validation failed:\n{last_err}"
        )));
    }

    Ok(())
}

// ───────────────────────── Helpers ─────────────────────────

fn extract_query_param(uri: &str, param: &str) -> Option<String> {
    if let Ok(u) = url::Url::parse(uri) {
        for (k, v) in u.query_pairs() {
            if k == param {
                return Some(v.into_owned());
            }
        }
    }
    None
}

fn extract_credential_from_uri(uri: &str) -> Option<String> {
    if let Ok(u) = url::Url::parse(uri)
        && !u.username().is_empty()
    {
        let decoded = percent_encoding::percent_decode_str(u.username())
            .decode_utf8_lossy()
            .into_owned();
        return Some(decoded);
    }
    None
}

fn extract_full_userinfo_from_uri(uri: &str) -> Option<String> {
    let u = url::Url::parse(uri).ok()?;
    let user = percent_encoding::percent_decode_str(u.username())
        .decode_utf8_lossy()
        .into_owned();
    let pass = u.password().map(|p| {
        percent_encoding::percent_decode_str(p)
            .decode_utf8_lossy()
            .into_owned()
    });
    match (user.is_empty(), pass) {
        (false, Some(p)) => Some(format!("{user}:{p}")),
        (false, None) => Some(user),
        (true, Some(p)) if !p.is_empty() => Some(format!(":{p}")),
        _ => None,
    }
}

fn extract_shadowsocks_auth(uri: &str) -> Option<(String, String)> {
    let clean = uri.trim().strip_prefix("ss://").unwrap_or(uri.trim());
    let (body, _) = clean.split_once('#').unwrap_or((clean, ""));
    let (body, _) = body.split_once('?').unwrap_or((body, ""));

    if let Some((user_info_raw, _)) = body.rsplit_once('@') {
        let user_info = percent_encoding::percent_decode_str(user_info_raw)
            .decode_utf8_lossy()
            .into_owned();
        if let Some((m, p)) = user_info.split_once(':')
            && !m.is_empty()
            && !p.is_empty()
        {
            return Some((m.to_string(), p.to_string()));
        }
        if let Ok(decoded) = crate::parser::decode_base64_flexible(&user_info)
            && let Ok(s) = String::from_utf8(decoded)
            && let Some((m, p)) = s.split_once(':')
            && !m.is_empty()
            && !p.is_empty()
        {
            return Some((m.to_string(), p.to_string()));
        }
    } else if let Ok(decoded) = crate::parser::decode_base64_flexible(body)
        && let Ok(s) = String::from_utf8(decoded)
    {
        let (s_no_query, _) = s.split_once('?').unwrap_or((&s, ""));
        if let Some((user_info, _)) = s_no_query.rsplit_once('@')
            && let Some((m, p)) = user_info.split_once(':')
            && !m.is_empty()
            && !p.is_empty()
        {
            return Some((m.to_string(), p.to_string()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    #[test]
    fn test_vless_reality_xray_config_generation() {
        let uri = "vless://b6a03649-61f4-41aa-a51b-402c3cc6c547@example.com:443?security=reality&sni=example.com&pbk=1111222233334444555566667777888899990000111=&sid=1234&type=xhttp&path=/xhttp#test-node";
        let mut p = Profile::new("test", "test-node", Kind::Vless, "example.com:443", uri);
        p.transport = Transport::Xhttp;
        p.security = Security::Reality;
        p.sni = Some("example.com".into());
        p.reality_public_key = Some("1111222233334444555566667777888899990000111=".into());
        p.reality_short_id = Some("1234".into());

        let cfg = generate_xray_config(&p, "vx0", 1080, 54321, None, false).unwrap();

        assert_eq!(cfg["log"]["loglevel"], "warning");
        assert!(cfg["stats"].is_object());
        assert_eq!(cfg["api"]["services"], json!(["StatsService"]));

        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert!(inbounds.iter().any(|i| i["tag"] == "tun-in"));
        assert!(inbounds.iter().any(|i| i["tag"] == "socks-in"));
        assert!(inbounds.iter().any(|i| i["tag"] == "api-in"));

        let proxy_cfg = generate_xray_config(&p, "vx0", 1080, 54321, None, true).unwrap();
        let proxy_inbounds = proxy_cfg["inbounds"].as_array().unwrap();
        assert!(!proxy_inbounds.iter().any(|i| i["tag"] == "tun-in"));
        assert!(proxy_inbounds.iter().any(|i| i["tag"] == "socks-in"));

        let outbounds = cfg["outbounds"].as_array().unwrap();
        let proxy_ob = outbounds.iter().find(|o| o["tag"] == "proxy").unwrap();
        assert_eq!(proxy_ob["protocol"], "vless");
        assert_eq!(proxy_ob["streamSettings"]["network"], "xhttp");
        assert_eq!(proxy_ob["streamSettings"]["security"], "reality");
        assert_eq!(
            proxy_ob["streamSettings"]["realitySettings"]["publicKey"],
            "1111222233334444555566667777888899990000111="
        );
    }

    #[test]
    fn test_vless_post_quantum_and_ech() {
        let uri = "vless://b6a03649-61f4-41aa-a51b-402c3cc6c547@example.com:443?security=tls&sni=example.com&ech=AEX123&encryption=mlkem768x25519plus.native.0rtt.abc#test-pq";
        let mut p = Profile::new("test-pq", "test-pq", Kind::Vless, "example.com:443", uri);
        p.security = Security::Tls;
        p.ech = Some("AEX123".into());
        p.post_quantum = Some("mlkem768x25519plus.native.0rtt.abc".into());
        p.pinned_peer_cert = Some("deadbeef".into());

        let ob = generate_xray_outbound(&p).unwrap();
        let tls = &ob["streamSettings"]["tlsSettings"];
        assert_eq!(tls["echConfigList"], "AEX123");
        assert_eq!(tls["pinnedPeerCertSha256"], "deadbeef");
        assert!(tls.get("cipherSuites").is_none());
        assert_eq!(
            ob["settings"]["vnext"][0]["users"][0]["encryption"],
            "mlkem768x25519plus.native.0rtt.abc"
        );
    }

    #[test]
    fn test_vless_fragmentation_uses_freedom_dialer_proxy() {
        let uri = "vless://b6a03649-61f4-41aa-a51b-402c3cc6c547@example.com:443?security=tls&sni=example.com&fragment=10-30,2-6,tlshello#test-frag";
        let mut p = Profile::new(
            "test-frag",
            "test-frag",
            Kind::Vless,
            "example.com:443",
            uri,
        );
        p.security = Security::Tls;
        p.fragment = Some("10-30,2-6,tlshello".into());

        let cfg = generate_xray_bridge_config(&p, 20808, 20809, None, Some("eth0")).unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let proxy_ob = outbounds.iter().find(|o| o["tag"] == "proxy").unwrap();
        let frag_ob = outbounds.iter().find(|o| o["tag"] == "fragment").unwrap();

        assert_eq!(
            proxy_ob["streamSettings"]["sockopt"]["dialerProxy"],
            "fragment"
        );
        assert!(
            proxy_ob["streamSettings"]["sockopt"]
                .get("interface")
                .is_none()
        );
        assert_eq!(frag_ob["protocol"], "freedom");
        assert_eq!(frag_ob["settings"]["fragment"]["packets"], "tlshello");
        assert_eq!(frag_ob["settings"]["fragment"]["length"], "10-30");
        assert_eq!(frag_ob["settings"]["fragment"]["interval"], "2-6");
        assert_eq!(frag_ob["streamSettings"]["sockopt"]["interface"], "eth0");
    }

    #[test]
    fn test_vmess_base64_decodes_uuid_and_transport() {
        let payload = json!({
            "v": "2",
            "ps": "VMess-Node",
            "add": "vmess.example.com",
            "port": "443",
            "id": "11111111-2222-3333-4444-555555555555",
            "aid": "0",
            "scy": "chacha20-poly1305",
            "net": "ws",
            "path": "/v2ws",
            "host": "cdn.example.com",
            "tls": "tls",
            "sni": "cdn.example.com"
        });
        let uri = format!("vmess://{}", STANDARD.encode(payload.to_string()));
        let mut p = Profile::new(
            "vmess-1",
            "VMess-Node",
            Kind::Vmess,
            "vmess.example.com:443",
            &uri,
        );
        p.transport = Transport::Ws;
        p.security = Security::Tls;

        let ob = generate_xray_outbound(&p).unwrap();
        assert_eq!(ob["protocol"], "vmess");
        assert_eq!(
            ob["settings"]["vnext"][0]["users"][0]["id"],
            "11111111-2222-3333-4444-555555555555"
        );
        assert_eq!(
            ob["settings"]["vnext"][0]["users"][0]["security"],
            "chacha20-poly1305"
        );
        assert_eq!(ob["streamSettings"]["wsSettings"]["path"], "/v2ws");
        assert_eq!(
            ob["streamSettings"]["wsSettings"]["headers"]["Host"],
            "cdn.example.com"
        );
    }

    #[test]
    fn test_routing_rules_fallback_uses_direct_not_freedom() {
        let mut rules_cfg = RulesConfig::default();
        rules_cfg.presets.proxy_all = false;
        let rules = build_xray_routing_rules(&["1.2.3.4".into()], true, &rules_cfg);
        let last = rules.last().unwrap();
        assert_eq!(last["outboundTag"], "direct");

        // Bridge mode always proxies regardless of proxy_all
        let bridge_rules = build_xray_routing_rules(&["1.2.3.4".into()], false, &rules_cfg);
        assert_eq!(bridge_rules.last().unwrap()["outboundTag"], "proxy");
    }

    #[test]
    fn test_extract_xray_outbound_hosts_collects_all_entries() {
        let val = json!({
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {"address": "1.1.1.1", "port": 443},
                        {"address": "2.2.2.2", "port": 443}
                    ]
                }
            }]
        });
        let hosts = extract_xray_outbound_hosts(&val);
        assert_eq!(hosts, vec!["1.1.1.1", "2.2.2.2"]);
    }
}
