use super::singbox::format_singbox_port_range;
use super::{derive_metadata_for_profile, json_u16_port};
use crate::error::VortexError;
use crate::model::{CoreEngine, Kind, Profile, ProfilePayloadKind, format_host_port};
use serde_json::Value;

// ───────────────────── Lightweight Clash / Mihomo YAML Parser ─────────────────────

fn yaml_as_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn clash_tls_block(
    map: &serde_json::Map<String, Value>,
    force_enabled: bool,
    default_alpn: Option<&[&str]>,
) -> Option<Value> {
    let has_reality = map.contains_key("reality-opts");
    let is_tls = force_enabled
        || map
            .get("tls")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        || has_reality;
    if !is_tls {
        return None;
    }
    let mut tls = serde_json::Map::new();
    tls.insert("enabled".into(), serde_json::json!(true));
    if let Some(sni) = map
        .get("servername")
        .or_else(|| map.get("sni"))
        .and_then(yaml_as_string)
        .filter(|s| !s.is_empty())
    {
        tls.insert("server_name".into(), serde_json::json!(sni));
    }
    if map
        .get("skip-cert-verify")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        tls.insert("insecure".into(), serde_json::json!(true));
    }
    if let Some(alpn) = map.get("alpn") {
        if let Some(arr) = alpn.as_array() {
            let list: Vec<String> = arr.iter().filter_map(yaml_as_string).collect();
            if !list.is_empty() {
                tls.insert("alpn".into(), serde_json::json!(list));
            }
        } else if let Some(s) = yaml_as_string(alpn) {
            let list: Vec<&str> = s
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .collect();
            if !list.is_empty() {
                tls.insert("alpn".into(), serde_json::json!(list));
            }
        }
    } else if let Some(def) = default_alpn {
        tls.insert("alpn".into(), serde_json::json!(def));
    }
    let fp_raw = map
        .get("client-fingerprint")
        .or_else(|| map.get("fingerprint"))
        .and_then(yaml_as_string)
        .filter(|s| !s.is_empty());
    let fp = match fp_raw.as_deref() {
        Some(s) if s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("off") => None,
        Some(_) => fp_raw,
        None => Some("chrome".to_string()),
    };
    if let Some(fp) = fp {
        tls.insert(
            "utls".into(),
            serde_json::json!({ "enabled": true, "fingerprint": fp }),
        );
    }
    if let Some(reality) = map.get("reality-opts").and_then(|v| v.as_object()) {
        let mut r_obj = serde_json::Map::new();
        r_obj.insert("enabled".into(), serde_json::json!(true));
        if let Some(pk) = reality.get("public-key").and_then(yaml_as_string) {
            r_obj.insert("public_key".into(), serde_json::json!(pk));
        }
        if let Some(sid) = reality.get("short-id").and_then(yaml_as_string) {
            r_obj.insert("short_id".into(), serde_json::json!(sid));
        }
        tls.insert("reality".into(), Value::Object(r_obj));
    }
    Some(Value::Object(tls))
}

fn clash_transport_block(map: &serde_json::Map<String, Value>) -> Option<Value> {
    let net = map.get("network").and_then(|v| v.as_str())?;
    let mut tr = serde_json::Map::new();
    match net.to_ascii_lowercase().as_str() {
        "ws" => {
            tr.insert("type".into(), serde_json::json!("ws"));
            if let Some(ws_opts) = map.get("ws-opts").and_then(|v| v.as_object()) {
                if let Some(p) = ws_opts.get("path").and_then(yaml_as_string) {
                    tr.insert("path".into(), serde_json::json!(p));
                }
                if let Some(h) = ws_opts.get("headers").and_then(|v| v.as_object()) {
                    tr.insert("headers".into(), serde_json::json!(h));
                }
            }
            Some(Value::Object(tr))
        }
        "grpc" => {
            tr.insert("type".into(), serde_json::json!("grpc"));
            if let Some(grpc_opts) = map.get("grpc-opts").and_then(|v| v.as_object())
                && let Some(s) = grpc_opts.get("grpc-service-name").and_then(yaml_as_string)
            {
                tr.insert("service_name".into(), serde_json::json!(s));
            }
            Some(Value::Object(tr))
        }
        "h2" | "http" => {
            tr.insert("type".into(), serde_json::json!("http"));
            if let Some(opts) = map
                .get("h2-opts")
                .or_else(|| map.get("http-opts"))
                .and_then(|v| v.as_object())
            {
                if let Some(p) = opts.get("path") {
                    if let Some(s) = p.as_str() {
                        tr.insert("path".into(), serde_json::json!(s));
                    } else if let Some(arr) = p
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                    {
                        tr.insert("path".into(), serde_json::json!(arr));
                    }
                }
                if let Some(h) = opts.get("host") {
                    if let Some(arr) = h.as_array() {
                        tr.insert("host".into(), Value::Array(arr.clone()));
                    } else if let Some(s) = h.as_str() {
                        tr.insert("host".into(), serde_json::json!([s]));
                    }
                }
            }
            Some(Value::Object(tr))
        }
        "httpupgrade" => {
            tr.insert("type".into(), serde_json::json!("httpupgrade"));
            if let Some(ws_opts) = map.get("ws-opts").and_then(|v| v.as_object()) {
                if let Some(p) = ws_opts.get("path").and_then(yaml_as_string) {
                    tr.insert("path".into(), serde_json::json!(p));
                }
                if let Some(h) = ws_opts
                    .get("headers")
                    .and_then(|v| v.as_object())
                    .and_then(|hdr| hdr.get("Host").or_else(|| hdr.get("host")))
                    .and_then(yaml_as_string)
                {
                    tr.insert("host".into(), serde_json::json!(h));
                }
            }
            Some(Value::Object(tr))
        }
        _ => None,
    }
}

fn format_clash_ss_plugin(plugin: &str, opts: Option<&Value>) -> (String, Option<String>) {
    let sb_plugin = match plugin {
        "obfs" => "obfs-local".to_string(),
        other => other.to_string(),
    };
    let Some(opts) = opts else {
        return (sb_plugin, None);
    };
    if let Some(s) = opts.as_str() {
        return (sb_plugin, (!s.is_empty()).then(|| s.to_string()));
    }
    let Some(obj) = opts.as_object() else {
        return (sb_plugin, None);
    };
    let mut parts = Vec::new();
    for (k, v) in obj {
        let mapped_key = if sb_plugin == "obfs-local" {
            match k.as_str() {
                "mode" => "obfs",
                "host" => "obfs-host",
                other => other,
            }
        } else {
            k.as_str()
        };
        let val_str = match v {
            Value::String(s) => s.clone(),
            Value::Bool(b) => {
                if *b {
                    parts.push(mapped_key.to_string());
                }
                continue;
            }
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        if !val_str.is_empty() {
            parts.push(format!("{mapped_key}={val_str}"));
        }
    }
    let joined = parts.join(";");
    (sb_plugin, (!joined.is_empty()).then_some(joined))
}

fn clash_proxy_to_singbox(proxy: &Value) -> Option<(Kind, Value, String, String)> {
    let map = proxy.as_object()?;
    let name = map
        .get("name")
        .and_then(yaml_as_string)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "proxy".to_string());
    let p_type = map
        .get("type")
        .and_then(|v| v.as_str())?
        .to_ascii_lowercase();
    let server = map
        .get("server")
        .and_then(yaml_as_string)
        .unwrap_or_default();
    let server = server.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = map.get("port").map_or(443, |v| json_u16_port(v, 443));
    if server.is_empty() {
        return None;
    }
    let endpoint = format_host_port(&server, port);

    let (kind, sb_type) = match p_type.as_str() {
        "vless" => (Kind::Vless, "vless"),
        "vmess" => (Kind::Vmess, "vmess"),
        "trojan" => (Kind::Trojan, "trojan"),
        "ss" | "shadowsocks" => (Kind::Ss, "shadowsocks"),
        "hysteria2" | "hy2" => (Kind::Hy2, "hysteria2"),
        "tuic" => (Kind::Tuic, "tuic"),
        "anytls" => (Kind::AnyTls, "anytls"),
        "socks" | "socks5" | "socks4" => (Kind::Socks, "socks"),
        "http" => (Kind::Http, "http"),
        _ => return None,
    };

    let mut ob = serde_json::json!({
        "type": sb_type,
        "tag": "proxy",
        "server": server,
        "server_port": port
    });

    let ob_obj = ob.as_object_mut()?;

    match kind {
        Kind::Vless => {
            if let Some(uuid) = map.get("uuid").and_then(yaml_as_string) {
                ob_obj.insert("uuid".into(), serde_json::json!(uuid));
            }
            if let Some(flow) = map.get("flow").and_then(yaml_as_string)
                && !flow.is_empty()
            {
                ob_obj.insert("flow".into(), serde_json::json!(flow));
            }
            if let Some(tls) = clash_tls_block(map, false, None) {
                ob_obj.insert("tls".into(), tls);
            }
            if let Some(tr) = clash_transport_block(map) {
                ob_obj.insert("transport".into(), tr);
            }
        }
        Kind::Vmess => {
            if let Some(uuid) = map.get("uuid").and_then(yaml_as_string) {
                ob_obj.insert("uuid".into(), serde_json::json!(uuid));
            }
            let cipher = map
                .get("cipher")
                .and_then(yaml_as_string)
                .unwrap_or_else(|| "auto".into());
            ob_obj.insert("security".into(), serde_json::json!(cipher));
            let alter_id = map
                .get("alterId")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            ob_obj.insert("alter_id".into(), serde_json::json!(alter_id));
            if let Some(tls) = clash_tls_block(map, false, None) {
                ob_obj.insert("tls".into(), tls);
            }
            if let Some(tr) = clash_transport_block(map) {
                ob_obj.insert("transport".into(), tr);
            }
        }
        Kind::Trojan => {
            if let Some(pw) = map.get("password").and_then(yaml_as_string) {
                ob_obj.insert("password".into(), serde_json::json!(pw));
            }
            if let Some(tls) = clash_tls_block(map, true, None) {
                ob_obj.insert("tls".into(), tls);
            }
            if let Some(tr) = clash_transport_block(map) {
                ob_obj.insert("transport".into(), tr);
            }
        }
        Kind::Hy2 => {
            if let Some(pw) = map
                .get("password")
                .or_else(|| map.get("auth"))
                .and_then(yaml_as_string)
            {
                ob_obj.insert("password".into(), serde_json::json!(pw));
            }
            if let Some(ports_raw) = map.get("ports").and_then(yaml_as_string) {
                let ranges = format_singbox_port_range(&ports_raw);
                if !ranges.is_empty() {
                    ob_obj.insert("server_ports".into(), serde_json::json!(ranges));
                    ob_obj.remove("server_port");
                }
            }
            if let Some(tls) = clash_tls_block(map, true, Some(&["h3"])) {
                ob_obj.insert("tls".into(), tls);
            }
            if let Some(obfs) = map
                .get("obfs")
                .and_then(yaml_as_string)
                .filter(|s| !s.is_empty() && s != "none")
            {
                let mut obfs_map = serde_json::Map::new();
                obfs_map.insert("type".into(), serde_json::json!(obfs));
                if let Some(opw) = map.get("obfs-password").and_then(yaml_as_string) {
                    obfs_map.insert("password".into(), serde_json::json!(opw));
                }
                ob_obj.insert("obfs".into(), Value::Object(obfs_map));
            }
        }
        Kind::Ss => {
            if let Some(m) = map.get("cipher").and_then(yaml_as_string) {
                ob_obj.insert("method".into(), serde_json::json!(m));
            }
            if let Some(pw) = map.get("password").and_then(yaml_as_string) {
                ob_obj.insert("password".into(), serde_json::json!(pw));
            }
            if let Some(pl) = map.get("plugin").and_then(yaml_as_string) {
                let (sb_plugin, opts_str) = format_clash_ss_plugin(&pl, map.get("plugin-opts"));
                ob_obj.insert("plugin".into(), serde_json::json!(sb_plugin));
                if let Some(opts) = opts_str {
                    ob_obj.insert("plugin_opts".into(), serde_json::json!(opts));
                }
            }
        }
        Kind::Tuic => {
            if let Some(uuid) = map.get("uuid").and_then(yaml_as_string) {
                ob_obj.insert("uuid".into(), serde_json::json!(uuid));
            }
            if let Some(pw) = map.get("password").and_then(yaml_as_string) {
                ob_obj.insert("password".into(), serde_json::json!(pw));
            }
            // sing-box schema field is `congestion_control` (not `congestion_controller`!)
            if let Some(cc) = map
                .get("congestion-controller")
                .or_else(|| map.get("congestion-control"))
                .and_then(yaml_as_string)
            {
                ob_obj.insert("congestion_control".into(), serde_json::json!(cc));
            }
            if let Some(um) = map.get("udp-relay-mode").and_then(yaml_as_string) {
                ob_obj.insert("udp_relay_mode".into(), serde_json::json!(um));
            }
            if let Some(tls) = clash_tls_block(map, true, None) {
                ob_obj.insert("tls".into(), tls);
            }
        }
        Kind::AnyTls => {
            if let Some(pw) = map.get("password").and_then(yaml_as_string) {
                ob_obj.insert("password".into(), serde_json::json!(pw));
            }
            if let Some(iv) = map
                .get("idle-session-check-interval")
                .and_then(serde_json::Value::as_u64)
            {
                ob_obj.insert(
                    "idle_session_check_interval".into(),
                    serde_json::json!(format!("{iv}s")),
                );
            }
            if let Some(to) = map
                .get("idle-session-timeout")
                .and_then(serde_json::Value::as_u64)
            {
                ob_obj.insert(
                    "idle_session_timeout".into(),
                    serde_json::json!(format!("{to}s")),
                );
            }
            if let Some(min_idle) = map
                .get("min-idle-session")
                .and_then(serde_json::Value::as_u64)
            {
                ob_obj.insert("min_idle_session".into(), serde_json::json!(min_idle));
            }
            if let Some(tls) = clash_tls_block(map, true, None) {
                ob_obj.insert("tls".into(), tls);
            }
        }
        Kind::Socks => {
            if let Some(u) = map.get("username").and_then(yaml_as_string) {
                ob_obj.insert("username".into(), serde_json::json!(u));
            }
            if let Some(pw) = map.get("password").and_then(yaml_as_string) {
                ob_obj.insert("password".into(), serde_json::json!(pw));
            }
            ob_obj.insert("version".into(), serde_json::json!("5"));
        }
        Kind::Http => {
            if let Some(u) = map.get("username").and_then(yaml_as_string) {
                ob_obj.insert("username".into(), serde_json::json!(u));
            }
            if let Some(pw) = map.get("password").and_then(yaml_as_string) {
                ob_obj.insert("password".into(), serde_json::json!(pw));
            }
            if let Some(tls) = clash_tls_block(map, false, None) {
                ob_obj.insert("tls".into(), tls);
            }
        }
        Kind::Xray => return None,
    }

    Some((kind, ob, name, endpoint))
}

/// Parses a Clash or Mihomo YAML configuration containing a `proxies:` sequence into Profiles.
pub fn parse_clash_yaml(text: &str) -> Result<Vec<Profile>, VortexError> {
    let doc: Value = serde_yaml_ng::from_str(text)?;
    let proxies = doc
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or_else(|| VortexError::Parse("No proxies found in Clash YAML".into()))?;

    let mut profiles = Vec::new();
    for proxy_val in proxies {
        if let Some((kind, ob, name, endpoint)) = clash_proxy_to_singbox(proxy_val) {
            let data = serde_json::to_string_pretty(&ob).unwrap_or_default();
            let mut p = Profile::new("", &name, kind, endpoint, data);
            p.engine = CoreEngine::SingBox;
            p.payload_kind = ProfilePayloadKind::CustomOutbound;
            derive_metadata_for_profile(&mut p);
            profiles.push(p);
        }
    }

    if profiles.is_empty() {
        return Err(VortexError::Parse(
            "No valid supported proxies found in Clash YAML".into(),
        ));
    }

    Ok(profiles)
}
