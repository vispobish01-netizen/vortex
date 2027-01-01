use super::{
    clean_host, decode_base64_flexible, derive_metadata_for_profile, json_u16_port, pct_decode,
    query_map, truthy_param, url_full_userinfo,
};
use crate::error::VortexError;
use crate::model::{
    CoreEngine, Kind, Profile, ProfilePayloadKind, format_host_port, parse_host_port,
};
use serde_json::Value;
use std::collections::HashMap;
use url::Url;

fn is_singbox_infra_type(ty: &str) -> bool {
    matches!(ty, "direct" | "block" | "dns" | "selector" | "urltest")
}

fn is_xray_infra_protocol(proto: &str) -> bool {
    matches!(
        proto,
        "freedom" | "direct" | "blackhole" | "block" | "dns" | "loopback"
    )
}

pub(super) fn extract_xray_outbound_endpoint(ob: &Value) -> (String, u16) {
    let settings = &ob["settings"];
    if let Some(vnext) = settings["vnext"].as_array().and_then(|a| a.first()) {
        let host = vnext["address"].as_str().unwrap_or("0.0.0.0").to_string();
        let port = json_u16_port(&vnext["port"], 443);
        return (host, port);
    }
    if let Some(servers) = settings["servers"].as_array().and_then(|a| a.first()) {
        let host = servers["address"].as_str().unwrap_or("0.0.0.0").to_string();
        let port = json_u16_port(&servers["port"], 443);
        return (host, port);
    }
    if let Some(host) = settings["address"].as_str() {
        let port = json_u16_port(&settings["port"], 443);
        return (host.to_string(), port);
    }
    ("0.0.0.0".to_string(), 443)
}

pub(super) fn find_primary_xray_outbound(val: &Value) -> Option<&Value> {
    if let Some(arr) = val["outbounds"].as_array() {
        arr.iter()
            .find(|ob| {
                let proto = ob["protocol"].as_str().unwrap_or("").to_ascii_lowercase();
                !proto.is_empty()
                    && !is_xray_infra_protocol(&proto)
                    && ob["settings"]["fragment"].is_null()
                    && ob["settings"]["noises"].is_null()
            })
            .or_else(|| {
                arr.iter().find(|ob| {
                    let proto = ob["protocol"].as_str().unwrap_or("").to_ascii_lowercase();
                    !proto.is_empty() && !is_xray_infra_protocol(&proto)
                })
            })
            .or_else(|| arr.first())
    } else if val.is_object() && val.get("protocol").is_some() {
        Some(val)
    } else {
        None
    }
}

fn resolve_singbox_egress<'a>(
    outbounds: &'a [Value],
    tag: Option<&str>,
    depth: u8,
) -> Option<&'a Value> {
    if depth == 0 || outbounds.is_empty() {
        return None;
    }
    let target = if let Some(t) = tag.filter(|s| !s.is_empty()) {
        outbounds.iter().find(|o| o["tag"].as_str() == Some(t))?
    } else {
        outbounds.first()?
    };
    let ty = target["type"].as_str().unwrap_or("");
    if ty == "selector" || ty == "urltest" {
        let next = target["default"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                target["outbounds"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
            });
        return resolve_singbox_egress(outbounds, next, depth - 1);
    }
    if ty.is_empty() || is_singbox_infra_type(ty) {
        return outbounds.iter().find(|o| {
            let t = o["type"].as_str().unwrap_or("");
            !t.is_empty() && !is_singbox_infra_type(t)
        });
    }
    Some(target)
}

pub(super) fn find_primary_singbox_outbound(val: &Value) -> Option<&Value> {
    if let Some(arr) = val["outbounds"].as_array() {
        let final_tag = val["route"]["final"].as_str();
        resolve_singbox_egress(arr, final_tag, 6)
    } else if val.is_object() && val.get("type").is_some() {
        Some(val)
    } else {
        None
    }
}

fn map_singbox_kind(ob_type: &str) -> Option<Kind> {
    match ob_type.to_ascii_lowercase().as_str() {
        "vless" => Some(Kind::Vless),
        "vmess" => Some(Kind::Vmess),
        "trojan" => Some(Kind::Trojan),
        "shadowsocks" | "ss" => Some(Kind::Ss),
        "hysteria2" | "hy2" => Some(Kind::Hy2),
        "tuic" => Some(Kind::Tuic),
        "anytls" => Some(Kind::AnyTls),
        "socks" | "socks5" | "socks4" => Some(Kind::Socks),
        "http" | "https" => Some(Kind::Http),
        _ => None,
    }
}

fn map_xray_kind(proto: &str) -> Option<Kind> {
    match proto.to_ascii_lowercase().as_str() {
        "vless" => Some(Kind::Vless),
        "vmess" => Some(Kind::Vmess),
        "trojan" => Some(Kind::Trojan),
        "shadowsocks" => Some(Kind::Ss),
        "hysteria2" => Some(Kind::Hy2),
        "socks" => Some(Kind::Socks),
        "http" => Some(Kind::Http),
        _ => None,
    }
}

/// Parses sing-box JSON configuration: preserves full configs losslessly and extracts custom outbounds.
pub fn parse_singbox_json(json_text: &str) -> Result<Vec<Profile>, VortexError> {
    let val: Value = serde_json::from_str(json_text)
        .map_err(|e| VortexError::Parse(format!("Invalid sing-box JSON: {e}")))?;

    let is_full_config = val.get("inbounds").is_some()
        || val.get("route").is_some()
        || val.get("dns").is_some()
        || val.get("experimental").is_some()
        || val.get("endpoints").is_some()
        || val["outbounds"].as_array().is_some_and(|arr| {
            arr.len() > 1
                && arr.iter().any(|o| {
                    let ty = o["type"].as_str().unwrap_or("");
                    is_singbox_infra_type(ty)
                        || o.get("detour")
                            .and_then(|d| d.as_str())
                            .is_some_and(|s| !s.is_empty())
                })
        });

    if is_full_config {
        let primary = find_primary_singbox_outbound(&val);
        let kind = primary
            .and_then(|o| o["type"].as_str())
            .and_then(map_singbox_kind)
            .unwrap_or(Kind::Vless);
        let name = val["remarks"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                primary
                    .and_then(|o| o["tag"].as_str())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("sing-box Config");
        let endpoint = primary
            .and_then(|o| {
                let srv = o["server"].as_str().filter(|s| !s.is_empty())?;
                let port = json_u16_port(&o["server_port"], 443);
                Some(format_host_port(srv, port))
            })
            .unwrap_or_else(|| "127.0.0.1:1080".into());

        let mut p = Profile::new("", name, kind, endpoint, json_text.trim());
        p.engine = CoreEngine::SingBox;
        p.payload_kind = ProfilePayloadKind::CustomConfig;
        derive_metadata_for_profile(&mut p);
        return Ok(vec![p]);
    }

    let mut profiles = vec![];
    let outbounds = if let Some(arr) = val["outbounds"].as_array() {
        arr.clone()
    } else if val.is_object() && val.get("type").is_some() {
        vec![val]
    } else {
        return Err(VortexError::Parse(
            "sing-box JSON has no 'outbounds' array or outbound object".into(),
        ));
    };

    for ob in outbounds {
        let ob_type = ob["type"].as_str().unwrap_or("");
        if is_singbox_infra_type(ob_type) {
            continue;
        }
        let Some(kind) = map_singbox_kind(ob_type) else {
            continue;
        };
        let tag = ob["tag"].as_str().unwrap_or("sing-box");
        let server = ob["server"].as_str().unwrap_or("");
        let port = json_u16_port(&ob["server_port"], 443);
        let endpoint = if server.is_empty() {
            "0.0.0.0:443".into()
        } else {
            format_host_port(server, port)
        };

        let data = serde_json::to_string_pretty(&ob).unwrap_or_default();
        let mut p = Profile::new("", tag, kind, endpoint, data);
        p.engine = CoreEngine::SingBox;
        p.payload_kind = ProfilePayloadKind::CustomOutbound;
        derive_metadata_for_profile(&mut p);
        profiles.push(p);
    }

    if profiles.is_empty() {
        return Err(VortexError::Parse(
            "No supported proxy outbounds found in sing-box JSON".into(),
        ));
    }

    Ok(profiles)
}

/// Parses an Xray JSON configuration or outbound definition into Profiles.
/// Full configs (with routing/inbounds/dns/policy/chains) are preserved losslessly.
pub fn parse_xray_json(json_text: &str) -> Result<Vec<Profile>, VortexError> {
    let val: Value = serde_json::from_str(json_text)
        .map_err(|e| VortexError::Parse(format!("Invalid Xray JSON: {e}")))?;

    let is_full_config = val.get("inbounds").is_some()
        || val.get("routing").is_some()
        || val.get("dns").is_some()
        || val.get("policy").is_some()
        || val.get("observatory").is_some()
        || val.get("burstObservatory").is_some()
        || val.get("fakedns").is_some()
        || val["outbounds"].as_array().is_some_and(|arr| {
            arr.len() > 1
                && arr.iter().any(|o| {
                    let proto = o["protocol"].as_str().unwrap_or("").to_ascii_lowercase();
                    is_xray_infra_protocol(&proto)
                        || !o["settings"]["fragment"].is_null()
                        || !o["settings"]["noises"].is_null()
                        || o["streamSettings"]["sockopt"]["dialerProxy"]
                            .as_str()
                            .is_some_and(|s| !s.is_empty())
                })
        });

    if is_full_config {
        let primary = find_primary_xray_outbound(&val);
        let (host, port) = primary.map_or_else(
            || ("127.0.0.1".into(), 1080),
            extract_xray_outbound_endpoint,
        );
        let endpoint = format_host_port(&host, port);
        let name = val["remarks"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                primary
                    .and_then(|o| o["tag"].as_str())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("Xray Config");

        let mut p = Profile::new("", name, Kind::Xray, endpoint, json_text.trim());
        p.engine = CoreEngine::Xray;
        p.payload_kind = ProfilePayloadKind::CustomConfig;
        derive_metadata_for_profile(&mut p);
        return Ok(vec![p]);
    }

    let mut profiles = vec![];

    let outbounds = if let Some(arr) = val["outbounds"].as_array() {
        arr.clone()
    } else if val.is_object() && val.get("protocol").is_some() {
        vec![val.clone()]
    } else {
        return Err(VortexError::Parse(
            "Xray JSON missing 'outbounds' or 'protocol' definition".into(),
        ));
    };

    for ob in outbounds {
        let proto = ob["protocol"].as_str().unwrap_or("").to_ascii_lowercase();
        if is_xray_infra_protocol(&proto) {
            continue;
        }
        let kind = map_xray_kind(&proto).unwrap_or(Kind::Xray);
        let tag = ob["tag"].as_str().unwrap_or("xray-proxy");
        let (host, port) = extract_xray_outbound_endpoint(&ob);

        let endpoint = format_host_port(&host, port);
        let data = serde_json::to_string_pretty(&ob).unwrap_or_default();
        let mut p = Profile::new("", tag, kind, endpoint, data);
        p.engine = CoreEngine::Xray;
        p.payload_kind = ProfilePayloadKind::CustomOutbound;
        derive_metadata_for_profile(&mut p);
        profiles.push(p);
    }

    if profiles.is_empty() {
        return Err(VortexError::Parse(
            "No supported proxy outbounds found in Xray JSON".into(),
        ));
    }

    Ok(profiles)
}

// ───────────────────── Unified sing-box Outbound Builder ─────────────────────

fn singbox_tls_block(q: &HashMap<String, String>, default_on: bool) -> Option<Value> {
    let sec = q
        .get("security")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if default_on {
                "tls".to_string()
            } else {
                "none".to_string()
            }
        });
    if sec != "tls" && sec != "reality" {
        return None;
    }
    let mut t = serde_json::json!({"enabled": true});
    if let Some(s) = q
        .get("sni")
        .or_else(|| q.get("peer"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        t["server_name"] = serde_json::json!(s);
    }
    if let Some(a) = q.get("alpn").filter(|s| !s.trim().is_empty()) {
        let list: Vec<&str> = a
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            t["alpn"] = serde_json::json!(list);
        }
    }
    if truthy_param(q, &["allowInsecure", "insecure", "allow_insecure"]) {
        t["insecure"] = serde_json::json!(true);
    }
    let fp = q
        .get("fp")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .and_then(|s| {
            (!s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("off"))
                .then(|| s.to_string())
        })
        .or_else(|| {
            let explicit_off = q
                .get("fp")
                .is_some_and(|s| s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("off"));
            (!explicit_off).then(|| "chrome".to_string())
        });
    if let Some(fp) = fp {
        t["utls"] = serde_json::json!({"enabled": true, "fingerprint": fp});
    }
    if sec == "reality" {
        t["reality"] = serde_json::json!({
            "enabled": true,
            "public_key": q.get("pbk").cloned().unwrap_or_default(),
            "short_id": q.get("sid").cloned().unwrap_or_default(),
        });
    }
    Some(t)
}

fn singbox_transport_block(q: &HashMap<String, String>) -> Result<Option<Value>, VortexError> {
    let ty = q
        .get("type")
        .or_else(|| q.get("network"))
        .map_or_else(|| "tcp".to_string(), |s| s.trim().to_ascii_lowercase());
    let path = q.get("path").cloned().unwrap_or_default();
    let host = q.get("host").filter(|s| !s.trim().is_empty()).cloned();
    let norm = |p: &str| {
        if p.is_empty() {
            "/".to_string()
        } else {
            p.to_string()
        }
    };
    Ok(match ty.as_str() {
        "" | "tcp" | "raw" | "none" => None,
        "ws" | "websocket" => {
            let (p, ed) = match path.split_once("?ed=") {
                Some((a, rest)) => {
                    let ed_str = rest.split('&').next().unwrap_or(rest);
                    (a.to_string(), ed_str.parse::<u32>().ok())
                }
                None => (path.clone(), None),
            };
            let p = norm(&p);
            let mut t = serde_json::json!({"type": "ws", "path": p});
            if let Some(h) = host {
                t["headers"] = serde_json::json!({"Host": h});
            }
            if let Some(n) = ed {
                t["max_early_data"] = serde_json::json!(n);
                t["early_data_header_name"] = serde_json::json!("Sec-WebSocket-Protocol");
            }
            Some(t)
        }
        "grpc" => {
            let sn = q
                .get("serviceName")
                .or_else(|| q.get("path"))
                .cloned()
                .unwrap_or_default();
            Some(serde_json::json!({"type": "grpc", "service_name": sn}))
        }
        "http" | "h2" => {
            let p = norm(&path);
            let mut t = serde_json::json!({"type": "http", "path": p});
            if let Some(h) = host {
                let list: Vec<&str> = h
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !list.is_empty() {
                    t["host"] = serde_json::json!(list);
                }
            }
            Some(t)
        }
        "httpupgrade" => {
            let p = norm(&path);
            let mut t = serde_json::json!({"type": "httpupgrade", "path": p});
            if let Some(h) = host {
                t["host"] = serde_json::json!(h);
            }
            Some(t)
        }
        "xhttp" | "splithttp" | "xdrive" => {
            return Err(VortexError::Parse(format!(
                "transport '{ty}' is not supported by sing-box (requires Xray-core)"
            )));
        }
        other => {
            return Err(VortexError::Parse(format!(
                "transport '{other}' is not supported by sing-box outbound builder"
            )));
        }
    })
}

fn uri_host_port_default(u: &Url, default_port: u16) -> Result<(String, u16), VortexError> {
    let h = clean_host(u).ok_or_else(|| VortexError::Parse("link has no host".into()))?;
    let p = u.port().unwrap_or(default_port);
    Ok((h, p))
}

fn uri_fragment(u: &Url, h: &str, p: u16) -> String {
    u.fragment()
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format_host_port(h, p))
}

fn singbox_uri_proxy(l: &str, kind: Kind) -> Result<(Value, String, String), VortexError> {
    let u = Url::parse(l).map_err(|e| VortexError::Parse(format!("invalid link: {e}")))?;
    let (h, p) = uri_host_port_default(&u, 443)?;
    let q = query_map(&u);
    let mut o = if kind == Kind::Vless {
        let user = pct_decode(u.username());
        if user.is_empty() {
            return Err(VortexError::Parse("vless link missing uuid".into()));
        }
        serde_json::json!({
            "type": "vless", "tag": "proxy", "server": h, "server_port": p,
            "uuid": user, "packet_encoding": "xudp"
        })
    } else {
        let pass = url_full_userinfo(&u);
        if pass.is_empty() {
            return Err(VortexError::Parse("trojan link missing password".into()));
        }
        serde_json::json!({
            "type": "trojan", "tag": "proxy", "server": h, "server_port": p,
            "password": pass
        })
    };
    if kind == Kind::Vless
        && let Some(f) = q.get("flow").filter(|s| !s.is_empty())
    {
        o["flow"] = serde_json::json!(f);
    }
    if let Some(t) = singbox_tls_block(&q, kind == Kind::Trojan) {
        o["tls"] = t;
    }
    if let Some(t) = singbox_transport_block(&q)? {
        o["transport"] = t;
    }
    Ok((o, uri_fragment(&u, &h, p), format_host_port(&h, p)))
}

fn singbox_vmess(l: &str) -> Result<(Value, String, String), VortexError> {
    let body = l
        .strip_prefix("vmess://")
        .ok_or_else(|| VortexError::Parse("expected vmess://".into()))?;
    let body = body.split('#').next().unwrap_or(body);
    if !body.contains('@')
        && let Ok(raw) = decode_base64_flexible(body)
        && let Ok(v) = serde_json::from_slice::<Value>(&raw)
    {
        let s = |k: &str| -> String {
            match &v[k] {
                Value::String(x) => x.trim().to_string(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => String::new(),
            }
        };
        let h = s("add").trim_matches(|c| c == '[' || c == ']').to_string();
        if h.is_empty() {
            return Err(VortexError::Parse("vmess: missing server host".into()));
        }
        let port = json_u16_port(&v["port"], 443);
        let scy = if s("scy").is_empty() {
            "auto".to_string()
        } else {
            s("scy")
        };
        let mut o = serde_json::json!({
            "type": "vmess", "tag": "proxy", "server": h, "server_port": port,
            "uuid": s("id"), "security": scy, "alter_id": s("aid").parse::<u32>().unwrap_or(0),
        });
        let mut q = HashMap::new();
        let net = s("net");
        q.insert("type".into(), net.clone());
        q.insert("path".into(), s("path"));
        let host_hdr = s("host");
        q.insert("host".into(), host_hdr.clone());
        if net.eq_ignore_ascii_case("grpc") {
            q.insert("serviceName".into(), s("path"));
        }
        let tls_flag = s("tls");
        q.insert(
            "security".into(),
            if tls_flag.eq_ignore_ascii_case("tls") || tls_flag == "1" {
                "tls".into()
            } else {
                "none".into()
            },
        );
        let sni = s("sni");
        q.insert("sni".into(), if sni.is_empty() { host_hdr } else { sni });
        q.insert("alpn".into(), s("alpn"));
        q.insert("fp".into(), s("fp"));
        let insecure = s("allowInsecure");
        if insecure == "1" || insecure.eq_ignore_ascii_case("true") {
            q.insert("allowInsecure".into(), "1".into());
        }
        let skip_verify = s("skip-cert-verify");
        if skip_verify == "1" || skip_verify.eq_ignore_ascii_case("true") {
            q.insert("insecure".into(), "1".into());
        }
        if let Some(t) = singbox_tls_block(&q, false) {
            o["tls"] = t;
        }
        if let Some(t) = singbox_transport_block(&q)? {
            o["transport"] = t;
        }
        let sv = format_host_port(&h, port);
        let name = if s("ps").is_empty() {
            sv.clone()
        } else {
            s("ps")
        };
        return Ok((o, name, sv));
    }
    let (mut o, n, sv) = singbox_uri_proxy(l, Kind::Vless)?;
    o["type"] = serde_json::json!("vmess");
    o["security"] = serde_json::json!("auto");
    o["alter_id"] = serde_json::json!(0);
    if let Some(m) = o.as_object_mut() {
        m.remove("flow");
        m.remove("packet_encoding");
    }
    Ok((o, n, sv))
}

fn singbox_shadowsocks(l: &str) -> Result<(Value, String, String), VortexError> {
    let mut rest = l
        .strip_prefix("ss://")
        .ok_or_else(|| VortexError::Parse("expected ss://".into()))?;
    let mut name = String::new();
    if let Some((a, f)) = rest.split_once('#') {
        name = pct_decode(f);
        rest = a;
    }
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let rest = rest.trim_end_matches('/');
    let (userinfo, hostport) = if let Some((ui, hp)) = rest.rsplit_once('@') {
        // Percent-decode BEFORE checking `:` so SIP002 `method%3Apassword` works!
        let decoded_ui = pct_decode(ui);
        let ui_final = if decoded_ui.contains(':') {
            decoded_ui
        } else {
            let decoded = decode_base64_flexible(&decoded_ui)?;
            String::from_utf8(decoded)
                .map_err(|e| VortexError::Parse(format!("bad ss userinfo: {e}")))?
        };
        (ui_final, hp.to_string())
    } else {
        let d = decode_base64_flexible(rest)?;
        let s =
            String::from_utf8(d).map_err(|e| VortexError::Parse(format!("bad ss base64: {e}")))?;
        let (s_no_q, _) = s.split_once('?').unwrap_or((&s, ""));
        let (ui, hp) = s_no_q
            .rsplit_once('@')
            .ok_or_else(|| VortexError::Parse("bad ss link".into()))?;
        (ui.to_string(), hp.trim_end_matches('/').to_string())
    };
    let (method, pass) = userinfo
        .split_once(':')
        .filter(|(m, pw)| !m.is_empty() && !pw.is_empty())
        .ok_or_else(|| VortexError::Parse("bad ss credentials".into()))?;
    let (h, port_opt) = parse_host_port(&hostport);
    let port = port_opt
        .filter(|&p| !h.is_empty() && p > 0)
        .ok_or_else(|| VortexError::Parse("bad ss host:port".into()))?;
    let mut o = serde_json::json!({
        "type": "shadowsocks", "tag": "proxy", "server": h, "server_port": port,
        "method": method, "password": pass
    });
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        if k == "plugin" {
            let v = v.to_string();
            let (n, opts) = v.split_once(';').unwrap_or((v.as_str(), ""));
            o["plugin"] = serde_json::json!(n);
            if !opts.is_empty() {
                o["plugin_opts"] = serde_json::json!(opts);
            }
        }
    }
    let sv = format_host_port(&h, port);
    Ok((o, if name.is_empty() { sv.clone() } else { name }, sv))
}

pub(super) fn format_singbox_port_range(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|entry| {
            let normalized = entry.replace('-', ":");
            if normalized.contains(':') {
                normalized
            } else {
                // sing-box `server_ports` requires `start:end` range syntax
                format!("{normalized}:{normalized}")
            }
        })
        .collect()
}

fn singbox_hy2(l: &str) -> Result<(Value, String, String), VortexError> {
    let l2 = l.replacen("hy2://", "hysteria2://", 1);
    let u = Url::parse(&l2).map_err(|e| VortexError::Parse(format!("invalid hy2 link: {e}")))?;
    let (h, port) = uri_host_port_default(&u, 443)?;
    let pass = url_full_userinfo(&u);
    let q = query_map(&u);
    let mut tls = serde_json::json!({"enabled": true, "alpn": ["h3"]});
    if let Some(s) = q.get("sni").filter(|s| !s.is_empty()) {
        tls["server_name"] = serde_json::json!(s);
    }
    if truthy_param(&q, &["insecure", "allowInsecure"]) {
        tls["insecure"] = serde_json::json!(true);
    }
    let mut o = serde_json::json!({
        "type": "hysteria2", "tag": "proxy", "server": h, "server_port": port,
        "password": pass, "tls": tls
    });
    if let Some(t) = q.get("obfs").filter(|s| !s.is_empty() && *s != "none") {
        o["obfs"] = serde_json::json!({
            "type": t,
            "password": q.get("obfs-password").cloned().unwrap_or_default()
        });
    }
    if let Some(m) = q.get("mport").filter(|s| !s.trim().is_empty()) {
        let ranges = format_singbox_port_range(m);
        if !ranges.is_empty() {
            o["server_ports"] = serde_json::json!(ranges);
            if let Some(obj) = o.as_object_mut() {
                obj.remove("server_port");
            }
        }
    }
    Ok((o, uri_fragment(&u, &h, port), format_host_port(&h, port)))
}

fn singbox_tuic(l: &str) -> Result<(Value, String, String), VortexError> {
    let u = Url::parse(l).map_err(|e| VortexError::Parse(format!("invalid tuic link: {e}")))?;
    let (h, p) = uri_host_port_default(&u, 443)?;
    let q = query_map(&u);
    let cc = q
        .get("congestion_control")
        .cloned()
        .unwrap_or_else(|| "bbr".into());
    let um = q
        .get("udp_relay_mode")
        .cloned()
        .unwrap_or_else(|| "native".into());
    let mut o = serde_json::json!({
        "type": "tuic", "tag": "proxy", "server": h, "server_port": p,
        "uuid": pct_decode(u.username()),
        "password": pct_decode(u.password().unwrap_or("")),
        "congestion_control": cc,
        "udp_relay_mode": um,
    });
    if let Some(mut t) = singbox_tls_block(&q, true) {
        // sing-box 1.14 rejects `utls` on QUIC-based `tuic` outbounds.
        if let Some(obj) = t.as_object_mut() {
            obj.remove("utls");
        }
        o["tls"] = t;
    }
    Ok((o, uri_fragment(&u, &h, p), format_host_port(&h, p)))
}

fn singbox_anytls(l: &str) -> Result<(Value, String, String), VortexError> {
    let u = Url::parse(l).map_err(|e| VortexError::Parse(format!("invalid anytls link: {e}")))?;
    let (h, p) = uri_host_port_default(&u, 443)?;
    let q = query_map(&u);
    let pw = url_full_userinfo(&u);
    let mut o = serde_json::json!({
        "type": "anytls",
        "tag": "proxy",
        "server": h,
        "server_port": p,
        "password": pw,
    });
    if let Some(mut t) = singbox_tls_block(&q, true) {
        // sing-box 1.14 rejects `utls` on QUIC-based `tuic` outbounds.
        if let Some(obj) = t.as_object_mut() {
            obj.remove("utls");
        }
        o["tls"] = t;
    }
    if let Some(iv) = q
        .get("idle_session_check_interval")
        .filter(|s| !s.is_empty())
    {
        o["idle_session_check_interval"] = serde_json::json!(iv);
    }
    if let Some(to) = q.get("idle_session_timeout").filter(|s| !s.is_empty()) {
        o["idle_session_timeout"] = serde_json::json!(to);
    }
    if let Some(min_idle) = q
        .get("min_idle_session")
        .and_then(|s| s.parse::<u64>().ok())
    {
        o["min_idle_session"] = serde_json::json!(min_idle);
    }
    Ok((o, uri_fragment(&u, &h, p), format_host_port(&h, p)))
}

fn singbox_socks(l: &str) -> Result<(Value, String, String), VortexError> {
    let u = Url::parse(l).map_err(|e| VortexError::Parse(format!("invalid socks link: {e}")))?;
    let (h, p) = uri_host_port_default(&u, 1080)?;
    let ver = match u.scheme() {
        "socks4" => "4",
        "socks4a" => "4a",
        _ => "5",
    };
    let mut o = serde_json::json!({
        "type": "socks",
        "tag": "proxy",
        "server": h,
        "server_port": p,
        "version": ver,
    });
    if !u.username().is_empty() {
        o["username"] = serde_json::json!(pct_decode(u.username()));
    }
    if let Some(pw) = u.password().filter(|s| !s.is_empty()) {
        o["password"] = serde_json::json!(pct_decode(pw));
    }
    Ok((o, uri_fragment(&u, &h, p), format_host_port(&h, p)))
}

fn singbox_http(l: &str) -> Result<(Value, String, String), VortexError> {
    let norm = if let Some(rest) = l.strip_prefix("http-proxy://") {
        format!("http://{rest}")
    } else if let Some(rest) = l.strip_prefix("https-proxy://") {
        format!("https://{rest}")
    } else {
        l.to_string()
    };
    let u =
        Url::parse(&norm).map_err(|e| VortexError::Parse(format!("invalid http proxy: {e}")))?;
    let is_https = u.scheme() == "https";
    let (h, p) = uri_host_port_default(&u, if is_https { 443 } else { 8080 })?;
    let q = query_map(&u);
    let mut o = serde_json::json!({
        "type": "http",
        "tag": "proxy",
        "server": h,
        "server_port": p,
    });
    if !u.username().is_empty() {
        o["username"] = serde_json::json!(pct_decode(u.username()));
    }
    if let Some(pw) = u.password().filter(|s| !s.is_empty()) {
        o["password"] = serde_json::json!(pct_decode(pw));
    }
    if is_https {
        let mut tls = serde_json::json!({
            "enabled": true,
            "server_name": q.get("sni").cloned().unwrap_or_else(|| h.clone()),
        });
        if truthy_param(&q, &["insecure", "allowInsecure"]) {
            tls["insecure"] = serde_json::json!(true);
        }
        o["tls"] = tls;
    }
    Ok((o, uri_fragment(&u, &h, p), format_host_port(&h, p)))
}

/// Builds a sing-box outbound JSON object from a share URI or raw sing-box outbound JSON.
pub fn singbox_outbound_from_str(link: &str) -> Result<(Kind, Value, String, String), VortexError> {
    let trimmed = link.trim();
    if trimmed.starts_with('{')
        && let Ok(mut ob) = serde_json::from_str::<Value>(trimmed)
    {
        if ob.get("outbounds").is_some()
            && ob.get("type").is_none()
            && let Some(primary) = find_primary_singbox_outbound(&ob).cloned()
        {
            ob = primary;
        }
        let ty = ob["type"].as_str().unwrap_or("").to_ascii_lowercase();
        let k = map_singbox_kind(&ty).ok_or_else(|| {
            VortexError::Parse(format!("unsupported sing-box outbound type '{ty}'"))
        })?;
        let name = ob["tag"].as_str().unwrap_or("proxy").to_string();
        let srv = ob["server"].as_str().unwrap_or("");
        let port = json_u16_port(&ob["server_port"], 443);
        let server_str = format_host_port(srv, port);
        ob["tag"] = serde_json::json!("proxy");
        return Ok((k, ob, name, server_str));
    }
    let scheme = trimmed
        .split("://")
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let (k, (o, n, s)) = match scheme.as_str() {
        "vless" => (Kind::Vless, singbox_uri_proxy(trimmed, Kind::Vless)?),
        "trojan" => (Kind::Trojan, singbox_uri_proxy(trimmed, Kind::Trojan)?),
        "vmess" => (Kind::Vmess, singbox_vmess(trimmed)?),
        "ss" => (Kind::Ss, singbox_shadowsocks(trimmed)?),
        "hy2" | "hysteria2" => (Kind::Hy2, singbox_hy2(trimmed)?),
        "tuic" => (Kind::Tuic, singbox_tuic(trimmed)?),
        "anytls" => (Kind::AnyTls, singbox_anytls(trimmed)?),
        "socks" | "socks5" | "socks5h" | "socks4" | "socks4a" => {
            (Kind::Socks, singbox_socks(trimmed)?)
        }
        "http" | "https" | "http-proxy" | "https-proxy" => (Kind::Http, singbox_http(trimmed)?),
        _ => {
            return Err(VortexError::Parse(format!(
                "unsupported link scheme '{scheme}://'"
            )));
        }
    };
    Ok((k, o, n, s))
}
