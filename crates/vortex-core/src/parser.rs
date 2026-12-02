use crate::error::VortexError;
use crate::model::{Kind, Profile, Security, Transport};
use base64::{engine::general_purpose as b64_engine, Engine};
use percent_encoding::percent_decode_str;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::Path;
use url::Url;

/// Decodes standard or URL-safe base64 with flexible padding.
pub fn decode_base64_flexible(s: &str) -> Result<Vec<u8>, VortexError> {
    let clean = s.trim().replace(['\n', '\r', ' '], "");
    if clean.is_empty() {
        return Err(VortexError::Parse("Empty base64 payload".into()));
    }

    // Try standard base64
    if let Ok(data) = b64_engine::STANDARD.decode(&clean) {
        return Ok(data);
    }
    if let Ok(data) = b64_engine::STANDARD_NO_PAD.decode(&clean) {
        return Ok(data);
    }
    // Try URL-safe base64
    if let Ok(data) = b64_engine::URL_SAFE.decode(&clean) {
        return Ok(data);
    }
    if let Ok(data) = b64_engine::URL_SAFE_NO_PAD.decode(&clean) {
        return Ok(data);
    }

    // Attempt with manual padding
    let pad_len = (4 - (clean.len() % 4)) % 4;
    let padded = format!("{}{}", clean, "=".repeat(pad_len));
    if let Ok(data) = b64_engine::STANDARD.decode(&padded) {
        return Ok(data);
    }
    if let Ok(data) = b64_engine::URL_SAFE.decode(&padded) {
        return Ok(data);
    }

    Err(VortexError::Parse(format!(
        "Failed to decode base64 string (length {})",
        clean.len()
    )))
}

fn pct_decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().to_string()
}

/// Parses a VLESS share URL: vless://uuid@host:port?params#name
pub fn parse_vless(uri: &str) -> Result<Profile, VortexError> {
    let u = Url::parse(uri).map_err(|e| VortexError::Parse(format!("Invalid VLESS URL: {e}")))?;
    if u.scheme() != "vless" {
        return Err(VortexError::Parse(format!(
            "Expected vless:// scheme, got {}://",
            u.scheme()
        )));
    }
    let uuid = u.username();
    if uuid.is_empty() {
        return Err(VortexError::Parse(
            "VLESS link is missing UUID / credentials".into(),
        ));
    }
    let host = u
        .host_str()
        .ok_or_else(|| VortexError::Parse("VLESS link is missing host".into()))?;
    let port = u.port().unwrap_or(443);
    let name = u
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("VLESS · {host}"));

    let mut p = Profile::new("", name, Kind::Vless, format!("{host}:{port}"), uri.trim());
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses a VMess share link: vmess://base64(json)
/// Parses a VMess link: base64 JSON `vmess://eyJhZGQi...` or standard URI `vmess://uuid@host:port?...#name`.
pub fn parse_vmess(uri: &str) -> Result<Profile, VortexError> {
    let trimmed = uri.trim();
    let payload = trimmed
        .strip_prefix("vmess://")
        .ok_or_else(|| VortexError::Parse("Expected vmess:// prefix".into()))?;
    let payload_no_frag = payload.split('#').next().unwrap_or(payload);
    if let Ok(decoded) = decode_base64_flexible(payload_no_frag) {
        if let Ok(js_str) = String::from_utf8(decoded) {
            if let Ok(val) = serde_json::from_str::<Value>(&js_str) {
                if let Some(host) = val["add"].as_str().filter(|s| !s.is_empty()) {
                    let port = match &val["port"] {
                        Value::Number(n) => n.as_u64().unwrap_or(443) as u16,
                        Value::String(s) => s.parse::<u16>().unwrap_or(443),
                        _ => 443,
                    };
                    let name = val["ps"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("VMess Node")
                        .to_string();

                    let mut p =
                        Profile::new("", name, Kind::Vmess, format!("{host}:{port}"), trimmed);
                    derive_metadata_for_profile(&mut p);
                    return Ok(p);
                }
            }
        }
    }

    let u = Url::parse(trimmed)
        .map_err(|e| VortexError::Parse(format!("Invalid VMess link/JSON: {e}")))?;
    if u.username().trim().is_empty() || u.port().is_none() {
        return Err(VortexError::Parse(
            "VMess link must be valid base64 JSON or vmess://uuid@host:port".into(),
        ));
    }
    let host = u
        .host_str()
        .ok_or_else(|| VortexError::Parse("VMess URI missing host".into()))?
        .trim_matches(|c| c == '[' || c == ']');
    let port = u.port().unwrap_or(443);
    let name = u
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("VMess · {host}"));
    let mut p = Profile::new("", name, Kind::Vmess, format!("{host}:{port}"), trimmed);
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses a Trojan share URL: trojan://password@host:port?params#name
pub fn parse_trojan(uri: &str) -> Result<Profile, VortexError> {
    let u = Url::parse(uri).map_err(|e| VortexError::Parse(format!("Invalid Trojan URL: {e}")))?;
    if u.scheme() != "trojan" {
        return Err(VortexError::Parse(format!(
            "Expected trojan:// scheme, got {}://",
            u.scheme()
        )));
    }
    let password = u.username();
    if password.is_empty() {
        return Err(VortexError::Parse("Trojan link is missing password".into()));
    }
    let host = u
        .host_str()
        .ok_or_else(|| VortexError::Parse("Trojan link is missing host".into()))?;
    let port = u.port().unwrap_or(443);
    let name = u
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Trojan · {host}"));

    let mut p = Profile::new("", name, Kind::Trojan, format!("{host}:{port}"), uri.trim());
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses Shadowsocks link: ss://base64(method:password@host:port)#name or ss://base64(method:password)@host:port/?plugin=...#name
pub fn parse_shadowsocks(uri: &str) -> Result<Profile, VortexError> {
    let raw = uri
        .trim()
        .strip_prefix("ss://")
        .ok_or_else(|| VortexError::Parse("Expected ss:// prefix".into()))?;
    let (body, fragment) = match raw.split_once('#') {
        Some((b, f)) => (b, Some(pct_decode(f))),
        None => (raw, None),
    };
    let body_no_query = body
        .split_once('?')
        .map(|(b, _)| b)
        .unwrap_or(body)
        .trim_end_matches('/');

    let host_port_part = if let Some((_, hp)) = body_no_query.rsplit_once('@') {
        hp.to_string()
    } else {
        let decoded = decode_base64_flexible(body_no_query)?;
        let s = String::from_utf8(decoded)
            .map_err(|e| VortexError::Parse(format!("SS base64 not UTF-8: {e}")))?;
        let (_, hp) = s
            .rsplit_once('@')
            .ok_or_else(|| VortexError::Parse("SS format missing @ delimiter".into()))?;
        hp.split_once('?')
            .map(|(x, _)| x)
            .unwrap_or(hp)
            .trim_end_matches('/')
            .trim()
            .to_string()
    };

    let (host, port) = crate::ping::split_host_port(&host_port_part, 0)
        .filter(|(h, p)| !h.is_empty() && *p > 0)
        .ok_or_else(|| VortexError::Parse("SS link missing valid host:port".into()))?;
    let name = fragment
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("SS · {host}"));
    let server = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let mut p = Profile::new("", name, Kind::Ss, server, uri.trim());
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses Hysteria2 link: hy2://password@host:port?params#name or hysteria2://
pub fn parse_hysteria2(uri: &str) -> Result<Profile, VortexError> {
    let normalized = if uri.starts_with("hysteria2://") {
        uri.replacen("hysteria2://", "hy2://", 1)
    } else {
        uri.to_string()
    };
    let u = Url::parse(&normalized)
        .map_err(|e| VortexError::Parse(format!("Invalid Hysteria2 URL: {e}")))?;
    let host = u
        .host_str()
        .ok_or_else(|| VortexError::Parse("Hysteria2 link missing host".into()))?;
    let port = u.port().unwrap_or(443);
    let name = u
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("HY2 · {host}"));

    let mut p = Profile::new("", name, Kind::Hy2, format!("{host}:{port}"), uri.trim());
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses TUIC link: tuic://uuid:password@host:port?params#name
pub fn parse_tuic(uri: &str) -> Result<Profile, VortexError> {
    let u = Url::parse(uri).map_err(|e| VortexError::Parse(format!("Invalid TUIC URL: {e}")))?;
    let host = u
        .host_str()
        .ok_or_else(|| VortexError::Parse("TUIC link missing host".into()))?;
    let port = u.port().unwrap_or(443);
    let name = u
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("TUIC · {host}"));

    let mut p = Profile::new("", name, Kind::Tuic, format!("{host}:{port}"), uri.trim());
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses an AnyTLS share link: `anytls://password@host:port?sni=...#name`.
pub fn parse_anytls(uri: &str) -> Result<Profile, VortexError> {
    let u = Url::parse(uri.trim())
        .map_err(|e| VortexError::Parse(format!("Invalid AnyTLS URL: {e}")))?;
    if u.scheme() != "anytls" {
        return Err(VortexError::Parse(format!(
            "Expected anytls:// scheme, got {}://",
            u.scheme()
        )));
    }
    let host = u
        .host_str()
        .ok_or_else(|| VortexError::Parse("AnyTLS link missing host".into()))?
        .trim_matches(|c| c == '[' || c == ']');
    let port = u.port().unwrap_or(443);
    let name = u
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("AnyTLS · {host}"));
    let server = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut p = Profile::new("", name, Kind::AnyTls, server, uri.trim());
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses WireGuard or AmneziaWG configuration text.
pub fn parse_wireguard_conf(
    text: &str,
    default_name: Option<&str>,
) -> Result<Profile, VortexError> {
    if !text.contains("[Interface]") {
        return Err(VortexError::Parse(
            "WireGuard config missing [Interface] section".into(),
        ));
    }
    let is_awg = text.contains("Jc =")
        || text.contains("Jmin =")
        || text.contains("S1 =")
        || text.contains("H1 =");
    let kind = if is_awg { Kind::Awg } else { Kind::Wg };

    let mut endpoint = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("endpoint") {
                endpoint = v.trim().to_string();
                break;
            }
        }
    }

    let name = default_name.map(|s| s.to_string()).unwrap_or_else(|| {
        format!(
            "Config · {}",
            if is_awg { "AmneziaWG" } else { "WireGuard" }
        )
    });

    let mut p = Profile::new("", name, kind, endpoint, text.trim());
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses OpenVPN configuration text.
pub fn parse_openvpn_conf(text: &str, default_name: Option<&str>) -> Result<Profile, VortexError> {
    let mut server = String::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.first() == Some(&"remote") {
            if parts.len() >= 3 {
                let host = parts[1];
                let port = parts[2];
                server = format!("{host}:{port}");
                break;
            } else if parts.len() == 2 {
                let host = parts[1];
                server = format!("{host}:1194");
                break;
            }
        }
    }

    let name = default_name
        .map(|s| s.to_string())
        .unwrap_or_else(|| "Config · OpenVPN".to_string());

    let mut p = Profile::new("", name, Kind::Ovpn, server, text.trim());
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

fn is_singbox_infra_type(ty: &str) -> bool {
    matches!(ty, "direct" | "block" | "dns" | "selector" | "urltest")
}

fn is_xray_infra_protocol(proto: &str) -> bool {
    matches!(
        proto,
        "freedom" | "direct" | "blackhole" | "block" | "dns" | "loopback"
    )
}

fn extract_xray_outbound_endpoint(ob: &Value) -> (String, u16) {
    let settings = &ob["settings"];
    if let Some(vnext) = settings["vnext"].as_array().and_then(|a| a.first()) {
        let host = vnext["address"].as_str().unwrap_or("0.0.0.0").to_string();
        let port = vnext["port"].as_u64().unwrap_or(443) as u16;
        return (host, port);
    }
    if let Some(servers) = settings["servers"].as_array().and_then(|a| a.first()) {
        let host = servers["address"].as_str().unwrap_or("0.0.0.0").to_string();
        let port = servers["port"].as_u64().unwrap_or(443) as u16;
        return (host, port);
    }
    if let Some(host) = settings["address"].as_str() {
        let port = settings["port"].as_u64().unwrap_or(443) as u16;
        return (host.to_string(), port);
    }
    ("0.0.0.0".to_string(), 443)
}

fn find_primary_xray_outbound(val: &Value) -> Option<&Value> {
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

fn find_primary_singbox_outbound(val: &Value) -> Option<&Value> {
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
        "wireguard" => Some(Kind::Wg),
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
        || val["outbounds"]
            .as_array()
            .map(|arr| {
                arr.len() > 1
                    && arr.iter().any(|o| {
                        let ty = o["type"].as_str().unwrap_or("");
                        is_singbox_infra_type(ty)
                            || o.get("detour")
                                .and_then(|d| d.as_str())
                                .map(|s| !s.is_empty())
                                .unwrap_or(false)
                    })
            })
            .unwrap_or(false);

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
                let port = o["server_port"].as_u64().unwrap_or(443);
                Some(format!("{srv}:{port}"))
            })
            .unwrap_or_else(|| "127.0.0.1:1080".into());

        let mut p = Profile::new("", name, kind, endpoint, json_text.trim());
        p.engine = crate::model::CoreEngine::SingBox;
        p.backend_type = Some("sing-box".into());
        p.payload_kind = crate::model::ProfilePayloadKind::CustomConfig;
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
        let kind = map_singbox_kind(ob_type).unwrap_or(Kind::Vless);
        let tag = ob["tag"].as_str().unwrap_or("sing-box");
        let server = ob["server"].as_str().unwrap_or("");
        let port = ob["server_port"].as_u64().unwrap_or(443);
        let endpoint = if !server.is_empty() {
            format!("{server}:{port}")
        } else {
            "0.0.0.0:443".into()
        };

        let data = serde_json::to_string_pretty(&ob).unwrap_or_default();
        let mut p = Profile::new("", tag, kind, endpoint, data);
        p.engine = crate::model::CoreEngine::SingBox;
        p.backend_type = Some("sing-box".into());
        p.payload_kind = crate::model::ProfilePayloadKind::CustomOutbound;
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
        || val["outbounds"]
            .as_array()
            .map(|arr| {
                arr.len() > 1
                    && arr.iter().any(|o| {
                        let proto = o["protocol"].as_str().unwrap_or("").to_ascii_lowercase();
                        is_xray_infra_protocol(&proto)
                            || !o["settings"]["fragment"].is_null()
                            || !o["settings"]["noises"].is_null()
                            || o["streamSettings"]["sockopt"]["dialerProxy"]
                                .as_str()
                                .map(|s| !s.is_empty())
                                .unwrap_or(false)
                    })
            })
            .unwrap_or(false);

    if is_full_config {
        let primary = find_primary_xray_outbound(&val);
        let (host, port) = primary
            .map(extract_xray_outbound_endpoint)
            .unwrap_or_else(|| ("127.0.0.1".into(), 1080));
        let endpoint = format!("{host}:{port}");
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
        p.engine = crate::model::CoreEngine::Xray;
        p.backend_type = Some("xray".into());
        p.payload_kind = crate::model::ProfilePayloadKind::CustomConfig;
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

        let endpoint = format!("{host}:{port}");
        let data = serde_json::to_string_pretty(&ob).unwrap_or_default();
        let mut p = Profile::new("", tag, kind, endpoint, data);
        p.engine = crate::model::CoreEngine::Xray;
        p.backend_type = Some("xray".into());
        p.payload_kind = crate::model::ProfilePayloadKind::CustomOutbound;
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

fn query_map(u: &Url) -> std::collections::HashMap<String, String> {
    u.query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn truthy_param(q: &std::collections::HashMap<String, String>, keys: &[&str]) -> bool {
    keys.iter()
        .any(|k| q.get(*k).map(|v| v == "1" || v == "true").unwrap_or(false))
}

fn singbox_tls_block(
    q: &std::collections::HashMap<String, String>,
    default_on: bool,
) -> Option<Value> {
    let sec = q
        .get("security")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(if default_on { "tls" } else { "none" });
    if sec != "tls" && sec != "reality" {
        return None;
    }
    let mut t = serde_json::json!({"enabled": true});
    if let Some(s) = q
        .get("sni")
        .or_else(|| q.get("peer"))
        .filter(|s| !s.is_empty())
    {
        t["server_name"] = serde_json::json!(s);
    }
    if let Some(a) = q.get("alpn").filter(|s| !s.is_empty()) {
        t["alpn"] = serde_json::json!(a.split(',').collect::<Vec<_>>());
    }
    if truthy_param(q, &["allowInsecure", "insecure", "allow_insecure"]) {
        t["insecure"] = serde_json::json!(true);
    }
    let fp = q
        .get("fp")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| (sec == "reality").then(|| "chrome".to_string()));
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

fn singbox_transport_block(
    q: &std::collections::HashMap<String, String>,
) -> Result<Option<Value>, VortexError> {
    let ty = q.get("type").map(String::as_str).unwrap_or("tcp");
    let path = q.get("path").cloned().unwrap_or_default();
    let host = q.get("host").filter(|s| !s.is_empty()).cloned();
    let norm = |p: &str| {
        if p.is_empty() {
            "/".to_string()
        } else {
            p.to_string()
        }
    };
    Ok(match ty {
        "" | "tcp" | "raw" | "none" => None,
        "ws" | "websocket" => {
            let (p, ed) = match path.split_once("?ed=") {
                Some((a, e)) => (a.to_string(), e.parse::<u32>().ok()),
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
            let sn = q.get("serviceName").cloned().unwrap_or_default();
            Some(serde_json::json!({"type": "grpc", "service_name": sn}))
        }
        "http" | "h2" => {
            let p = norm(&path);
            let mut t = serde_json::json!({"type": "http", "path": p});
            if let Some(h) = host {
                t["host"] = serde_json::json!(h.split(',').collect::<Vec<_>>());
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
        "xhttp" | "splithttp" => {
            return Err(VortexError::Parse(
                "transport 'xhttp'/'splithttp' is not supported by sing-box (requires Xray)".into(),
            ))
        }
        other => {
            return Err(VortexError::Parse(format!(
                "transport '{other}' is not supported by sing-box outbound builder"
            )))
        }
    })
}

fn uri_host_port(u: &Url) -> Result<(String, u16), VortexError> {
    let h = u
        .host_str()
        .ok_or_else(|| VortexError::Parse("link has no host".into()))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let p = u
        .port()
        .ok_or_else(|| VortexError::Parse("link has no port".into()))?;
    Ok((h, p))
}

fn uri_fragment(u: &Url, h: &str, p: u16) -> String {
    u.fragment()
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{h}:{p}"))
}

fn singbox_uri_proxy(l: &str, kind: Kind) -> Result<(Value, String, String), VortexError> {
    let u = Url::parse(l).map_err(|e| VortexError::Parse(format!("invalid link: {e}")))?;
    let (h, p) = uri_host_port(&u)?;
    let q = query_map(&u);
    let user = pct_decode(u.username());
    let mut o = if kind == Kind::Vless {
        serde_json::json!({
            "type": "vless", "tag": "proxy", "server": h, "server_port": p,
            "uuid": user, "packet_encoding": "xudp"
        })
    } else {
        serde_json::json!({
            "type": "trojan", "tag": "proxy", "server": h, "server_port": p,
            "password": user
        })
    };
    if kind == Kind::Vless {
        if let Some(f) = q.get("flow").filter(|s| !s.is_empty()) {
            o["flow"] = serde_json::json!(f);
        }
    }
    if let Some(t) = singbox_tls_block(&q, kind == Kind::Trojan) {
        o["tls"] = t;
    }
    if let Some(t) = singbox_transport_block(&q)? {
        o["transport"] = t;
    }
    Ok((o, uri_fragment(&u, &h, p), format!("{h}:{p}")))
}

fn singbox_vmess(l: &str) -> Result<(Value, String, String), VortexError> {
    let body = l
        .strip_prefix("vmess://")
        .ok_or_else(|| VortexError::Parse("expected vmess://".into()))?;
    let body = body.split('#').next().unwrap_or(body);
    if let Ok(raw) = decode_base64_flexible(body) {
        if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
            let s = |k: &str| -> String {
                match &v[k] {
                    Value::String(x) => x.clone(),
                    Value::Number(n) => n.to_string(),
                    _ => String::new(),
                }
            };
            let h = s("add");
            let port: u16 = s("port")
                .parse()
                .map_err(|_| VortexError::Parse("vmess: bad port".into()))?;
            let scy = if s("scy").is_empty() {
                "auto".to_string()
            } else {
                s("scy")
            };
            let mut o = serde_json::json!({
                "type": "vmess", "tag": "proxy", "server": h, "server_port": port,
                "uuid": s("id"), "security": scy, "alter_id": s("aid").parse::<u32>().unwrap_or(0),
            });
            let mut q = std::collections::HashMap::new();
            let net = s("net");
            q.insert("type".into(), net.clone());
            q.insert("path".into(), s("path"));
            q.insert("host".into(), s("host"));
            if net == "grpc" {
                q.insert("serviceName".into(), s("path"));
            }
            q.insert(
                "security".into(),
                if s("tls") == "tls" {
                    "tls".into()
                } else {
                    "none".into()
                },
            );
            q.insert("sni".into(), s("sni"));
            q.insert("alpn".into(), s("alpn"));
            q.insert("fp".into(), s("fp"));
            if let Some(t) = singbox_tls_block(&q, false) {
                o["tls"] = t;
            }
            if let Some(t) = singbox_transport_block(&q)? {
                o["transport"] = t;
            }
            let name = if s("ps").is_empty() {
                format!("{h}:{port}")
            } else {
                s("ps")
            };
            return Ok((o, name, format!("{h}:{port}")));
        }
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
        let ui = if ui.contains(':') {
            pct_decode(ui)
        } else {
            let decoded = decode_base64_flexible(&pct_decode(ui))?;
            String::from_utf8(decoded)
                .map_err(|e| VortexError::Parse(format!("bad ss userinfo: {e}")))?
        };
        (ui, hp.to_string())
    } else {
        let d = decode_base64_flexible(rest)?;
        let s =
            String::from_utf8(d).map_err(|e| VortexError::Parse(format!("bad ss base64: {e}")))?;
        let (ui, hp) = s
            .rsplit_once('@')
            .ok_or_else(|| VortexError::Parse("bad ss link".into()))?;
        (ui.to_string(), hp.to_string())
    };
    let (method, pass) = userinfo
        .split_once(':')
        .ok_or_else(|| VortexError::Parse("bad ss credentials".into()))?;
    let (h, p) = crate::ping::split_host_port(&hostport, 0)
        .filter(|(h, p)| !h.is_empty() && *p > 0)
        .ok_or_else(|| VortexError::Parse("bad ss host:port".into()))?;
    let port = p;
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
    let sv = format!("{h}:{port}");
    Ok((o, if name.is_empty() { sv.clone() } else { name }, sv))
}

fn singbox_hy2(l: &str) -> Result<(Value, String, String), VortexError> {
    let l2 = l.replacen("hy2://", "hysteria2://", 1);
    let u = Url::parse(&l2).map_err(|e| VortexError::Parse(format!("invalid hy2 link: {e}")))?;
    let h = u
        .host_str()
        .ok_or_else(|| VortexError::Parse("link has no host".into()))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = u.port().unwrap_or(443);
    let pass = match u.password() {
        Some(pw) => format!("{}:{}", pct_decode(u.username()), pct_decode(pw)),
        None => pct_decode(u.username()),
    };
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
    if let Some(m) = q.get("mport").filter(|s| !s.is_empty()) {
        o["server_ports"] = serde_json::json!(m
            .split(',')
            .map(|x| x.replace('-', ":"))
            .collect::<Vec<_>>());
        if let Some(m) = o.as_object_mut() {
            m.remove("server_port");
        }
    }
    Ok((o, uri_fragment(&u, &h, port), format!("{h}:{port}")))
}

fn singbox_tuic(l: &str) -> Result<(Value, String, String), VortexError> {
    let u = Url::parse(l).map_err(|e| VortexError::Parse(format!("invalid tuic link: {e}")))?;
    let (h, p) = uri_host_port(&u)?;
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
    if let Some(t) = singbox_tls_block(&q, true) {
        o["tls"] = t;
    }
    Ok((o, uri_fragment(&u, &h, p), format!("{h}:{p}")))
}

fn singbox_anytls(l: &str) -> Result<(Value, String, String), VortexError> {
    let u = Url::parse(l).map_err(|e| VortexError::Parse(format!("invalid anytls link: {e}")))?;
    let h = u
        .host_str()
        .ok_or_else(|| VortexError::Parse("link has no host".into()))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let p = u.port().unwrap_or(443);
    let q = query_map(&u);
    let pw = if u.username().is_empty() {
        pct_decode(u.password().unwrap_or(""))
    } else {
        pct_decode(u.username())
    };
    let mut o = serde_json::json!({
        "type": "anytls",
        "tag": "proxy",
        "server": h,
        "server_port": p,
        "password": pw,
    });
    if let Some(t) = singbox_tls_block(&q, true) {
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
    let sv = if h.contains(':') {
        format!("[{h}]:{p}")
    } else {
        format!("{h}:{p}")
    };
    Ok((o, uri_fragment(&u, &h, p), sv))
}

/// Builds a sing-box outbound JSON object from a share URI or raw sing-box outbound JSON.
pub fn singbox_outbound_from_str(link: &str) -> Result<(Kind, Value, String, String), VortexError> {
    let trimmed = link.trim();
    if trimmed.starts_with('{') {
        if let Ok(mut ob) = serde_json::from_str::<Value>(trimmed) {
            // If a full sing-box config was passed, extract its primary outbound for inspection
            if ob.get("outbounds").is_some() && ob.get("type").is_none() {
                if let Some(primary) = find_primary_singbox_outbound(&ob).cloned() {
                    ob = primary;
                }
            }
            let ty = ob["type"].as_str().unwrap_or("").to_ascii_lowercase();
            let k = map_singbox_kind(&ty).ok_or_else(|| {
                VortexError::Parse(format!("unsupported sing-box outbound type '{ty}'"))
            })?;
            let name = ob["tag"].as_str().unwrap_or("proxy").to_string();
            let srv = ob["server"].as_str().unwrap_or("");
            let port = ob["server_port"].as_u64().unwrap_or(443);
            let server_str = format!("{srv}:{port}");
            ob["tag"] = serde_json::json!("proxy");
            return Ok((k, ob, name, server_str));
        }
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
        _ => {
            return Err(VortexError::Parse(format!(
                "unsupported link scheme '{scheme}://'"
            )))
        }
    };
    Ok((k, o, n, s))
}

/// Derives Transport, Security, and other metadata from the PARSED config text/data.
/// Never guesses from the protocol name alone. If it cannot be determined, uses Unknown (`--`).
pub fn derive_metadata_for_profile(p: &mut Profile) {
    let data = p.data.trim();
    if data.is_empty() {
        p.transport = Transport::Unknown;
        p.security = Security::Unknown;
        return;
    }

    // 1. VLESS share link
    if data.starts_with("vless://") {
        if let Ok(u) = Url::parse(data) {
            let q: std::collections::HashMap<String, String> = u
                .query_pairs()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            p.port = u.port().or(Some(443));
            let net = q
                .get("type")
                .or_else(|| q.get("network"))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            p.transport = match net.as_str() {
                "xhttp" | "splithttp" => Transport::Xhttp,
                "xdrive" => Transport::Xdrive,
                "tcp" | "raw" | "" => Transport::Tcp,
                "ws" | "websocket" => Transport::Ws,
                "grpc" => Transport::Grpc,
                "h2" | "http" => Transport::H2,
                "httpupgrade" => Transport::HttpUpgrade,
                "quic" => Transport::Quic,
                _ => Transport::Unknown,
            };
            let sec = q
                .get("security")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            p.security = match sec.as_str() {
                "reality" => Security::Reality,
                "tls" => Security::Tls,
                "none" | "" => Security::None,
                _ => Security::Unknown,
            };
            p.sni = q.get("sni").or_else(|| q.get("peer")).cloned();
            p.alpn = q.get("alpn").cloned();
            p.obfs = q.get("obfs").cloned();
            p.flow = q.get("flow").cloned();
            p.fingerprint = q.get("fp").cloned();
            p.reality_public_key = q.get("pbk").cloned();
            p.reality_short_id = q.get("sid").cloned();
            p.reality_spider_x = q.get("spx").cloned();
            p.ech = q.get("ech").cloned();
            p.pinned_peer_cert = q.get("pinnedPeerCertificateChainSha256").cloned();
            let enc_pq = q
                .get("encryption")
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                .cloned();
            p.post_quantum = q.get("pq").cloned().or(enc_pq);
            p.fragment = q.get("fragment").or_else(|| q.get("frag")).cloned();

            if matches!(p.transport, Transport::Xhttp | Transport::Xdrive)
                || p.post_quantum.is_some()
                || p.fragment.is_some()
                || q.get("extra").map(|s| !s.is_empty()).unwrap_or(false)
            {
                p.engine = crate::model::CoreEngine::Xray;
                p.backend_type = Some("xray".into());
            }
            return;
        }
    }

    // 2. VMess share link
    if let Some(payload) = data.strip_prefix("vmess://") {
        let payload = payload.split('#').next().unwrap_or(payload);
        if let Ok(decoded) = decode_base64_flexible(payload) {
            if let Ok(val) = serde_json::from_slice::<Value>(&decoded) {
                let port = match &val["port"] {
                    Value::Number(n) => n.as_u64().map(|x| x as u16),
                    Value::String(s) => s.parse::<u16>().ok(),
                    _ => None,
                };
                if let Some(port) = port {
                    p.port = Some(port);
                }
                let net = val["net"].as_str().unwrap_or("tcp").to_ascii_lowercase();
                p.transport = match net.as_str() {
                    "tcp" | "raw" | "" | "none" => Transport::Tcp,
                    "ws" => Transport::Ws,
                    "grpc" => Transport::Grpc,
                    "h2" | "http" => Transport::H2,
                    "httpupgrade" => Transport::HttpUpgrade,
                    "xhttp" | "splithttp" => Transport::Xhttp,
                    "xdrive" => Transport::Xdrive,
                    "quic" => Transport::Quic,
                    _ => Transport::Unknown,
                };
                if matches!(p.transport, Transport::Xhttp | Transport::Xdrive) {
                    p.engine = crate::model::CoreEngine::Xray;
                    p.backend_type = Some("xray".into());
                }
                let tls = val["tls"].as_str().unwrap_or("none").to_ascii_lowercase();
                p.security = match tls.as_str() {
                    "tls" => Security::Tls,
                    "reality" => Security::Reality,
                    "none" | "" => Security::None,
                    _ => Security::None,
                };
                p.sni = val["sni"]
                    .as_str()
                    .or_else(|| val["host"].as_str())
                    .map(String::from);
                p.alpn = val["alpn"].as_str().map(String::from);
                return;
            }
        }
        if let Ok(u) = Url::parse(data) {
            let q: std::collections::HashMap<String, String> = u
                .query_pairs()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            p.port = u.port().or(Some(443));
            let net = q
                .get("type")
                .or_else(|| q.get("network"))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            p.transport = match net.as_str() {
                "tcp" | "raw" | "" => Transport::Tcp,
                "ws" => Transport::Ws,
                "grpc" => Transport::Grpc,
                "h2" | "http" => Transport::H2,
                "httpupgrade" => Transport::HttpUpgrade,
                "xhttp" | "splithttp" => Transport::Xhttp,
                "xdrive" => Transport::Xdrive,
                _ => Transport::Unknown,
            };
            if matches!(p.transport, Transport::Xhttp | Transport::Xdrive) {
                p.engine = crate::model::CoreEngine::Xray;
                p.backend_type = Some("xray".into());
            }
            let sec = q
                .get("security")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            p.security = match sec.as_str() {
                "tls" => Security::Tls,
                "reality" => Security::Reality,
                "none" | "" => Security::None,
                _ => Security::None,
            };
            p.sni = q.get("sni").or_else(|| q.get("host")).cloned();
            p.alpn = q.get("alpn").cloned();
            p.fragment = q.get("fragment").or_else(|| q.get("frag")).cloned();
            if p.fragment.is_some() {
                p.engine = crate::model::CoreEngine::Xray;
                p.backend_type = Some("xray".into());
            }
            return;
        }
    }

    // 3. Trojan share link
    if data.starts_with("trojan://") {
        if let Ok(u) = Url::parse(data) {
            let q: std::collections::HashMap<String, String> = u
                .query_pairs()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            p.port = u.port().or(Some(443));
            let net = q
                .get("type")
                .or_else(|| q.get("network"))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            p.transport = match net.as_str() {
                "tcp" | "raw" | "" => Transport::Tcp,
                "ws" | "websocket" => Transport::Ws,
                "grpc" => Transport::Grpc,
                "h2" | "http" => Transport::H2,
                "httpupgrade" => Transport::HttpUpgrade,
                "xhttp" | "splithttp" => Transport::Xhttp,
                "xdrive" => Transport::Xdrive,
                _ => Transport::Unknown,
            };
            if matches!(p.transport, Transport::Xhttp | Transport::Xdrive) {
                p.engine = crate::model::CoreEngine::Xray;
                p.backend_type = Some("xray".into());
            }
            let sec = q
                .get("security")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "tls".to_string());
            p.security = match sec.as_str() {
                "reality" => Security::Reality,
                "none" => Security::None,
                _ => Security::Tls,
            };
            p.sni = q.get("sni").or_else(|| q.get("peer")).cloned();
            p.alpn = q.get("alpn").cloned();
            p.fragment = q.get("fragment").or_else(|| q.get("frag")).cloned();
            if p.fragment.is_some() {
                p.engine = crate::model::CoreEngine::Xray;
                p.backend_type = Some("xray".into());
            }
            return;
        }
    }

    // 4. Hysteria 2 share link
    if data.starts_with("hy2://") || data.starts_with("hysteria2://") {
        let norm = if data.starts_with("hysteria2://") {
            data.replacen("hysteria2://", "hy2://", 1)
        } else {
            data.to_string()
        };
        if let Ok(u) = Url::parse(&norm) {
            let q: std::collections::HashMap<String, String> = u
                .query_pairs()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            p.transport = Transport::Quic;
            p.security = Security::Tls;
            p.tls_version = Some("1.3".into());
            p.alpn = Some("h3".into());
            p.port = u.port().or(Some(443));
            p.sni = q.get("sni").cloned();
            p.obfs = q
                .get("obfs")
                .filter(|s| !s.is_empty() && *s != "none")
                .cloned();
            return;
        }
    }

    // 5. TUIC share link
    if data.starts_with("tuic://") {
        if let Ok(u) = Url::parse(data) {
            let q: std::collections::HashMap<String, String> = u
                .query_pairs()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            p.transport = Transport::Quic;
            p.security = Security::Tls;
            p.alpn = Some("h3".into());
            p.port = u.port().or(Some(443));
            p.sni = q.get("sni").cloned();
            return;
        }
    }

    // 5b. AnyTLS share link
    if data.starts_with("anytls://") {
        if let Ok(u) = Url::parse(data) {
            let q: std::collections::HashMap<String, String> = u
                .query_pairs()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            p.transport = Transport::Tcp;
            p.security = Security::Tls;
            p.port = u.port().or(Some(443));
            p.sni = q.get("sni").or_else(|| q.get("servername")).cloned();
            p.alpn = q.get("alpn").filter(|s| !s.is_empty()).cloned();
            p.fingerprint = q.get("fp").cloned();
            return;
        }
    }

    // 6. Shadowsocks share link
    if data.starts_with("ss://") {
        let query_part = data
            .split_once('?')
            .map(|(_, q)| q.split('#').next().unwrap_or(q))
            .unwrap_or("");
        let q: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(query_part.as_bytes())
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        let plugin = q
            .get("plugin")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let is_udp = q
            .get("udp")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(false)
            || q.get("uot").map(|v| v == "1").unwrap_or(false)
            || q.get("mode").map(|v| v.contains("udp")).unwrap_or(false);

        if is_udp {
            p.transport = Transport::Udp;
        } else if plugin.contains("mode=websocket") || plugin.contains("websocket") {
            p.transport = Transport::Ws;
        } else {
            p.transport = Transport::Tcp;
        }

        if plugin.contains("obfs=tls") || (plugin.contains("tls") && !plugin.contains("tls=none")) {
            p.security = Security::Tls;
            if plugin.contains("obfs=tls") {
                p.obfs = Some("tls".into());
            }
        } else {
            p.security = Security::None;
            if plugin.contains("obfs=http") {
                p.obfs = Some("http".into());
            }
        }
        if p.port.is_none() {
            p.port = p
                .server
                .rsplit_once(':')
                .and_then(|(_, s)| s.split('/').next().unwrap_or("").parse().ok());
        }
        return;
    }

    // 7. WireGuard / AmneziaWG
    if data.contains("[Interface]") {
        p.transport = Transport::Udp;
        p.security = Security::None;
        if data.contains("Jc =")
            || data.contains("Jmin =")
            || data.contains("S1 =")
            || data.contains("H1 =")
        {
            p.obfs = Some("amnezia".into());
        }
        for l in data.lines() {
            let t = l.trim();
            if let Some((k, v)) = t.split_once('=') {
                if k.trim().eq_ignore_ascii_case("endpoint") {
                    if let Some((_, prt)) = v.trim().rsplit_once(':') {
                        p.port = prt.trim().parse::<u16>().ok();
                    }
                }
            }
        }
        return;
    }

    // 8. OpenVPN
    if data
        .lines()
        .any(|l| l.trim_start().starts_with("remote ") || l.trim_start().starts_with("proto "))
    {
        let mut found_proto = false;
        let mut remote_proto: Option<Transport> = None;
        for l in data.lines() {
            let t = l.trim();
            if let Some(rest) = t.strip_prefix("proto ") {
                found_proto = true;
                let val = rest.trim().to_ascii_lowercase();
                if val.starts_with("udp") {
                    p.transport = Transport::Udp;
                } else if val.starts_with("tcp") {
                    p.transport = Transport::Tcp;
                } else {
                    p.transport = Transport::Unknown;
                }
            } else if t.starts_with("remote ") {
                let parts: Vec<&str> = t.split_whitespace().collect();
                if parts.len() >= 3 && p.port.is_none() {
                    p.port = parts[2].parse::<u16>().ok();
                }
                if parts.len() >= 4 && remote_proto.is_none() {
                    let proto = parts[3].to_ascii_lowercase();
                    if proto.starts_with("udp") {
                        remote_proto = Some(Transport::Udp);
                    } else if proto.starts_with("tcp") {
                        remote_proto = Some(Transport::Tcp);
                    }
                }
            }
        }
        if !found_proto {
            p.transport = remote_proto.unwrap_or(Transport::Unknown);
        }

        if data.contains("tls-client")
            || data.contains("tls-auth")
            || data.contains("tls-crypt")
            || data.contains("ca ")
            || data.contains("<ca>")
        {
            p.security = Security::Tls;
        } else if data.contains("secret ") {
            p.security = Security::None;
        } else {
            p.security = Security::Unknown;
        }
        return;
    }

    // 9. JSON config or outbound (sing-box or Xray)
    if let Ok(val) = serde_json::from_str::<Value>(data) {
        let is_xray = val.get("protocol").is_some()
            || val.get("streamSettings").is_some()
            || val.get("routing").is_some()
            || val.get("policy").is_some()
            || val["outbounds"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .any(|o| o.get("protocol").is_some() || o.get("streamSettings").is_some())
                })
                .unwrap_or(false);

        let is_full = val.get("inbounds").is_some()
            || val.get("routing").is_some()
            || val.get("route").is_some()
            || val.get("dns").is_some()
            || val.get("experimental").is_some()
            || val.get("policy").is_some();

        if p.payload_kind == crate::model::ProfilePayloadKind::Structured {
            p.payload_kind = if is_full {
                crate::model::ProfilePayloadKind::CustomConfig
            } else {
                crate::model::ProfilePayloadKind::CustomOutbound
            };
        }

        let ob_opt = if is_xray {
            find_primary_xray_outbound(&val)
        } else {
            find_primary_singbox_outbound(&val)
        };
        let Some(ob) = ob_opt else {
            p.transport = Transport::Unknown;
            p.security = Security::Unknown;
            return;
        };

        // Handle Xray outbound: has "protocol" and optionally "streamSettings"
        if let Some(proto) = ob.get("protocol").and_then(|v| v.as_str()) {
            p.engine = crate::model::CoreEngine::Xray;
            p.backend_type = Some("xray".into());
            if let Some(stream) = ob.get("streamSettings") {
                let net = stream["network"]
                    .as_str()
                    .or_else(|| stream["transport"].as_str())
                    .unwrap_or("tcp");
                p.transport = match net {
                    "ws" => Transport::Ws,
                    "grpc" => Transport::Grpc,
                    "xhttp" | "splithttp" => Transport::Xhttp,
                    "xdrive" => Transport::Xdrive,
                    "http" | "h2" => Transport::H2,
                    "httpupgrade" => Transport::HttpUpgrade,
                    "quic" => Transport::Quic,
                    "kcp" => Transport::Udp,
                    "tcp" | "raw" | "" => Transport::Tcp,
                    _ => Transport::Unknown,
                };

                let sec = stream["security"].as_str().unwrap_or("none");
                p.security = match sec {
                    "reality" => Security::Reality,
                    "tls" => Security::Tls,
                    "none" | "" => Security::None,
                    _ => Security::Unknown,
                };

                if sec == "reality" {
                    let r = &stream["realitySettings"];
                    p.sni = r["serverName"].as_str().map(String::from);
                    p.reality_public_key = r["publicKey"]
                        .as_str()
                        .or_else(|| r["password"].as_str())
                        .map(String::from);
                    p.reality_short_id = r["shortId"].as_str().map(String::from);
                    p.reality_spider_x = r["spiderX"].as_str().map(String::from);
                    p.fingerprint = r["fingerprint"].as_str().map(String::from);
                } else if sec == "tls" {
                    let t = &stream["tlsSettings"];
                    p.sni = t["serverName"].as_str().map(String::from);
                    p.fingerprint = t["fingerprint"].as_str().map(String::from);
                    p.ech = t["echConfig"].as_str().map(String::from);
                    p.post_quantum = t["cipherSuites"].as_str().map(String::from);
                    if let Some(arr) = t["alpn"].as_array() {
                        let alpns: Vec<String> = arr
                            .iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect();
                        if !alpns.is_empty() {
                            p.alpn = Some(alpns.join(","));
                        }
                    }
                }
            } else {
                p.transport = match proto {
                    "hysteria2" => Transport::Quic,
                    "wireguard" => Transport::Udp,
                    _ => Transport::Tcp,
                };
                p.security = match proto {
                    "trojan" | "hysteria2" => Security::Tls,
                    _ => Security::None,
                };
            }

            if p.port.is_none() {
                let (_, ep_port) = extract_xray_outbound_endpoint(ob);
                p.port = Some(ep_port);
            }
            return;
        }

        if p.engine == crate::model::CoreEngine::Auto {
            p.engine = crate::model::CoreEngine::SingBox;
        }
        let ty = ob["type"].as_str().unwrap_or("");
        p.port = ob["server_port"].as_u64().map(|p| p as u16);
        match ty {
            "hysteria2" => {
                p.transport = Transport::Quic;
                p.security = Security::Tls;
                p.tls_version = Some("1.3".into());
                p.alpn = Some("h3".into());
                p.obfs = ob["obfs"]["type"].as_str().map(String::from);
                p.sni = ob["tls"]["server_name"].as_str().map(String::from);
            }
            "wireguard" => {
                p.transport = Transport::Udp;
                p.security = Security::None;
            }
            "tuic" => {
                p.transport = Transport::Quic;
                p.security = Security::Tls;
                p.alpn = Some("h3".into());
                p.sni = ob["tls"]["server_name"].as_str().map(String::from);
            }
            "anytls" => {
                p.transport = Transport::Tcp;
                p.security = Security::Tls;
                p.sni = ob["tls"]["server_name"].as_str().map(String::from);
                if let Some(arr) = ob["tls"]["alpn"].as_array() {
                    let alpns: Vec<String> = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect();
                    if !alpns.is_empty() {
                        p.alpn = Some(alpns.join(","));
                    }
                }
            }
            "vless" | "vmess" | "trojan" => {
                let tr = ob["transport"]["type"].as_str().unwrap_or("tcp");
                p.transport = match tr {
                    "ws" => Transport::Ws,
                    "grpc" => Transport::Grpc,
                    "http" | "h2" => Transport::H2,
                    "httpupgrade" => Transport::HttpUpgrade,
                    "xhttp" | "splithttp" => Transport::Xhttp,
                    "quic" => Transport::Quic,
                    "tcp" | "" => Transport::Tcp,
                    _ => Transport::Unknown,
                };
                if ob["tls"]["reality"]["enabled"].as_bool() == Some(true) {
                    p.security = Security::Reality;
                } else if ob["tls"]["enabled"].as_bool() == Some(true) || ty == "trojan" {
                    p.security = Security::Tls;
                } else {
                    p.security = Security::None;
                }
                p.sni = ob["tls"]["server_name"].as_str().map(String::from);
                if let Some(arr) = ob["tls"]["alpn"].as_array() {
                    let alpns: Vec<String> = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect();
                    if !alpns.is_empty() {
                        p.alpn = Some(alpns.join(","));
                    }
                }
            }
            "shadowsocks" => {
                let net = ob["network"].as_str().unwrap_or("tcp");
                p.transport = if net.contains("udp") {
                    Transport::Udp
                } else {
                    Transport::Tcp
                };
                p.security = Security::None;
            }
            _ => {
                p.transport = Transport::Unknown;
                p.security = Security::Unknown;
            }
        }
        return;
    }

    // Fallback: cannot determine
    p.transport = Transport::Unknown;
    p.security = Security::Unknown;
}

/// Strip unquoted `# comment` suffix from a YAML value slice.
fn strip_yaml_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut depth_brace = 0usize;
    let mut depth_bracket = 0usize;
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single && (idx == 0 || bytes[idx - 1] != b'\\') => in_double = !in_double,
            b'{' if !in_single && !in_double => depth_brace += 1,
            b'}' if !in_single && !in_double => depth_brace = depth_brace.saturating_sub(1),
            b'[' if !in_single && !in_double => depth_bracket += 1,
            b']' if !in_single && !in_double => depth_bracket = depth_bracket.saturating_sub(1),
            b'#' if !in_single
                && !in_double
                && depth_brace == 0
                && depth_bracket == 0
                && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) =>
            {
                return s[..idx].trim();
            }
            _ => {}
        }
    }
    s.trim()
}

/// Split top-level comma-separated YAML flow elements respecting quotes and nested brackets/braces.
fn split_yaml_flow_items(inner: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
    let bytes = inner.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single && (idx == 0 || bytes[idx - 1] != b'\\') => in_double = !in_double,
            b'{' | b'[' if !in_single && !in_double => depth += 1,
            b'}' | b']' if !in_single && !in_double => depth = depth.saturating_sub(1),
            b',' if !in_single && !in_double && depth == 0 => {
                items.push(inner[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < inner.len() {
        let tail = inner[start..].trim();
        if !tail.is_empty() {
            items.push(tail);
        }
    }
    items
}

/// Split `key: value` at the first colon outside quotes/brackets/braces followed by space or end.
fn split_yaml_kv(line: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single && (idx == 0 || bytes[idx - 1] != b'\\') => in_double = !in_double,
            b'{' | b'[' if !in_single && !in_double => depth += 1,
            b'}' | b']' if !in_single && !in_double => depth = depth.saturating_sub(1),
            b':' if !in_single && !in_double && depth == 0 => {
                let next = bytes.get(idx + 1).copied();
                if next.is_none() || next == Some(b' ') || next == Some(b'\t') {
                    return Some((line[..idx].trim(), line[idx + 1..].trim()));
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_yaml_scalar(s: &str) -> Value {
    let s = strip_yaml_comment(s);
    if s.is_empty() || s == "null" || s == "~" {
        return Value::Null;
    }
    if s.starts_with('[') && s.ends_with(']') {
        let items: Vec<Value> = split_yaml_flow_items(&s[1..s.len().saturating_sub(1)])
            .into_iter()
            .map(parse_yaml_scalar)
            .filter(|v| !v.is_null())
            .collect();
        return Value::Array(items);
    }
    if s.starts_with('{') && s.ends_with('}') {
        if let Ok(v) = serde_json::from_str::<Value>(s) {
            return v;
        }
        let mut obj = serde_json::Map::new();
        for entry in split_yaml_flow_items(&s[1..s.len().saturating_sub(1)]) {
            if let Some((k, v)) = split_yaml_kv(entry) {
                let key = k.trim_matches(|c| c == '"' || c == '\'').to_string();
                obj.insert(key, parse_yaml_scalar(v));
            }
        }
        return Value::Object(obj);
    }
    let unquoted = s.trim_matches(|c| c == '"' || c == '\'');
    if unquoted.eq_ignore_ascii_case("true") {
        return Value::Bool(true);
    }
    if unquoted.eq_ignore_ascii_case("false") {
        return Value::Bool(false);
    }
    if let Ok(n) = unquoted.parse::<i64>() {
        return Value::Number(n.into());
    }
    if let Ok(n) = unquoted.parse::<u64>() {
        return Value::Number(n.into());
    }
    Value::String(unquoted.to_string())
}

fn parse_yaml_map(lines: &[&str]) -> Value {
    if lines.len() == 1 {
        let only = strip_yaml_comment(lines[0]);
        if only.starts_with('{') && only.ends_with('}') {
            return parse_yaml_scalar(only);
        }
    }
    let mut map_res = serde_json::Map::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if let Some((k, v)) = split_yaml_kv(trimmed) {
            let key = k.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
            let v_str = strip_yaml_comment(v);
            if v_str.is_empty() {
                let parent_indent = line.len() - line.trim_start().len();
                let mut child_lines = Vec::new();
                let mut j = i + 1;
                while j < lines.len() {
                    let next_line = lines[j];
                    let nt = next_line.trim();
                    if !nt.is_empty() && !nt.starts_with('#') {
                        let next_indent = next_line.len() - next_line.trim_start().len();
                        if next_indent <= parent_indent {
                            break;
                        }
                        child_lines.push(next_line);
                    }
                    j += 1;
                }
                if !child_lines.is_empty() {
                    if child_lines
                        .iter()
                        .any(|cl| cl.trim().starts_with("- ") || cl.trim() == "-")
                    {
                        let mut arr = Vec::new();
                        for cl in &child_lines {
                            let ct = cl.trim();
                            if let Some(rest) = ct.strip_prefix("- ") {
                                arr.push(parse_yaml_scalar(rest));
                            }
                        }
                        map_res.insert(key, Value::Array(arr));
                    } else {
                        map_res.insert(key, parse_yaml_map(&child_lines));
                    }
                    i = j;
                    continue;
                } else {
                    map_res.insert(key, Value::Null);
                }
            } else {
                map_res.insert(key, parse_yaml_scalar(v_str));
            }
        }
        i += 1;
    }
    Value::Object(map_res)
}

fn clash_tls_block(
    map: &serde_json::Map<String, Value>,
    force_enabled: bool,
    default_alpn: Option<&[&str]>,
) -> Option<Value> {
    let is_tls = force_enabled
        || map.get("tls").and_then(|v| v.as_bool()).unwrap_or(false)
        || map.contains_key("reality-opts");
    if !is_tls {
        return None;
    }
    let mut tls = serde_json::Map::new();
    tls.insert("enabled".into(), serde_json::json!(true));
    if let Some(sni) = map
        .get("servername")
        .or_else(|| map.get("sni"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        tls.insert("server_name".into(), serde_json::json!(sni));
    }
    if let Some(insecure) = map.get("skip-cert-verify").and_then(|v| v.as_bool()) {
        if insecure {
            tls.insert("insecure".into(), serde_json::json!(true));
        }
    }
    if let Some(alpn) = map.get("alpn") {
        tls.insert("alpn".into(), alpn.clone());
    } else if let Some(def) = default_alpn {
        tls.insert("alpn".into(), serde_json::json!(def));
    }
    if let Some(fp) = map
        .get("client-fingerprint")
        .or_else(|| map.get("fingerprint"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        tls.insert(
            "utls".into(),
            serde_json::json!({ "enabled": true, "fingerprint": fp }),
        );
    }
    if let Some(reality) = map.get("reality-opts").and_then(|v| v.as_object()) {
        let mut r_obj = serde_json::Map::new();
        r_obj.insert("enabled".into(), serde_json::json!(true));
        if let Some(pk) = reality.get("public-key").and_then(|v| v.as_str()) {
            r_obj.insert("public_key".into(), serde_json::json!(pk));
        }
        if let Some(sid) = reality.get("short-id").and_then(|v| v.as_str()) {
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
                if let Some(p) = ws_opts.get("path").and_then(|v| v.as_str()) {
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
            if let Some(grpc_opts) = map.get("grpc-opts").and_then(|v| v.as_object()) {
                if let Some(s) = grpc_opts.get("grpc-service-name").and_then(|v| v.as_str()) {
                    tr.insert("service_name".into(), serde_json::json!(s));
                }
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
                if let Some(p) = ws_opts.get("path").and_then(|v| v.as_str()) {
                    tr.insert("path".into(), serde_json::json!(p));
                }
                if let Some(h) = ws_opts
                    .get("headers")
                    .and_then(|v| v.as_object())
                    .and_then(|hdr| hdr.get("Host").or_else(|| hdr.get("host")))
                    .and_then(|v| v.as_str())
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

enum ClashParsedProxy {
    SingBox(Kind, Value, String, String),
    RawWireGuard(String, String, String),
}

fn clash_wg_to_ini(map: &serde_json::Map<String, Value>, endpoint: &str) -> String {
    let mut lines = vec!["[Interface]".to_string()];
    if let Some(pk) = map.get("private-key").and_then(|v| v.as_str()) {
        lines.push(format!("PrivateKey = {pk}"));
    }
    let mut addrs = Vec::new();
    if let Some(ip) = map.get("ip").and_then(|v| v.as_str()) {
        addrs.push(if ip.contains('/') {
            ip.to_string()
        } else {
            format!("{ip}/32")
        });
    }
    if let Some(ipv6) = map.get("ipv6").and_then(|v| v.as_str()) {
        addrs.push(if ipv6.contains('/') {
            ipv6.to_string()
        } else {
            format!("{ipv6}/128")
        });
    }
    if !addrs.is_empty() {
        lines.push(format!("Address = {}", addrs.join(", ")));
    }
    if let Some(mtu) = map.get("mtu").and_then(|v| v.as_u64()) {
        lines.push(format!("MTU = {mtu}"));
    }
    if let Some(dns) = map.get("dns") {
        if let Some(arr) = dns.as_array() {
            let list: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            if !list.is_empty() {
                lines.push(format!("DNS = {}", list.join(", ")));
            }
        } else if let Some(s) = dns.as_str() {
            lines.push(format!("DNS = {s}"));
        }
    }
    lines.push(String::new());
    lines.push("[Peer]".to_string());
    if let Some(pub_key) = map.get("public-key").and_then(|v| v.as_str()) {
        lines.push(format!("PublicKey = {pub_key}"));
    }
    if let Some(psk) = map
        .get("pre-shared-key")
        .or_else(|| map.get("preshared-key"))
        .and_then(|v| v.as_str())
    {
        lines.push(format!("PresharedKey = {psk}"));
    }
    lines.push(format!("Endpoint = {endpoint}"));
    lines.push("AllowedIPs = 0.0.0.0/0, ::/0".to_string());
    lines.join("\n")
}

fn clash_proxy_to_profile_payload(proxy: &Value) -> Option<ClashParsedProxy> {
    let map = proxy.as_object()?;
    let name = map
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("proxy")
        .to_string();
    let p_type = map
        .get("type")
        .and_then(|v| v.as_str())?
        .to_ascii_lowercase();
    let server = map
        .get("server")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let port = map.get("port").and_then(|v| v.as_u64()).unwrap_or(443) as u16;
    if server.is_empty() {
        return None;
    }
    let endpoint = if server.contains(':') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    };

    if p_type == "wireguard" {
        return Some(ClashParsedProxy::RawWireGuard(
            name,
            endpoint.clone(),
            clash_wg_to_ini(map, &endpoint),
        ));
    }

    let (kind, sb_type) = match p_type.as_str() {
        "vless" => (Kind::Vless, "vless"),
        "vmess" => (Kind::Vmess, "vmess"),
        "trojan" => (Kind::Trojan, "trojan"),
        "ss" | "shadowsocks" => (Kind::Ss, "shadowsocks"),
        "hysteria2" | "hy2" => (Kind::Hy2, "hysteria2"),
        "tuic" => (Kind::Tuic, "tuic"),
        "anytls" => (Kind::AnyTls, "anytls"),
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
            if let Some(uuid) = map.get("uuid").and_then(|v| v.as_str()) {
                ob_obj.insert("uuid".into(), serde_json::json!(uuid));
            }
            if let Some(flow) = map.get("flow").and_then(|v| v.as_str()) {
                if !flow.is_empty() {
                    ob_obj.insert("flow".into(), serde_json::json!(flow));
                }
            }
            if let Some(tls) = clash_tls_block(map, false, None) {
                ob_obj.insert("tls".into(), tls);
            }
            if let Some(tr) = clash_transport_block(map) {
                ob_obj.insert("transport".into(), tr);
            }
        }
        Kind::Vmess => {
            if let Some(uuid) = map.get("uuid").and_then(|v| v.as_str()) {
                ob_obj.insert("uuid".into(), serde_json::json!(uuid));
            }
            let cipher = map.get("cipher").and_then(|v| v.as_str()).unwrap_or("auto");
            ob_obj.insert("security".into(), serde_json::json!(cipher));
            let alter_id = map.get("alterId").and_then(|v| v.as_u64()).unwrap_or(0);
            ob_obj.insert("alter_id".into(), serde_json::json!(alter_id));
            if let Some(tls) = clash_tls_block(map, false, None) {
                ob_obj.insert("tls".into(), tls);
            }
            if let Some(tr) = clash_transport_block(map) {
                ob_obj.insert("transport".into(), tr);
            }
        }
        Kind::Trojan => {
            if let Some(pw) = map.get("password").and_then(|v| v.as_str()) {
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
                .and_then(|v| v.as_str())
            {
                ob_obj.insert("password".into(), serde_json::json!(pw));
            }
            if let Some(tls) = clash_tls_block(map, true, Some(&["h3"])) {
                ob_obj.insert("tls".into(), tls);
            }
            if let Some(obfs) = map.get("obfs").and_then(|v| v.as_str()) {
                let mut obfs_map = serde_json::Map::new();
                obfs_map.insert("type".into(), serde_json::json!(obfs));
                if let Some(opw) = map.get("obfs-password").and_then(|v| v.as_str()) {
                    obfs_map.insert("password".into(), serde_json::json!(opw));
                }
                ob_obj.insert("obfs".into(), Value::Object(obfs_map));
            }
        }
        Kind::Ss => {
            if let Some(m) = map.get("cipher").and_then(|v| v.as_str()) {
                ob_obj.insert("method".into(), serde_json::json!(m));
            }
            if let Some(pw) = map.get("password").and_then(|v| v.as_str()) {
                ob_obj.insert("password".into(), serde_json::json!(pw));
            }
            if let Some(pl) = map.get("plugin").and_then(|v| v.as_str()) {
                let (sb_plugin, opts_str) = format_clash_ss_plugin(pl, map.get("plugin-opts"));
                ob_obj.insert("plugin".into(), serde_json::json!(sb_plugin));
                if let Some(opts) = opts_str {
                    ob_obj.insert("plugin_opts".into(), serde_json::json!(opts));
                }
            }
        }
        Kind::Tuic => {
            if let Some(uuid) = map.get("uuid").and_then(|v| v.as_str()) {
                ob_obj.insert("uuid".into(), serde_json::json!(uuid));
            }
            if let Some(pw) = map.get("password").and_then(|v| v.as_str()) {
                ob_obj.insert("password".into(), serde_json::json!(pw));
            }
            if let Some(cc) = map.get("congestion-controller").and_then(|v| v.as_str()) {
                ob_obj.insert("congestion_controller".into(), serde_json::json!(cc));
            }
            if let Some(tls) = clash_tls_block(map, true, None) {
                ob_obj.insert("tls".into(), tls);
            }
        }
        Kind::AnyTls => {
            if let Some(pw) = map.get("password").and_then(|v| v.as_str()) {
                ob_obj.insert("password".into(), serde_json::json!(pw));
            }
            if let Some(iv) = map
                .get("idle-session-check-interval")
                .and_then(|v| v.as_u64())
            {
                ob_obj.insert(
                    "idle_session_check_interval".into(),
                    serde_json::json!(format!("{iv}s")),
                );
            }
            if let Some(to) = map.get("idle-session-timeout").and_then(|v| v.as_u64()) {
                ob_obj.insert(
                    "idle_session_timeout".into(),
                    serde_json::json!(format!("{to}s")),
                );
            }
            if let Some(min_idle) = map.get("min-idle-session").and_then(|v| v.as_u64()) {
                ob_obj.insert("min_idle_session".into(), serde_json::json!(min_idle));
            }
            if let Some(tls) = clash_tls_block(map, true, None) {
                ob_obj.insert("tls".into(), tls);
            }
        }
        _ => return None,
    }

    Some(ClashParsedProxy::SingBox(kind, ob, name, endpoint))
}

/// Parses a Clash or Mihomo YAML configuration containing a `proxies:` block into Profiles.
pub fn parse_clash_yaml(text: &str) -> Result<Vec<Profile>, VortexError> {
    let mut proxies_lines = Vec::new();
    let mut in_proxies = false;
    let mut base_indent = 0;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        if trimmed == "proxies:" || trimmed.starts_with("proxies:") {
            in_proxies = true;
            base_indent = line.len() - line.trim_start().len();
            continue;
        }
        if in_proxies {
            let curr_indent = line.len() - line.trim_start().len();
            if curr_indent <= base_indent && !trimmed.starts_with('-') {
                break;
            }
            proxies_lines.push(line);
        }
    }

    // Find the indentation of the first proxy list item (`- `)
    let item_indent = proxies_lines
        .iter()
        .find(|l| l.trim().starts_with("- "))
        .map(|l| l.len() - l.trim_start().len());

    let Some(item_indent) = item_indent else {
        return Err(VortexError::Parse("No proxies found in Clash YAML".into()));
    };

    let mut items = Vec::new();
    let mut curr_item: Vec<&str> = Vec::new();

    for line in proxies_lines {
        let trimmed = line.trim();
        let curr_indent = line.len() - line.trim_start().len();
        if trimmed.starts_with("- ") && curr_indent == item_indent {
            if !curr_item.is_empty() {
                items.push(curr_item);
                curr_item = Vec::new();
            }
            if let Some(pos) = line.find("- ") {
                curr_item.push(&line[pos + 2..]);
            }
        } else if !curr_item.is_empty() {
            curr_item.push(line);
        }
    }
    if !curr_item.is_empty() {
        items.push(curr_item);
    }

    let mut profiles = Vec::new();
    for item_lines in items {
        let map_val = parse_yaml_map(&item_lines);
        match clash_proxy_to_profile_payload(&map_val) {
            Some(ClashParsedProxy::SingBox(kind, ob, name, endpoint)) => {
                let data = serde_json::to_string_pretty(&ob).unwrap_or_default();
                let mut p = Profile::new("", &name, kind, endpoint, data);
                p.engine = crate::model::CoreEngine::SingBox;
                p.backend_type = Some("sing-box".into());
                p.payload_kind = crate::model::ProfilePayloadKind::CustomOutbound;
                derive_metadata_for_profile(&mut p);
                profiles.push(p);
            }
            Some(ClashParsedProxy::RawWireGuard(name, endpoint, ini)) => {
                let mut p = Profile::new("", &name, Kind::Wg, endpoint, ini);
                derive_metadata_for_profile(&mut p);
                profiles.push(p);
            }
            None => {}
        }
    }

    if profiles.is_empty() {
        return Err(VortexError::Parse(
            "No valid supported proxies found in Clash YAML".into(),
        ));
    }

    Ok(profiles)
}

/// Parses an Amnezia vpn:// payload.
pub fn parse_amnezia(uri: &str) -> Result<Vec<Profile>, VortexError> {
    let raw_b64 = uri
        .strip_prefix("vpn://")
        .ok_or_else(|| VortexError::Parse("Expected vpn:// prefix".into()))?;
    let raw = decode_base64_flexible(raw_b64)?;
    if raw.len() < 5 {
        return Err(VortexError::Parse(
            "Amnezia payload too short (< 5 bytes)".into(),
        ));
    }

    let mut js = String::new();
    flate2::read::ZlibDecoder::new(&raw[4..])
        .read_to_string(&mut js)
        .map_err(|e| VortexError::Parse(format!("Failed to decompress Amnezia payload: {e}")))?;

    let v: Value = serde_json::from_str(&js)
        .map_err(|e| VortexError::Parse(format!("Invalid Amnezia JSON payload: {e}")))?;

    let desc = v["description"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("amnezia")
        .to_string();
    let mut profiles = vec![];

    if let Some(containers) = v["containers"].as_array() {
        for c in containers {
            let cname = c["container"].as_str().unwrap_or("");
            let (key, kind) = if cname.contains("awg") {
                ("awg", Kind::Awg)
            } else if cname == "amnezia-wireguard" {
                ("wireguard", Kind::Wg)
            } else if cname == "amnezia-openvpn" {
                ("openvpn", Kind::Ovpn)
            } else {
                continue;
            };

            let lc = c[key]["last_config"].as_str().unwrap_or("");
            if lc.is_empty() {
                continue;
            }

            let cfg = serde_json::from_str::<Value>(lc)
                .ok()
                .and_then(|j| j["config"].as_str().map(String::from))
                .unwrap_or_else(|| lc.to_string());

            let name = format!("{desc} · {}", kind.tag());
            let prof = if kind == Kind::Ovpn {
                parse_openvpn_conf(&cfg, Some(&name))?
            } else {
                parse_wireguard_conf(&cfg, Some(&name))?
            };
            profiles.push(prof);
        }
    }

    if profiles.is_empty() {
        return Err(VortexError::Parse(
            "No supported VPN containers in Amnezia payload".into(),
        ));
    }

    Ok(profiles)
}

/// Decodes QR code image from file path using pure-Rust rqrr (with zbarimg fallback).
pub fn parse_qr_image(path: &Path) -> Result<Vec<Profile>, VortexError> {
    if let Ok(dyn_img) = image::open(path) {
        let img = dyn_img.to_luma8();
        let mut prepared = rqrr::PreparedImage::prepare(img);
        let grids = prepared.detect_grids();
        for grid in grids {
            let mut bytes = Vec::new();
            if grid.decode_to(&mut bytes).is_ok() && !bytes.is_empty() {
                let content = String::from_utf8_lossy(&bytes).to_string();
                return parse_any(&content);
            }
        }
    }

    if let Ok(out) = std::process::Command::new("zbarimg")
        .args(["-q", "--raw"])
        .arg(path)
        .output()
    {
        if out.status.success() {
            let content = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !content.is_empty() {
                return parse_any(&content);
            }
        }
    }

    Err(VortexError::Parse(format!(
        "No QR code detected in image {:?}",
        path
    )))
}

/// Parses clipboard content (either text passed in or queried from system tools).
pub fn parse_clipboard(text: &str) -> Result<Vec<Profile>, VortexError> {
    let clean = text.trim();
    if clean.is_empty() {
        return Err(VortexError::Parse("Clipboard is empty".into()));
    }
    parse_any(clean)
}

fn expand_tilde_path(s: &str) -> std::path::PathBuf {
    if let Some(rest) = s.strip_prefix("~/") {
        crate::store::user_home().join(rest)
    } else {
        std::path::PathBuf::from(s)
    }
}

fn parse_json_auto(trimmed: &str) -> Result<Vec<Profile>, VortexError> {
    if trimmed.starts_with('[') {
        let arr: Vec<Value> = serde_json::from_str(trimmed)
            .map_err(|e| VortexError::Parse(format!("Invalid JSON array: {e}")))?;
        let mut profiles = Vec::new();
        for item in arr {
            if let Some(s) = item.as_str() {
                if let Ok(mut p) = parse_any(s) {
                    profiles.append(&mut p);
                }
            } else if item.is_object() {
                let text = serde_json::to_string(&item).unwrap_or_default();
                if let Ok(mut p) = parse_json_auto(&text) {
                    profiles.append(&mut p);
                }
            }
        }
        if !profiles.is_empty() {
            return Ok(profiles);
        }
        return Err(VortexError::Parse(
            "JSON array contained no supported profiles".into(),
        ));
    }

    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| VortexError::Parse(format!("Invalid JSON configuration: {e}")))?;

    let is_xray = val.get("protocol").is_some()
        || val.get("routing").is_some()
        || val.get("policy").is_some()
        || val.get("streamSettings").is_some()
        || val["outbounds"]
            .as_array()
            .map(|a| {
                a.iter()
                    .any(|o| o.get("protocol").is_some() || o.get("streamSettings").is_some())
            })
            .unwrap_or(false);

    let is_singbox = val.get("type").is_some()
        || val.get("route").is_some()
        || val.get("experimental").is_some()
        || val["outbounds"]
            .as_array()
            .map(|a| a.iter().any(|o| o.get("type").is_some()))
            .unwrap_or(false);

    if is_xray && !is_singbox {
        return parse_xray_json(trimmed);
    }
    if is_singbox && !is_xray {
        return parse_singbox_json(trimmed);
    }
    if let Ok(profiles) = parse_xray_json(trimmed) {
        return Ok(profiles);
    }
    parse_singbox_json(trimmed)
}

/// General entry point that automatically detects and parses any input format.
pub fn parse_any(input: &str) -> Result<Vec<Profile>, VortexError> {
    let trimmed = input.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return Err(VortexError::Parse("Input is empty".into()));
    }

    // 1. File path check (supports ~/ expansion)
    let expanded = expand_tilde_path(trimmed);
    if expanded.exists() && expanded.is_file() {
        let ext = expanded
            .extension()
            .and_then(|x| x.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let stem = expanded
            .file_stem()
            .and_then(|x| x.to_str())
            .map(String::from);

        if matches!(
            ext.as_str(),
            "png" | "jpg" | "jpeg" | "webp" | "bmp" | "gif" | "tiff"
        ) {
            return parse_qr_image(&expanded);
        }

        let content = fs::read_to_string(&expanded)?;
        match ext.as_str() {
            "conf" => {
                if content.contains("[Interface]") {
                    return Ok(vec![parse_wireguard_conf(&content, stem.as_deref())?]);
                }
            }
            "ovpn" => {
                let dir = expanded.parent().unwrap_or_else(|| Path::new("."));
                let inlined = inline_ovpn_assets(&content, dir);
                return Ok(vec![parse_openvpn_conf(&inlined, stem.as_deref())?]);
            }
            "yaml" | "yml" => {
                if let Ok(clash_profiles) = parse_clash_yaml(&content) {
                    if !clash_profiles.is_empty() {
                        return Ok(clash_profiles);
                    }
                }
            }
            "json" => {
                let mut profiles = parse_json_auto(content.trim())?;
                if profiles.len() == 1 {
                    if let Some(st) = stem {
                        if profiles[0].name == "Xray Config"
                            || profiles[0].name == "sing-box Config"
                        {
                            profiles[0].name = st;
                        }
                    }
                }
                return Ok(profiles);
            }
            _ => {}
        }
        let mut profiles = parse_any(&content)?;
        if profiles.len() == 1 {
            if let Some(st) = stem {
                if profiles[0].name.starts_with("Config ·")
                    || profiles[0].name == "Xray Config"
                    || profiles[0].name == "sing-box Config"
                {
                    profiles[0].name = st;
                }
            }
        }
        return Ok(profiles);
    }

    // 2. URI Scheme checks
    if trimmed.starts_with("vless://") {
        return Ok(vec![parse_vless(trimmed)?]);
    }
    if trimmed.starts_with("vmess://") {
        return Ok(vec![parse_vmess(trimmed)?]);
    }
    if trimmed.starts_with("trojan://") {
        return Ok(vec![parse_trojan(trimmed)?]);
    }
    if trimmed.starts_with("ss://") {
        return Ok(vec![parse_shadowsocks(trimmed)?]);
    }
    if trimmed.starts_with("hy2://") || trimmed.starts_with("hysteria2://") {
        return Ok(vec![parse_hysteria2(trimmed)?]);
    }
    if trimmed.starts_with("tuic://") {
        return Ok(vec![parse_tuic(trimmed)?]);
    }
    if trimmed.starts_with("anytls://") {
        return Ok(vec![parse_anytls(trimmed)?]);
    }
    if trimmed.starts_with("vpn://") {
        return parse_amnezia(trimmed);
    }

    // 3. Raw Config Checks
    if trimmed.contains("[Interface]") {
        return Ok(vec![parse_wireguard_conf(trimmed, None)?]);
    }
    if trimmed
        .lines()
        .any(|l| l.trim_start().starts_with("remote "))
    {
        return Ok(vec![parse_openvpn_conf(trimmed, None)?]);
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_json_auto(trimmed);
    }
    if trimmed.contains("proxies:") {
        if let Ok(clash_profiles) = parse_clash_yaml(trimmed) {
            if !clash_profiles.is_empty() {
                return Ok(clash_profiles);
            }
        }
    }

    // 4. Base64 multi-link list (e.g. subscription body)
    if let Ok(decoded) = decode_base64_flexible(trimmed) {
        if let Ok(text) = String::from_utf8(decoded) {
            let t_trimmed = text.trim();
            if t_trimmed.starts_with('{') || t_trimmed.starts_with('[') {
                if let Ok(list) = parse_json_auto(t_trimmed) {
                    return Ok(list);
                }
            }
            if t_trimmed.contains("proxies:") {
                if let Ok(clash_profiles) = parse_clash_yaml(t_trimmed) {
                    if !clash_profiles.is_empty() {
                        return Ok(clash_profiles);
                    }
                }
            }
            let mut list = vec![];
            for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                if let Ok(mut sub_profiles) = parse_any(line) {
                    list.append(&mut sub_profiles);
                }
            }
            if !list.is_empty() {
                return Ok(list);
            }
        }
    }

    // 5. Plain line-delimited or whitespace-separated links
    if trimmed.contains('\n') || trimmed.split_whitespace().count() > 1 {
        let mut list = vec![];
        let iter: Vec<&str> = if trimmed.contains('\n') {
            trimmed
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect()
        } else {
            trimmed.split_whitespace().collect()
        };
        for item in iter {
            if let Ok(mut sub_profiles) = parse_any(item) {
                list.append(&mut sub_profiles);
            }
        }
        if !list.is_empty() {
            return Ok(list);
        }
    }

    Err(VortexError::Parse(format!(
        "Unrecognized configuration format or link: '{}'",
        if trimmed.len() > 60 {
            &trimmed[..60]
        } else {
            trimmed
        }
    )))
}

fn inline_ovpn_assets(text: &str, dir: &Path) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let key = it.next().unwrap_or("");
        let tag = match key {
            "ca" | "cert" | "key" | "tls-crypt" | "tls-auth" | "crl-verify" => key,
            _ => "",
        };
        if !tag.is_empty() {
            if let Some(f) = it.next() {
                if let Ok(c) = fs::read_to_string(dir.join(f)) {
                    out += &format!("<{tag}>\n{}\n</{tag}>\n", c.trim());
                    if tag == "tls-auth" {
                        if let Some(d) = it.next() {
                            out += &format!("key-direction {d}\n");
                        }
                    }
                    continue;
                }
            }
        }
        out += line;
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CoreEngine, ProfilePayloadKind};

    #[test]
    fn test_parse_vless_reality() {
        let uri = "vless://b6a03649-61f4-41aa-a51b-402c3cc6c547@203.0.113.7:443?security=reality&sni=example.com&pbk=1234567890abcdef1234567890abcdef1234567890a&type=grpc#Frankfurt%20Reality";
        let p = parse_vless(uri).unwrap();
        assert_eq!(p.kind, Kind::Vless);
        assert_eq!(p.server, "203.0.113.7:443");
        assert_eq!(p.name, "Frankfurt Reality");
        assert_eq!(p.transport, Transport::Grpc);
        assert_eq!(p.security, Security::Reality);
        assert_eq!(p.display_transport(), "TCP+gRPC");
        assert_eq!(p.sni.as_deref(), Some("example.com"));
        assert_eq!(p.port, Some(443));
    }

    #[test]
    fn test_parse_vless_reality_tcp() {
        let uri = "vless://b6a03649-61f4-41aa-a51b-402c3cc6c547@203.0.113.7:443?security=reality&sni=example.com&pbk=1234567890abcdef1234567890abcdef1234567890a&type=tcp#Frankfurt%20Reality%20TCP";
        let p = parse_vless(uri).unwrap();
        assert_eq!(p.kind, Kind::Vless);
        assert_eq!(p.transport, Transport::Tcp);
        assert_eq!(p.security, Security::Reality);
        assert_eq!(p.display_transport(), "TCP+Reality");
        assert_eq!(p.sni.as_deref(), Some("example.com"));
        assert_eq!(p.port, Some(443));
    }

    #[test]
    fn test_parse_vless_ws() {
        let uri = "vless://b6a03649-61f4-41aa-a51b-402c3cc6c547@cdn.example.com:443?type=ws&security=tls&sni=cdn.example.com#VlessWS";
        let p = parse_vless(uri).unwrap();
        assert_eq!(p.kind, Kind::Vless);
        assert_eq!(p.transport, Transport::Ws);
        assert_eq!(p.security, Security::Tls);
        assert_eq!(p.display_transport(), "TCP+WS");
        assert_eq!(p.sni.as_deref(), Some("cdn.example.com"));
    }

    #[test]
    fn test_parse_vmess_fixture() {
        let vmess_json = r#"{"v":"2","ps":"Tokyo VMess","add":"198.51.100.20","port":443,"id":"a1b2c3d4-e5f6-7890-abcd-ef1234567890","aid":0,"net":"ws","type":"none","host":"cdn.example.com","path":"/vmess","tls":"tls"}"#;
        let b64 = b64_engine::STANDARD.encode(vmess_json);
        let link = format!("vmess://{b64}");
        let p = parse_vmess(&link).unwrap();
        assert_eq!(p.kind, Kind::Vmess);
        assert_eq!(p.name, "Tokyo VMess");
        assert_eq!(p.server, "198.51.100.20:443");
        assert_eq!(p.transport, Transport::Ws);
        assert_eq!(p.security, Security::Tls);
        assert_eq!(p.display_transport(), "TCP+WS");
        assert_eq!(p.port, Some(443));
    }

    #[test]
    fn test_parse_trojan_fixture() {
        let link =
            "trojan://secret_password_123@trojan.node.net:443?sni=trojan.node.net#London%20Trojan";
        let p = parse_trojan(link).unwrap();
        assert_eq!(p.kind, Kind::Trojan);
        assert_eq!(p.name, "London Trojan");
        assert_eq!(p.server, "trojan.node.net:443");
        assert_eq!(p.transport, Transport::Tcp);
        assert_eq!(p.security, Security::Tls);
        assert_eq!(p.display_transport(), "TCP");
        assert_eq!(p.port, Some(443));
    }

    #[test]
    fn test_parse_shadowsocks_sip002() {
        // chacha20-ietf-poly1305:mypassword
        let b64 = b64_engine::STANDARD.encode("chacha20-ietf-poly1305:mypassword");
        let link = format!("ss://{b64}@198.51.100.30:8388#Singapore%20SS");
        let p = parse_shadowsocks(&link).unwrap();
        assert_eq!(p.kind, Kind::Ss);
        assert_eq!(p.name, "Singapore SS");
        assert_eq!(p.server, "198.51.100.30:8388");
        assert_eq!(p.transport, Transport::Tcp);
        assert_eq!(p.display_transport(), "TCP");
        assert_eq!(p.port, Some(8388));
    }

    #[test]
    fn test_parse_shadowsocks_udp_flag() {
        let b64 = b64_engine::STANDARD.encode("aes-128-gcm:mypassword");
        let link = format!("ss://{b64}@198.51.100.30:8388?udp=1#Singapore%20UDP");
        let p = parse_shadowsocks(&link).unwrap();
        assert_eq!(p.kind, Kind::Ss);
        assert_eq!(p.transport, Transport::Udp);
        assert_eq!(p.display_transport(), "UDP");
    }

    #[test]
    fn test_parse_hysteria2_fixture() {
        let link = "hy2://auth_token@hy2.example.com:8443?sni=hy2.example.com#Hysteria2%20Fast";
        let p = parse_hysteria2(link).unwrap();
        assert_eq!(p.kind, Kind::Hy2);
        assert_eq!(p.name, "Hysteria2 Fast");
        assert_eq!(p.server, "hy2.example.com:8443");
        assert_eq!(p.transport, Transport::Quic);
        assert_eq!(p.display_transport(), "UDP/QUIC");
        assert_eq!(p.security, Security::Tls);
        assert_eq!(p.port, Some(8443));
    }

    #[test]
    fn test_parse_hysteria2_salamander_obfs() {
        let link = "hy2://auth_token@hy2.example.com:8443?obfs=salamander&obfs-password=supersecretpassword123#SalamanderNode";
        let p = parse_hysteria2(link).unwrap();
        assert_eq!(p.kind, Kind::Hy2);
        assert_eq!(p.transport, Transport::Quic);
        assert_eq!(p.display_transport(), "UDP/QUIC");
        assert_eq!(p.obfs.as_deref(), Some("salamander"));
        // Ensure secret password is never leaked into obfs
        assert_ne!(p.obfs.as_deref(), Some("supersecretpassword123"));
    }

    #[test]
    fn test_parse_wireguard_fixture() {
        let conf = "[Interface]\nPrivateKey = aW52YWxpZA==\nAddress = 10.0.0.2/24\n[Peer]\nEndpoint = 192.0.2.1:51820\nPublicKey = cHVibGlj\n";
        let p = parse_wireguard_conf(conf, Some("Home WG")).unwrap();
        assert_eq!(p.kind, Kind::Wg);
        assert_eq!(p.name, "Home WG");
        assert_eq!(p.server, "192.0.2.1:51820");
        assert_eq!(p.transport, Transport::Udp);
        assert_eq!(p.display_transport(), "UDP");
        assert_eq!(p.security, Security::None);
        assert_eq!(p.port, Some(51820));
    }

    #[test]
    fn test_parse_openvpn_fixture() {
        let conf = "client\ndev tun\nremote 192.0.2.2 1194\nproto udp\n";
        let p = parse_openvpn_conf(conf, Some("Office OVPN")).unwrap();
        assert_eq!(p.kind, Kind::Ovpn);
        assert_eq!(p.name, "Office OVPN");
        assert_eq!(p.server, "192.0.2.2:1194");
        assert_eq!(p.transport, Transport::Udp);
        assert_eq!(p.display_transport(), "UDP");
        assert_eq!(p.port, Some(1194));

        let conf_tcp = "client\ndev tun\nremote 192.0.2.2 443\nproto tcp\n";
        let p_tcp = parse_openvpn_conf(conf_tcp, Some("Office OVPN TCP")).unwrap();
        assert_eq!(p_tcp.transport, Transport::Tcp);
        assert_eq!(p_tcp.display_transport(), "TCP");
        assert_eq!(p_tcp.port, Some(443));

        let conf_none = "client\ndev tun\nremote 192.0.2.2 1194\n";
        let p_none = parse_openvpn_conf(conf_none, Some("Office OVPN NoProto")).unwrap();
        assert_eq!(p_none.transport, Transport::Unknown);
        assert_eq!(p_none.display_transport(), "--");
    }

    #[test]
    fn test_parse_singbox_json_fixture() {
        let json_text = r#"{
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "singbox-vless",
                    "server": "singbox.example.com",
                    "server_port": 443,
                    "uuid": "b6a03649-61f4-41aa-a51b-402c3cc6c547"
                }
            ]
        }"#;
        let profs = parse_singbox_json(json_text).unwrap();
        assert_eq!(profs.len(), 1);
        assert_eq!(profs[0].name, "singbox-vless");
        assert_eq!(profs[0].kind, Kind::Vless);
        assert_eq!(profs[0].server, "singbox.example.com:443");
        assert_eq!(profs[0].transport, Transport::Tcp);
        assert_eq!(profs[0].display_transport(), "TCP");
        assert_eq!(profs[0].port, Some(443));
    }

    #[test]
    fn test_throne_full_xray_config_preserved_lossless() {
        let cfg = r#"{
            "inbounds": [{"port": 10808, "listen": "127.0.0.1", "protocol": "socks"}],
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "cdn.example.com", "port": 443, "users": [{"id": "b6a03649-61f4-41aa-a51b-402c3cc6c547", "encryption": "none"}]}]},
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "reality",
                        "realitySettings": {"serverName": "yahoo.com", "fingerprint": "chrome", "publicKey": "1111222233334444555566667777888899990000111"},
                        "sockopt": {"dialerProxy": "frag"}
                    }
                },
                {
                    "tag": "frag",
                    "protocol": "freedom",
                    "settings": {"fragment": {"packets": "tlshello", "length": "100-200", "interval": "10-20"}}
                }
            ],
            "routing": {
                "domainStrategy": "AsIs",
                "rules": [{"type": "field", "domain": ["geosite:ir"], "outboundTag": "direct"}]
            }
        }"#;

        let profs = parse_any(cfg).unwrap();
        assert_eq!(profs.len(), 1);
        assert_eq!(profs[0].payload_kind, ProfilePayloadKind::CustomConfig);
        assert_eq!(profs[0].effective_engine(), CoreEngine::Xray);
        assert!(profs[0].data.contains("dialerProxy"));
        assert!(profs[0].data.contains("fragment"));
        assert_eq!(profs[0].server, "cdn.example.com:443");
    }

    #[test]
    fn test_throne_full_singbox_config_preserved_lossless() {
        let cfg = r#"{
            "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": 2080}],
            "outbounds": [
                {"type": "selector", "tag": "proxy", "outbounds": ["node-a"]},
                {"type": "tuic", "tag": "node-a", "server": "tuic.example.com", "server_port": 443}
            ],
            "route": {"final": "proxy"}
        }"#;

        let profs = parse_any(cfg).unwrap();
        assert_eq!(profs.len(), 1);
        assert_eq!(profs[0].payload_kind, ProfilePayloadKind::CustomConfig);
        assert_eq!(profs[0].effective_engine(), CoreEngine::SingBox);
        assert!(profs[0].data.contains("selector"));
        assert_eq!(profs[0].server, "tuic.example.com:443");
    }

    #[test]
    fn test_vless_xdrive_and_pq_encryption_parsing() {
        let uri = "vless://b6a03649-61f4-41aa-a51b-402c3cc6c547@1.2.3.4:443?type=xdrive&encryption=mlkem768x25519plus.native.0rtt.LVtlu3hiYcMGgbA-SU19PvPMMzNHWW_knxo1c0AkxU8#PQ-XDrive";
        let profs = parse_any(uri).unwrap();
        assert_eq!(profs.len(), 1);
        assert_eq!(profs[0].transport, Transport::Xdrive);
        assert!(profs[0].post_quantum.is_some());
        assert_eq!(profs[0].effective_engine(), CoreEngine::Xray);
    }

    #[test]
    fn test_parse_clash_yaml_proxies() {
        let yaml = r#"
proxies:
  - name: "DE - Frankfurt 01"
    type: vless
    server: 194.62.251.87
    port: 443
    uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
    network: ws
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: tomcat.example.com
    reality-opts:
      public-key: abcd1234efgh5678
      short-id: 1234abcd
    client-fingerprint: chrome
    ws-opts:
      path: /ws
      headers:
        Host: tomcat.example.com
  - name: "HY2 - Leopard"
    type: hysteria2
    server: 194.62.251.87
    port: 47596
    password: mypass
    sni: tomcat.example.com
    alpn:
      - h3
    obfs: salamander
    obfs-password: obfspass
"#;
        let profs = parse_any(yaml).expect("parse clash yaml");
        assert_eq!(profs.len(), 2);
        assert_eq!(profs[0].name, "DE - Frankfurt 01");
        assert_eq!(profs[0].kind, Kind::Vless);
        assert_eq!(profs[1].name, "HY2 - Leopard");
        assert_eq!(profs[1].kind, Kind::Hy2);
    }

    #[test]
    fn test_anytls_vmess_uri_ss_ipv6_ovpn_and_clash_power_features() {
        // 1. AnyTLS URI & sing-box outbound
        let anytls = "anytls://secret@edge.example.com:443?sni=edge.example.com&alpn=h2,http/1.1#AnyTLS-Edge";
        let profs = parse_any(anytls).expect("anytls");
        assert_eq!(profs[0].kind, Kind::AnyTls);
        assert_eq!(profs[0].server, "edge.example.com:443");
        let (k, ob, _, _) = singbox_outbound_from_str(anytls).expect("singbox_anytls");
        assert_eq!(k, Kind::AnyTls);
        assert_eq!(ob["type"], "anytls");
        assert_eq!(ob["password"], "secret");

        // 2. VMess URI fallback
        let vmess_uri = "vmess://11111111-2222-3333-4444-555555555555@10.0.0.1:8443?type=ws&security=tls#VM-URI";
        let vm = parse_vmess(vmess_uri).expect("vmess uri");
        assert_eq!(vm.name, "VM-URI");
        assert_eq!(vm.server, "10.0.0.1:8443");

        // 3. Shadowsocks IPv6 with trailing slash & query
        let ss_ipv6 = "ss://YWVzLTI1Ni1nY206cGFzcw==@[2001:db8::1]:8388/?plugin=obfs-local%3Bobfs%3Dtls#SS-V6";
        let ss = parse_shadowsocks(ss_ipv6).expect("ss ipv6");
        assert_eq!(ss.server, "[2001:db8::1]:8388");
        let (_, ss_ob, _, _) = singbox_outbound_from_str(ss_ipv6).expect("singbox ss ipv6");
        assert_eq!(ss_ob["server"], "2001:db8::1");
        assert_eq!(ss_ob["server_port"], 8388);

        // 4. OpenVPN `remote host port proto` without separate `proto` line
        let ovpn = "client\ndev tun\nremote vpn.example.com 1194 udp\ntls-client\n";
        let ov = parse_openvpn_conf(ovpn, Some("OVPN")).expect("ovpn");
        assert_eq!(ov.transport, Transport::Udp);
        assert_eq!(ov.port, Some(1194));

        // 5. Clash YAML inline maps, comments, SS plugin_opts string, WireGuard INI & AnyTLS
        let clash = r#"
proxies:
  - {name: "Inline-SS", type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pass, plugin: obfs, plugin-opts: {mode: tls, host: cdn.example.com}} # inline comment
  - name: "Clash-AnyTLS"
    type: anytls
    server: 5.6.7.8
    port: 443
    password: pw
    sni: cdn.example.com
  - name: "Clash-WG"
    type: wireguard
    server: 9.9.9.9
    port: 51820
    ip: 10.7.0.2/24
    private-key: priv123
    public-key: pub456
"#;
        let parsed = parse_clash_yaml(clash).expect("clash yaml extended");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].kind, Kind::Ss);
        let ss_json: Value = serde_json::from_str(&parsed[0].data).unwrap();
        assert_eq!(ss_json["plugin"], "obfs-local");
        assert!(ss_json["plugin_opts"].is_string());
        let opts_str = ss_json["plugin_opts"].as_str().unwrap();
        assert!(opts_str.contains("obfs=tls") && opts_str.contains("obfs-host=cdn.example.com"));

        assert_eq!(parsed[1].kind, Kind::AnyTls);
        assert_eq!(parsed[2].kind, Kind::Wg);
        assert!(parsed[2].data.contains("[Interface]"));
        assert!(parsed[2].data.contains("Endpoint = 9.9.9.9:51820"));
    }

    #[test]
    fn test_malformed_inputs_graceful_error() {
        assert!(parse_any("").is_err());
        assert!(parse_any("   ").is_err());
        assert!(parse_any("vless://").is_err());
        assert!(parse_any("vmess://invalid_base64!!!").is_err());
        assert!(parse_any("trojan://").is_err());
        assert!(parse_any("ss://").is_err());
        assert!(parse_any("hy2://").is_err());
        assert!(parse_any("random junk string that is not a config").is_err());
    }
}
