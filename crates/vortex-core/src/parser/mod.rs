//! Unified configuration parsers for proxy URIs, `sing-box`/`Xray` JSON, Clash YAML, and bare proxies.

mod clash;
mod metadata;
mod singbox;
mod uri;

pub use clash::parse_clash_yaml;
pub use metadata::derive_metadata_for_profile;
pub use singbox::{parse_singbox_json, parse_xray_json, singbox_outbound_from_str};
pub use uri::{
    build_proxy_uri, is_http_proxy_uri, is_telegram_socks_url, parse_anytls, parse_bare_proxy,
    parse_http_proxy, parse_hysteria2, parse_shadowsocks, parse_socks, parse_telegram_socks,
    parse_trojan, parse_tuic, parse_vless, parse_vmess,
};

use crate::error::VortexError;
use crate::model::Profile;
use base64::{Engine, engine::general_purpose as b64_engine};
use percent_encoding::percent_decode_str;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use url::Url;

const MAX_PARSE_DEPTH: u8 = 4;
const MAX_IMPORT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Decodes standard or URL-safe base64 with flexible padding.
pub fn decode_base64_flexible(s: &str) -> Result<Vec<u8>, VortexError> {
    let clean = s.trim().replace(['\n', '\r', ' '], "");
    if clean.is_empty() {
        return Err(VortexError::Parse("Empty base64 payload".into()));
    }

    if let Ok(data) = b64_engine::STANDARD.decode(&clean) {
        return Ok(data);
    }
    if let Ok(data) = b64_engine::STANDARD_NO_PAD.decode(&clean) {
        return Ok(data);
    }
    if let Ok(data) = b64_engine::URL_SAFE.decode(&clean) {
        return Ok(data);
    }
    if let Ok(data) = b64_engine::URL_SAFE_NO_PAD.decode(&clean) {
        return Ok(data);
    }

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

pub(super) fn pct_decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().to_string()
}

pub(super) fn json_u16_port(val: &Value, default_port: u16) -> u16 {
    match val {
        Value::Number(n) => n
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&p| p > 0)
            .unwrap_or(default_port),
        Value::String(s) => s
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .unwrap_or(default_port),
        _ => default_port,
    }
}

pub(super) fn url_full_userinfo(u: &Url) -> String {
    let user = pct_decode(u.username());
    match u.password() {
        Some(pw) => format!("{user}:{}", pct_decode(pw)),
        None => user,
    }
}

pub(super) fn clean_host(u: &Url) -> Option<String> {
    let h = u.host_str()?.trim_matches(|c| c == '[' || c == ']').trim();
    if h.is_empty() {
        None
    } else {
        Some(h.to_string())
    }
}

pub(super) fn query_map(u: &Url) -> HashMap<String, String> {
    u.query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

pub(super) fn truthy_param(q: &HashMap<String, String>, keys: &[&str]) -> bool {
    keys.iter().any(|k| {
        q.get(*k)
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    })
}

fn expand_tilde_path(s: &str) -> std::path::PathBuf {
    if let Some(rest) = s.strip_prefix("~/") {
        crate::crypto::user_home_dir().join(rest)
    } else {
        std::path::PathBuf::from(s)
    }
}

fn parse_json_auto(trimmed: &str, depth: u8) -> Result<Vec<Profile>, VortexError> {
    if depth >= MAX_PARSE_DEPTH {
        return Err(VortexError::Parse(
            "Maximum nested configuration depth exceeded".into(),
        ));
    }
    if trimmed.starts_with('[') {
        let arr: Vec<Value> = serde_json::from_str(trimmed)
            .map_err(|e| VortexError::Parse(format!("Invalid JSON array: {e}")))?;
        let mut profiles = Vec::new();
        for item in arr {
            if let Some(s) = item.as_str() {
                if let Ok(mut p) = parse_any_str_depth(s, depth + 1) {
                    profiles.append(&mut p);
                }
            } else if item.is_object() {
                let text = serde_json::to_string(&item).unwrap_or_default();
                if let Ok(mut p) = parse_json_auto(&text, depth + 1) {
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
        || val["outbounds"].as_array().is_some_and(|a| {
            a.iter()
                .any(|o| o.get("protocol").is_some() || o.get("streamSettings").is_some())
        });

    let is_singbox = val.get("type").is_some()
        || val.get("route").is_some()
        || val.get("experimental").is_some()
        || val["outbounds"]
            .as_array()
            .is_some_and(|a| a.iter().any(|o| o.get("type").is_some()));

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

fn parse_any_str_depth(input: &str, depth: u8) -> Result<Vec<Profile>, VortexError> {
    if depth >= MAX_PARSE_DEPTH {
        return Err(VortexError::Parse(
            "Maximum nested payload depth exceeded".into(),
        ));
    }
    let trimmed = input.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return Err(VortexError::Parse("Input is empty".into()));
    }

    // 1. URI Scheme checks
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
    if trimmed.starts_with("socks5://")
        || trimmed.starts_with("socks5h://")
        || trimmed.starts_with("socks4://")
        || trimmed.starts_with("socks4a://")
        || trimmed.starts_with("socks://")
    {
        return Ok(vec![parse_socks(trimmed)?]);
    }
    if is_telegram_socks_url(trimmed) {
        return Ok(vec![parse_telegram_socks(trimmed)?]);
    }
    if is_http_proxy_uri(trimmed) {
        return Ok(vec![parse_http_proxy(trimmed)?]);
    }

    // 2. IPv6 bare proxy (`[2001:db8::1]:1080`) vs JSON & Clash YAML configs
    if trimmed.starts_with('[')
        && trimmed.contains("]:")
        && let Ok(proxy_prof) = parse_bare_proxy(trimmed)
    {
        return Ok(vec![proxy_prof]);
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_json_auto(trimmed, depth);
    }
    if trimmed.contains("proxies:")
        && let Ok(clash_profiles) = parse_clash_yaml(trimmed)
        && !clash_profiles.is_empty()
    {
        return Ok(clash_profiles);
    }

    // 3. Base64 multi-link list (e.g. subscription body)
    if let Ok(decoded) = decode_base64_flexible(trimmed)
        && let Ok(text) = String::from_utf8(decoded)
    {
        let t_trimmed = text.trim();
        if (t_trimmed.starts_with('{') || t_trimmed.starts_with('['))
            && let Ok(list) = parse_json_auto(t_trimmed, depth + 1)
        {
            return Ok(list);
        }
        if t_trimmed.contains("proxies:")
            && let Ok(clash_profiles) = parse_clash_yaml(t_trimmed)
            && !clash_profiles.is_empty()
        {
            return Ok(clash_profiles);
        }
        let mut list = vec![];
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if let Ok(mut sub_profiles) = parse_any_str_depth(line, depth + 1) {
                list.append(&mut sub_profiles);
            }
        }
        if !list.is_empty() {
            return Ok(list);
        }
    }

    // 4. Plain line-delimited or whitespace-separated links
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
            if let Ok(mut sub_profiles) = parse_any_str_depth(item, depth + 1) {
                list.append(&mut sub_profiles);
            }
        }
        if !list.is_empty() {
            return Ok(list);
        }
    }

    if let Ok(proxy_prof) = parse_bare_proxy(trimmed) {
        return Ok(vec![proxy_prof]);
    }

    let preview: String = trimmed.chars().take(60).collect();
    Err(VortexError::Parse(format!(
        "Unrecognized configuration format or link: '{preview}'"
    )))
}

/// Pure in-memory parser that NEVER reads from the local filesystem.
/// Always use this for untrusted inputs (subscriptions, daemon IPC, QR payloads).
pub fn parse_any_str(input: &str) -> Result<Vec<Profile>, VortexError> {
    parse_any_str_depth(input, 0)
}

/// Client-side entry point supporting local file paths (JSON, YAML, text, QR image) as well as raw strings.
pub fn parse_any(input: &str) -> Result<Vec<Profile>, VortexError> {
    let trimmed = input.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return Err(VortexError::Parse("Input is empty".into()));
    }

    let expanded = expand_tilde_path(trimmed);
    if expanded.exists() && expanded.is_file() {
        let meta = fs::metadata(&expanded)?;
        if meta.len() > MAX_IMPORT_FILE_BYTES {
            return Err(VortexError::Parse(format!(
                "File {:?} exceeds maximum size of {} MiB",
                expanded,
                MAX_IMPORT_FILE_BYTES / (1024 * 1024)
            )));
        }

        let ext = expanded
            .extension()
            .and_then(|x| x.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let stem = expanded
            .file_stem()
            .and_then(|x| x.to_str())
            .map(String::from);

        if matches!(
            ext.as_str(),
            "png" | "jpg" | "jpeg" | "webp" | "bmp" | "gif" | "tiff"
        ) {
            return Err(VortexError::Parse(
                "QR image import is handled by the vortex CLI/TUI".into(),
            ));
        }

        let content = fs::read_to_string(&expanded)?;
        let mut profiles = match ext.as_str() {
            "yaml" | "yml" => parse_clash_yaml(&content)?,
            "json" => parse_json_auto(content.trim(), 0)?,
            _ => parse_any_str(&content)?,
        };
        if profiles.len() == 1
            && let Some(st) = stem
            && (profiles[0].name == "Xray Config" || profiles[0].name == "sing-box Config")
        {
            profiles[0].name = st;
        }
        return Ok(profiles);
    }

    parse_any_str(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CoreEngine, Kind, ProfilePayloadKind, Security, Transport};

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
    fn test_parse_vless_ipv6_brackets_preserved() {
        let uri = "vless://b6a03649-61f4-41aa-a51b-402c3cc6c547@[2001:db8::1]:8443?security=tls&sni=v6.example.com#IPv6";
        let p = parse_vless(uri).unwrap();
        assert_eq!(p.server, "[2001:db8::1]:8443");
        let (_, ob, _, sv) = singbox_outbound_from_str(uri).unwrap();
        assert_eq!(sv, "[2001:db8::1]:8443");
        assert_eq!(ob["server"], "2001:db8::1");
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
        assert_eq!(p.sni.as_deref(), Some("cdn.example.com"));
    }

    #[test]
    fn test_parse_trojan_with_colon_in_password() {
        let link = "trojan://user:pass123@trojan.node.net:443?sni=trojan.node.net#London";
        let p = parse_trojan(link).unwrap();
        assert_eq!(p.kind, Kind::Trojan);
        let (_, ob, _, _) = singbox_outbound_from_str(link).unwrap();
        assert_eq!(ob["password"], "user:pass123");
    }

    #[test]
    fn test_parse_shadowsocks_sip002_percent_encoded_colon() {
        let link = "ss://aes-256-gcm%3Amypassword@198.51.100.30:8388#SIP002";
        let p = parse_shadowsocks(link).unwrap();
        assert_eq!(p.kind, Kind::Ss);
        let (_, ob, _, _) = singbox_outbound_from_str(link).unwrap();
        assert_eq!(ob["method"], "aes-256-gcm");
        assert_eq!(ob["password"], "mypassword");
    }

    #[test]
    fn test_parse_hysteria2_single_mport_range() {
        let link = "hy2://auth_token@hy2.example.com:8443?sni=hy2.example.com&mport=40000,50000-50100#Hy2Hop";
        let (_, ob, _, _) = singbox_outbound_from_str(link).unwrap();
        assert_eq!(
            ob["server_ports"],
            serde_json::json!(["40000:40000", "50000:50100"])
        );
        assert!(ob.get("server_port").is_none());
    }

    #[test]
    fn test_parse_clash_yaml_tuic_and_quoted_numeric_secrets() {
        let yaml = r#"
proxies:
  - name: "TUIC-Node"
    type: tuic
    server: 198.51.100.5
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    password: "123456"
    congestion-controller: bbr
    sni: tuic.example.com
  - name: "VLESS-Reality-Numeric-SID"
    type: vless
    server: 198.51.100.6
    port: 443
    uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
    tls: true
    servername: example.com
    reality-opts:
      public-key: abcdef123456
      short-id: "01234567"
"#;
        let profs = parse_clash_yaml(yaml).unwrap();
        assert_eq!(profs.len(), 2);

        let tuic_ob: Value = serde_json::from_str(&profs[0].data).unwrap();
        assert_eq!(tuic_ob["password"], "123456");
        // Critical sing-box 1.14 schema check: must be `congestion_control`, NOT `congestion_controller`
        assert_eq!(tuic_ob["congestion_control"], "bbr");
        assert!(tuic_ob.get("congestion_controller").is_none());

        let vless_ob: Value = serde_json::from_str(&profs[1].data).unwrap();
        assert_eq!(vless_ob["tls"]["reality"]["short_id"], "01234567");
        // Reality requires utls enabled by default in sing-box
        assert_eq!(vless_ob["tls"]["utls"]["enabled"], true);
    }

    #[test]
    fn test_parse_any_str_never_reads_local_files() {
        // Passing an existing local file path to parse_any_str MUST fail instead of reading it!
        assert!(parse_any_str("/etc/hostname").is_err());
    }

    #[test]
    fn test_parse_any_str_unicode_error_does_not_panic() {
        // Multi-byte UTF-8 Persian string > 60 bytes used to panic on `&trimmed[..60]`
        let persian = "این یک رشته نامعتبر طولانی فارسی است برای تست خطای برش رشته در پارسر ورتکس";
        let err = parse_any_str(persian).unwrap_err();
        assert!(err.to_string().contains("Unrecognized"));
    }

    #[test]
    fn test_throne_full_xray_and_singbox_configs_preserved() {
        let xray_cfg = r#"{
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
            "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "domain": ["geosite:ir"], "outboundTag": "direct"}]}
        }"#;

        let profs = parse_any_str(xray_cfg).unwrap();
        assert_eq!(profs.len(), 1);
        assert_eq!(profs[0].payload_kind, ProfilePayloadKind::CustomConfig);
        assert_eq!(profs[0].effective_engine(), CoreEngine::Xray);
        assert_eq!(profs[0].server, "cdn.example.com:443");

        let sb_cfg = r#"{
            "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": 2080}],
            "outbounds": [
                {"type": "selector", "tag": "proxy", "outbounds": ["node-a"]},
                {"type": "tuic", "tag": "node-a", "server": "tuic.example.com", "server_port": 443}
            ],
            "route": {"final": "proxy"}
        }"#;
        let sb_profs = parse_any_str(sb_cfg).unwrap();
        assert_eq!(sb_profs.len(), 1);
        assert_eq!(sb_profs[0].payload_kind, ProfilePayloadKind::CustomConfig);
        assert_eq!(sb_profs[0].effective_engine(), CoreEngine::SingBox);
        assert_eq!(sb_profs[0].server, "tuic.example.com:443");
    }

    #[test]
    fn test_malformed_inputs_graceful_error() {
        assert!(parse_any_str("").is_err());
        assert!(parse_any_str("   ").is_err());
        assert!(parse_any_str("vless://").is_err());
        assert!(parse_any_str("vmess://invalid_base64!!!").is_err());
        assert!(parse_any_str("trojan://").is_err());
        assert!(parse_any_str("ss://").is_err());
        assert!(parse_any_str("hy2://").is_err());
        assert!(parse_any_str("tuic://@1.2.3.4:443").is_err());
        assert!(parse_any_str("anytls://@1.2.3.4:443").is_err());
        assert!(parse_any_str("random junk string").is_err());
        assert!(parse_any_str("foo:bar").is_err());
        assert!(parse_any_str("1.2.3.4:99999").is_err());
    }

    #[test]
    fn test_parse_socks_http_telegram_and_bare_proxies() {
        let s5 = parse_any_str("socks5://user:pass@1.2.3.4:1080#MySocks").unwrap();
        assert_eq!(s5[0].kind, Kind::Socks);
        assert_eq!(s5[0].name, "MySocks");
        assert_eq!(s5[0].server, "1.2.3.4:1080");
        let (_, ob, _, _) = singbox_outbound_from_str(&s5[0].data).unwrap();
        assert_eq!(ob["type"], "socks");
        assert_eq!(ob["version"], "5");
        assert_eq!(ob["username"], "user");
        assert_eq!(ob["password"], "pass");

        let hp = parse_any_str("http://u:p@1.2.3.4:8080#MyHttp").unwrap();
        assert_eq!(hp[0].kind, Kind::Http);
        assert_eq!(hp[0].security, Security::None);
        let (_, hob, _, _) = singbox_outbound_from_str(&hp[0].data).unwrap();
        assert_eq!(hob["type"], "http");
        assert_eq!(hob["username"], "u");

        let hps = parse_any_str("https://proxy.example.com:8443").unwrap();
        assert_eq!(hps[0].kind, Kind::Http);
        assert_eq!(hps[0].security, Security::Tls);
        let (_, hsob, _, _) = singbox_outbound_from_str(&hps[0].data).unwrap();
        assert_eq!(hsob["tls"]["enabled"], true);

        let tg =
            parse_any_str("https://t.me/socks?server=1.2.3.4&port=1080&user=u&pass=p").unwrap();
        assert_eq!(tg[0].kind, Kind::Socks);
        assert_eq!(tg[0].server, "1.2.3.4:1080");
        let tg2 = parse_any_str("tg://socks?server=5.6.7.8&port=9050").unwrap();
        assert_eq!(tg2[0].kind, Kind::Socks);
        assert_eq!(tg2[0].server, "5.6.7.8:9050");

        let bare1 = parse_any_str("1.2.3.4:1080").unwrap();
        assert_eq!(bare1[0].kind, Kind::Socks);
        assert_eq!(bare1[0].server, "1.2.3.4:1080");

        let bare_v6 = parse_any_str("[2001:db8::1]:1080").unwrap();
        assert_eq!(bare_v6[0].server, "[2001:db8::1]:1080");

        let bare_auth = parse_any_str("1.2.3.4:1080:myuser:mypass").unwrap();
        assert_eq!(bare_auth[0].kind, Kind::Socks);
        let (_, aob, _, _) = singbox_outbound_from_str(&bare_auth[0].data).unwrap();
        assert_eq!(aob["username"], "myuser");
        assert_eq!(aob["password"], "mypass");

        let bare_at = parse_any_str("myuser:mypass@1.2.3.4:1080").unwrap();
        assert_eq!(bare_at[0].kind, Kind::Socks);

        assert!(is_http_proxy_uri("http://1.2.3.4:8080"));
        assert!(is_http_proxy_uri(
            "https://user:pass@proxy.example.com:8443#US"
        ));
        assert!(!is_http_proxy_uri("https://sub.example.com/feed?t=1"));
        assert!(!is_http_proxy_uri(
            "http://panel.example.com:2096/sub/token"
        ));
        assert!(is_telegram_socks_url(
            "https://t.me/socks?server=1.2.3.4&port=1080"
        ));
    }
}
