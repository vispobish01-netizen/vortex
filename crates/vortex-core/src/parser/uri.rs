use super::{
    clean_host, decode_base64_flexible, derive_metadata_for_profile, json_u16_port, pct_decode,
    query_map, url_full_userinfo,
};
use crate::error::VortexError;
use crate::model::{CoreEngine, Kind, Profile, format_host_port, parse_host_port};
use serde_json::Value;
use url::Url;

fn parse_standard_uri(
    uri: &str,
    schemes: &[&str],
    kind: Kind,
    full_userinfo: bool,
    label: &str,
) -> Result<Profile, VortexError> {
    let trimmed = uri.trim();
    let normalized = if kind == Kind::Hy2 && trimmed.starts_with("hysteria2://") {
        trimmed.replacen("hysteria2://", "hy2://", 1)
    } else {
        trimmed.to_string()
    };
    let u = Url::parse(&normalized)
        .map_err(|e| VortexError::Parse(format!("Invalid {label} URL: {e}")))?;
    if !schemes.contains(&u.scheme()) {
        return Err(VortexError::Parse(format!(
            "Expected {} scheme, got {}://",
            schemes.join(" or "),
            u.scheme()
        )));
    }
    let has_auth = if full_userinfo {
        !url_full_userinfo(&u).is_empty()
    } else {
        !u.username().is_empty()
    };
    if !has_auth {
        return Err(VortexError::Parse(format!(
            "{label} link is missing credentials"
        )));
    }
    let host = clean_host(&u)
        .ok_or_else(|| VortexError::Parse(format!("{label} link is missing host")))?;
    let port = u.port().unwrap_or(443);
    let name = u
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{} · {host}", kind.tag()));
    let mut p = Profile::new("", name, kind, format_host_port(&host, port), trimmed);
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses a VLESS share URL: `vless://uuid@host:port?params#name`.
pub fn parse_vless(uri: &str) -> Result<Profile, VortexError> {
    parse_standard_uri(uri, &["vless"], Kind::Vless, false, "VLESS")
}

/// Parses a `VMess` link: base64 JSON `vmess://eyJhZGQi...` or standard URI `vmess://uuid@host:port?...#name`.
pub fn parse_vmess(uri: &str) -> Result<Profile, VortexError> {
    let trimmed = uri.trim();
    let payload = trimmed
        .strip_prefix("vmess://")
        .ok_or_else(|| VortexError::Parse("Expected vmess:// prefix".into()))?;
    let payload_no_frag = payload.split('#').next().unwrap_or(payload);
    if !payload_no_frag.contains('@')
        && let Ok(decoded) = decode_base64_flexible(payload_no_frag)
        && let Ok(js_str) = String::from_utf8(decoded)
        && let Ok(val) = serde_json::from_str::<Value>(&js_str)
        && let Some(host) = val["add"].as_str().map(str::trim).filter(|s| !s.is_empty())
    {
        let host_clean = host.trim_matches(|c| c == '[' || c == ']');
        let port = json_u16_port(&val["port"], 443);
        let name = val["ps"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("VMess Node")
            .to_string();

        let mut p = Profile::new(
            "",
            name,
            Kind::Vmess,
            format_host_port(host_clean, port),
            trimmed,
        );
        derive_metadata_for_profile(&mut p);
        return Ok(p);
    }

    let u = Url::parse(trimmed)
        .map_err(|e| VortexError::Parse(format!("Invalid VMess link/JSON: {e}")))?;
    if u.scheme() != "vmess" || u.username().trim().is_empty() {
        return Err(VortexError::Parse(
            "VMess link must be valid base64 JSON or vmess://uuid@host:port".into(),
        ));
    }
    let host = clean_host(&u).ok_or_else(|| VortexError::Parse("VMess URI missing host".into()))?;
    let port = u.port().unwrap_or(443);
    let name = u
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("VMess · {host}"));
    let mut p = Profile::new(
        "",
        name,
        Kind::Vmess,
        format_host_port(&host, port),
        trimmed,
    );
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses a Trojan share URL: `trojan://password@host:port?params#name`.
pub fn parse_trojan(uri: &str) -> Result<Profile, VortexError> {
    parse_standard_uri(uri, &["trojan"], Kind::Trojan, true, "Trojan")
}

/// Parses Shadowsocks link: `ss://base64(method:password@host:port)#name` or SIP002 `ss://base64(method:password)@host:port/?plugin=...#name`.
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
        .map_or(body, |(b, _)| b)
        .trim_end_matches('/');

    let (creds_ok, host_port_part) = if let Some((ui, hp)) = body_no_query.rsplit_once('@') {
        let decoded_ui = pct_decode(ui);
        let ok = if decoded_ui.contains(':') {
            decoded_ui
                .split_once(':')
                .is_some_and(|(m, pw)| !m.is_empty() && !pw.is_empty())
        } else {
            decode_base64_flexible(&decoded_ui)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|s| {
                    s.split_once(':')
                        .map(|(m, pw)| !m.is_empty() && !pw.is_empty())
                })
                .unwrap_or(false)
        };
        (ok, hp.to_string())
    } else {
        let decoded = decode_base64_flexible(body_no_query)?;
        let s = String::from_utf8(decoded)
            .map_err(|e| VortexError::Parse(format!("SS base64 not UTF-8: {e}")))?;
        let (s_clean, _) = s.split_once('?').unwrap_or((&s, ""));
        let (ui, hp) = s_clean
            .rsplit_once('@')
            .ok_or_else(|| VortexError::Parse("SS format missing @ delimiter".into()))?;
        let ok = ui
            .split_once(':')
            .is_some_and(|(m, pw)| !m.is_empty() && !pw.is_empty());
        (ok, hp.trim_end_matches('/').trim().to_string())
    };

    if !creds_ok {
        return Err(VortexError::Parse(
            "SS link missing valid method:password credentials".into(),
        ));
    }

    let (host, port_opt) = parse_host_port(&host_port_part);
    let port = port_opt
        .filter(|&p| !host.is_empty() && p > 0)
        .ok_or_else(|| VortexError::Parse("SS link missing valid host:port".into()))?;
    let name = fragment
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("SS · {host}"));

    let mut p = Profile::new(
        "",
        name,
        Kind::Ss,
        format_host_port(&host, port),
        uri.trim(),
    );
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses Hysteria2 link: `hy2://password@host:port?params#name` or `hysteria2://`.
pub fn parse_hysteria2(uri: &str) -> Result<Profile, VortexError> {
    parse_standard_uri(uri, &["hy2", "hysteria2"], Kind::Hy2, true, "Hysteria2")
}

/// Parses TUIC link: `tuic://uuid:password@host:port?params#name`.
pub fn parse_tuic(uri: &str) -> Result<Profile, VortexError> {
    parse_standard_uri(uri, &["tuic"], Kind::Tuic, false, "TUIC")
}

/// Parses an `AnyTLS` share link: `anytls://password@host:port?sni=...#name`.
pub fn parse_anytls(uri: &str) -> Result<Profile, VortexError> {
    parse_standard_uri(uri, &["anytls"], Kind::AnyTls, true, "AnyTLS")
}

/// Returns true if `s` is a Telegram SOCKS5 proxy link (`tg://socks?...` or `https://t.me/socks?...`).
pub fn is_telegram_socks_url(s: &str) -> bool {
    let t = s.trim();
    if t.starts_with("tg://socks") {
        return true;
    }
    if let Ok(u) = Url::parse(t)
        && matches!(u.scheme(), "http" | "https")
        && let Some(host) = u.host_str()
    {
        let h = host.to_ascii_lowercase();
        if matches!(h.as_str(), "t.me" | "telegram.me" | "www.t.me")
            && u.path().trim_end_matches('/') == "/socks"
        {
            return true;
        }
    }
    false
}

/// Returns true if `s` represents an HTTP/HTTPS upstream proxy URI (explicit port, root path, no query)
/// rather than a subscription URL.
pub fn is_http_proxy_uri(s: &str) -> bool {
    let t = s.trim();
    if t.starts_with("http-proxy://") || t.starts_with("https-proxy://") {
        return true;
    }
    if is_telegram_socks_url(t) {
        return false;
    }
    if let Ok(u) = Url::parse(t)
        && matches!(u.scheme(), "http" | "https")
        && u.port().is_some()
        && u.host_str().is_some()
        && (u.path().is_empty() || u.path() == "/")
        && u.query().is_none()
    {
        return true;
    }
    false
}

/// Builds a canonical proxy URI (`socks5://`, `socks4://`, `http://`, `https://`) with
/// percent-encoded credentials and optional fragment name.
pub fn build_proxy_uri(
    scheme: &str,
    host: &str,
    port: u16,
    user: Option<&str>,
    pass: Option<&str>,
    name: Option<&str>,
) -> Result<String, VortexError> {
    let sch = match scheme.trim().to_ascii_lowercase().as_str() {
        "socks5" | "socks5h" | "socks" => "socks5",
        "socks4" | "socks4a" => "socks4",
        "http" | "http-proxy" => "http",
        "https" | "https-proxy" => "https",
        other => {
            return Err(VortexError::Parse(format!(
                "Unsupported proxy type '{other}' (expected socks5, socks4, http, or https)"
            )));
        }
    };
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    if h.is_empty() || h.chars().any(char::is_whitespace) {
        return Err(VortexError::Parse("Proxy host cannot be empty".into()));
    }
    if port == 0 {
        return Err(VortexError::Parse(
            "Proxy port must be between 1 and 65535".into(),
        ));
    }

    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    let auth = match (
        user.map(str::trim).filter(|s| !s.is_empty()),
        pass.filter(|s| !s.is_empty()),
    ) {
        (Some(u), Some(p)) => format!(
            "{}:{}@",
            utf8_percent_encode(u, NON_ALPHANUMERIC),
            utf8_percent_encode(p, NON_ALPHANUMERIC)
        ),
        (Some(u), None) => format!("{}@", utf8_percent_encode(u, NON_ALPHANUMERIC)),
        (None, Some(p)) => format!(":{}@", utf8_percent_encode(p, NON_ALPHANUMERIC)),
        (None, None) => String::new(),
    };
    let host_part = if h.contains(':') {
        format!("[{h}]")
    } else {
        h.to_string()
    };
    let frag = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|n| format!("#{}", utf8_percent_encode(n, NON_ALPHANUMERIC)))
        .unwrap_or_default();
    Ok(format!("{sch}://{auth}{host_part}:{port}{frag}"))
}

/// Parses a SOCKS4/4a/5/5h proxy URI (`socks5://[user[:pass]@]host:port[#name]`).
pub fn parse_socks(uri: &str) -> Result<Profile, VortexError> {
    let trimmed = uri.trim();
    let u = Url::parse(trimmed)
        .map_err(|e| VortexError::Parse(format!("Invalid SOCKS proxy URL: {e}")))?;
    if !matches!(
        u.scheme(),
        "socks" | "socks5" | "socks5h" | "socks4" | "socks4a"
    ) {
        return Err(VortexError::Parse(format!(
            "Expected socks:// scheme, got {}://",
            u.scheme()
        )));
    }
    let host = clean_host(&u)
        .ok_or_else(|| VortexError::Parse("SOCKS proxy link is missing host".into()))?;
    let port = u.port().unwrap_or(1080);
    let name = u
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("SOCKS · {host}"));
    let mut p = Profile::new(
        "",
        name,
        Kind::Socks,
        format_host_port(&host, port),
        trimmed,
    );
    p.engine = CoreEngine::SingBox;
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses an HTTP or HTTPS upstream proxy URI (`http[s]://[user[:pass]@]host:port[#name]`).
pub fn parse_http_proxy(uri: &str) -> Result<Profile, VortexError> {
    let trimmed = uri.trim();
    let normalized = if let Some(rest) = trimmed.strip_prefix("http-proxy://") {
        format!("http://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("https-proxy://") {
        format!("https://{rest}")
    } else {
        trimmed.to_string()
    };
    let u = Url::parse(&normalized)
        .map_err(|e| VortexError::Parse(format!("Invalid HTTP proxy URL: {e}")))?;
    let is_https = u.scheme() == "https";
    if !matches!(u.scheme(), "http" | "https") {
        return Err(VortexError::Parse(format!(
            "Expected http/https proxy scheme, got {}://",
            u.scheme()
        )));
    }
    let host = clean_host(&u)
        .ok_or_else(|| VortexError::Parse("HTTP proxy link is missing host".into()))?;
    let default_port = if is_https { 443 } else { 8080 };
    let port = u.port().unwrap_or(default_port);
    let label = if is_https { "HTTPS" } else { "HTTP" };
    let name = u
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{label} · {host}"));
    let mut p = Profile::new(
        "",
        name,
        Kind::Http,
        format_host_port(&host, port),
        normalized,
    );
    p.engine = CoreEngine::SingBox;
    derive_metadata_for_profile(&mut p);
    Ok(p)
}

/// Parses a Telegram SOCKS5 share link (`tg://socks?server=...&port=...&user=...&pass=...`
/// or `https://t.me/socks?...`).
pub fn parse_telegram_socks(uri: &str) -> Result<Profile, VortexError> {
    let u = Url::parse(uri.trim())
        .map_err(|e| VortexError::Parse(format!("Invalid Telegram SOCKS link: {e}")))?;
    let q = query_map(&u);
    let host = q
        .get("server")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VortexError::Parse("Telegram SOCKS link missing 'server'".into()))?;
    let port = q
        .get("port")
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .ok_or_else(|| VortexError::Parse("Telegram SOCKS link missing valid 'port'".into()))?;
    let label = format!("TG-Socks · {host}");
    let normalized = build_proxy_uri(
        "socks5",
        host,
        port,
        q.get("user").map(String::as_str),
        q.get("pass").map(String::as_str),
        Some(&label),
    )?;
    parse_socks(&normalized)
}

fn is_valid_proxy_host(host: &str) -> bool {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    if h.is_empty() || h.chars().any(char::is_whitespace) {
        return false;
    }
    if h.parse::<std::net::IpAddr>().is_ok() || h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    h.contains('.')
        && !h.starts_with('.')
        && !h.ends_with('.')
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Parses bare proxy syntax: `host:port`, `[ipv6]:port`, `host:port:user:pass`, or `user:pass@host:port`.
pub fn parse_bare_proxy(input: &str) -> Result<Profile, VortexError> {
    let t = input.trim();
    if t.is_empty() || t.contains("://") || t.chars().any(char::is_whitespace) {
        return Err(VortexError::Parse("Not a bare host:port proxy".into()));
    }
    let (host, port, user, pass) = if let Some((ui, hp)) = t.rsplit_once('@') {
        let (h, p_opt) = parse_host_port(hp);
        let p = p_opt
            .filter(|&n| n > 0)
            .ok_or_else(|| VortexError::Parse("Missing valid port in proxy".into()))?;
        let (u, pw) = match ui.split_once(':') {
            Some((a, b)) => (Some(a), Some(b)),
            None => (Some(ui), None),
        };
        (h, p, u, pw)
    } else if t.starts_with('[') {
        let (h, p_opt) = parse_host_port(t);
        let p = p_opt
            .filter(|&n| n > 0)
            .ok_or_else(|| VortexError::Parse("Missing valid port in IPv6 proxy".into()))?;
        (h, p, None, None)
    } else {
        let parts: Vec<&str> = t.split(':').collect();
        match parts.as_slice() {
            [h, p_s] => {
                let p = p_s
                    .parse::<u16>()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(|| VortexError::Parse("Invalid port number".into()))?;
                ((*h).to_string(), p, None, None)
            }
            [h, p_s, u, pw] => {
                let p = p_s
                    .parse::<u16>()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(|| VortexError::Parse("Invalid port number".into()))?;
                ((*h).to_string(), p, Some(*u), Some(*pw))
            }
            _ => {
                return Err(VortexError::Parse(
                    "Unrecognized bare proxy format (use host:port or host:port:user:pass)".into(),
                ));
            }
        }
    };

    if !is_valid_proxy_host(&host) {
        return Err(VortexError::Parse(format!("Invalid proxy host '{host}'")));
    }
    let normalized = build_proxy_uri("socks5", &host, port, user, pass, None)?;
    parse_socks(&normalized)
}
