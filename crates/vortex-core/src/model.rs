use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use zeroize::Zeroize;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum OperationalMode {
    #[default]
    Tunnel,
    Proxy,
}

impl OperationalMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            OperationalMode::Tunnel => "tunnel",
            OperationalMode::Proxy => "proxy",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            OperationalMode::Tunnel => "TUNNEL (Full System VPN · vx0)",
            OperationalMode::Proxy => "PROXY (SOCKS5/HTTP · 127.0.0.1:1080)",
        }
    }

    pub fn is_proxy(&self) -> bool {
        matches!(self, OperationalMode::Proxy)
    }

    pub fn is_tunnel(&self) -> bool {
        matches!(self, OperationalMode::Tunnel)
    }
}

/// Supported proxy protocols running natively on `sing-box` and `Xray-core` (v2ray).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Vless,
    Vmess,
    Trojan,
    Ss,
    Hy2,
    Tuic,
    AnyTls,
    Xray,
}

impl Kind {
    pub fn tag(self) -> &'static str {
        match self {
            Kind::Vless => "VLESS",
            Kind::Vmess => "VMESS",
            Kind::Trojan => "TROJAN",
            Kind::Ss => "SS",
            Kind::Hy2 => "HY2",
            Kind::Tuic => "TUIC",
            Kind::AnyTls => "ANYTLS",
            Kind::Xray => "XRAY",
        }
    }

    pub fn padded_tag(self) -> &'static str {
        match self {
            Kind::Vless => "VLESS ",
            Kind::Vmess => "VMESS ",
            Kind::Trojan => "TROJAN",
            Kind::Ss => "SS    ",
            Kind::Hy2 => "HY2   ",
            Kind::Tuic => "TUIC  ",
            Kind::AnyTls => "ANYTLS",
            Kind::Xray => "XRAY  ",
        }
    }

    pub fn is_singbox(self) -> bool {
        self != Kind::Xray
    }

    pub fn is_udp_native(self) -> bool {
        matches!(self, Kind::Hy2 | Kind::Tuic)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoreEngine {
    #[default]
    Auto,
    SingBox,
    Xray,
}

impl CoreEngine {
    pub fn as_str(&self) -> &'static str {
        match self {
            CoreEngine::Auto => "auto",
            CoreEngine::SingBox => "sing-box",
            CoreEngine::Xray => "xray",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProfilePayloadKind {
    #[default]
    Structured,
    CustomOutbound,
    CustomConfig,
}

impl ProfilePayloadKind {
    pub fn label(&self) -> &'static str {
        match self {
            ProfilePayloadKind::Structured => "LINK",
            ProfilePayloadKind::CustomOutbound => "OUTBOUND",
            ProfilePayloadKind::CustomConfig => "CONFIG",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Udp,
    Quic,
    Ws,
    Grpc,
    H2,
    HttpUpgrade,
    Xhttp,
    Xdrive,
    #[default]
    Unknown,
}

impl Transport {
    pub fn is_tcp(&self) -> bool {
        matches!(
            self,
            Transport::Tcp
                | Transport::Ws
                | Transport::Grpc
                | Transport::H2
                | Transport::HttpUpgrade
                | Transport::Xhttp
                | Transport::Xdrive
        )
    }

    pub fn is_udp(&self) -> bool {
        matches!(self, Transport::Udp | Transport::Quic)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    None,
    Tls,
    Reality,
    #[default]
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update_hours: Option<u32>,
}

impl Subscription {
    pub fn new(id: impl Into<String>, name: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            url: url.into(),
            count: 0,
            updated: None,
            error: None,
            upload_bytes: None,
            download_bytes: None,
            total_bytes: None,
            expire_at: None,
            auto_update_hours: None,
        }
    }
}

/// Parses `"host:port"`, `"[ipv6]:port"`, bare IPv6 `"2001:db8::1"`, or `"host"` safely.
pub fn parse_host_port(server: &str) -> (String, Option<u16>) {
    let s = server.trim();
    if s.is_empty() {
        return (String::new(), None);
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.split('/').next())
                .and_then(|p| p.split('-').next())
                .and_then(|p| p.parse::<u16>().ok());
            return (host.to_string(), port);
        }
    }
    // Bare IPv6 address with no brackets (multiple colons) -> no port
    if s.parse::<IpAddr>().is_ok() {
        return (s.to_string(), None);
    }
    if s.matches(':').count() > 1 {
        return (s.to_string(), None);
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        let port = p
            .split('/')
            .next()
            .and_then(|x| x.split('-').next())
            .and_then(|x| x.parse::<u16>().ok());
        (h.to_string(), port)
    } else {
        (s.to_string(), None)
    }
}

/// Formats `host` and `port`, wrapping IPv6 literals in `[...]`.
pub fn format_host_port(host: &str, port: u16) -> String {
    let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub kind: Kind,
    pub server: String,
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_id: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<u64>,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub security: Security,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_spider_x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_peer_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_quantum: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment: Option<String>,
    #[serde(default)]
    pub engine: CoreEngine,
    #[serde(default)]
    pub payload_kind: ProfilePayloadKind,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("server", &self.server)
            .field("data", &redact_link(&self.data))
            .field("transport", &self.transport)
            .field("security", &self.security)
            .field("engine", &self.engine)
            .field("payload_kind", &self.payload_kind)
            .finish()
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

impl Profile {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        kind: Kind,
        server: impl Into<String>,
        data: impl Into<String>,
    ) -> Self {
        let server_str = server.into();
        let (_, port) = parse_host_port(&server_str);
        Self {
            id: id.into(),
            name: name.into(),
            kind,
            server: server_str,
            data: data.into(),
            sub_id: None,
            tags: Vec::new(),
            group: None,
            created_at: None,
            updated_at: None,
            transport: Transport::Unknown,
            security: Security::Unknown,
            tls_version: None,
            sni: None,
            alpn: None,
            obfs: None,
            port,
            flow: None,
            fingerprint: None,
            reality_public_key: None,
            reality_short_id: None,
            reality_spider_x: None,
            ech: None,
            pinned_peer_cert: None,
            post_quantum: None,
            fragment: None,
            engine: CoreEngine::Auto,
            payload_kind: ProfilePayloadKind::Structured,
        }
    }

    /// Returns a copy safe for unprivileged JSON listings and telemetry broadcasts
    /// with credentials/keys redacted from `data`.
    pub fn redacted(&self) -> Self {
        let mut copy = self.clone();
        copy.data = redact_link(&self.data);
        copy.reality_public_key = copy.reality_public_key.as_deref().map(redact_secret);
        copy.reality_short_id = copy.reality_short_id.as_deref().map(redact_secret);
        copy
    }

    /// Returns true if this profile relies on Xray-core specific transports, encryption, or JSON schema.
    pub fn needs_xray_core_with(&self, global_tls_fragment: bool) -> bool {
        if self.engine == CoreEngine::Xray || self.kind == Kind::Xray {
            return true;
        }
        if self.engine == CoreEngine::SingBox
            || matches!(self.kind, Kind::Hy2 | Kind::Tuic | Kind::AnyTls)
        {
            return false;
        }
        if matches!(self.transport, Transport::Xhttp | Transport::Xdrive)
            || self.post_quantum.is_some()
            || self.reality_spider_x.is_some()
            || self.fragment.is_some()
        {
            return true;
        }
        let d = self.data.trim();
        if d.starts_with('{') {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(d) {
                let looks_xray = v.get("protocol").is_some()
                    || v.get("streamSettings").is_some()
                    || v.get("routing").is_some()
                    || v["outbounds"]
                        .as_array()
                        .map(|a| {
                            a.iter().any(|o| {
                                o.get("protocol").is_some() || o.get("streamSettings").is_some()
                            })
                        })
                        .unwrap_or(false);
                if looks_xray {
                    return true;
                }
            }
        }
        if d.starts_with("vless://") || d.starts_with("trojan://") || d.starts_with("vmess://") {
            if let Ok(u) = url::Url::parse(d) {
                for (k, v) in u.query_pairs() {
                    if k == "encryption" && !v.is_empty() && !v.eq_ignore_ascii_case("none") {
                        return true;
                    }
                    if k == "extra" && !v.is_empty() {
                        return true;
                    }
                    if (k == "fragment" || k == "frag") && !v.is_empty() {
                        return true;
                    }
                }
            }
        }
        global_tls_fragment
            && matches!(self.kind, Kind::Vless | Kind::Vmess | Kind::Trojan)
            && self.transport.is_tcp()
            && matches!(self.security, Security::Tls | Security::Reality)
    }

    pub fn needs_xray_core(&self) -> bool {
        let tls_frag = crate::routing::RulesConfig::cached_tls_fragment();
        self.needs_xray_core_with(tls_frag)
    }

    /// Resolves the effective core engine responsible for this profile.
    pub fn effective_engine(&self) -> CoreEngine {
        if self.engine != CoreEngine::Auto {
            return self.engine;
        }
        if self.needs_xray_core() {
            CoreEngine::Xray
        } else {
            CoreEngine::SingBox
        }
    }

    pub fn display_transport(&self) -> String {
        match self.transport {
            Transport::Unknown => "--".to_string(),
            Transport::Quic => "UDP/QUIC".to_string(),
            Transport::Udp => "UDP".to_string(),
            Transport::Ws => "TCP+WS".to_string(),
            Transport::Grpc => "TCP+gRPC".to_string(),
            Transport::H2 => "TCP+H2".to_string(),
            Transport::HttpUpgrade => "TCP+Upgrade".to_string(),
            Transport::Xhttp => "TCP+XHTTP".to_string(),
            Transport::Xdrive => "TCP+XDrive".to_string(),
            Transport::Tcp => {
                if self.security == Security::Reality {
                    "TCP+Reality".to_string()
                } else {
                    "TCP".to_string()
                }
            }
        }
    }

    pub fn display_security(&self) -> String {
        match self.security {
            Security::Reality => "Reality".to_string(),
            Security::Tls => {
                if let Some(v) = &self.tls_version {
                    if v.to_ascii_uppercase().starts_with("TLS") {
                        v.clone()
                    } else {
                        format!("TLS {v}")
                    }
                } else {
                    "TLS".to_string()
                }
            }
            Security::None => "none (warn)".to_string(),
            Security::Unknown => "--".to_string(),
        }
    }

    pub fn populate_metadata(&mut self) {
        crate::parser::derive_metadata_for_profile(self);
    }
}

impl Default for Profile {
    fn default() -> Self {
        Self::new("", "", Kind::default(), "", "")
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ActiveFlow {
    pub id: String,
    pub network: String,
    pub host: String,
    pub destination: String,
    pub source: String,
    pub process: String,
    pub upload: u64,
    pub download: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SpeedResult {
    pub bytes: u64,
    pub duration_secs: f64,
    pub mbps: f64,
    pub mbs: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_mbs: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_latency_ms: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReconReport {
    pub node_name: String,
    pub kind: String,
    pub target_endpoint: String,
    pub host: String,
    pub port: u16,
    pub resolved_ips: Vec<String>,
    pub reverse_dns: Option<String>,
    pub asn: Option<String>,
    pub org: Option<String>,
    pub city: Option<String>,
    pub country: Option<String>,
    pub loc: Option<String>,
    pub rtt_min: u32,
    pub rtt_avg: u32,
    pub rtt_max: u32,
    pub jitter: u32,
    pub tls_version: Option<String>,
    pub tls_cipher: Option<String>,
    pub tls_cert_subject: Option<String>,
    pub tls_cert_issuer: Option<String>,
    pub exit_ip: Option<String>,
    pub exit_colo: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProbeResult {
    pub profile_id: String,
    pub rtt_ms: Option<u32>,
    pub is_available: bool,
    pub real_delay_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ms: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LeakCheckItem {
    pub name: String,
    pub passed: bool,
    pub details: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LeakReport {
    pub real_ip: String,
    pub exit_ip: String,
    pub dns_resolvers: Vec<String>,
    pub ipv6_leak: bool,
    pub is_secure: bool,
    pub details: String,
    #[serde(default)]
    pub checks: Vec<LeakCheckItem>,
}

/// Redacts secrets safely on Unicode character boundaries (never panics on UTF-8).
pub fn redact_secret(s: &str) -> String {
    let count = s.chars().count();
    if count <= 6 {
        return "***".to_string();
    }
    let prefix: String = s.chars().take(2).collect();
    let suffix: String = s
        .chars()
        .rev()
        .take(2)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}***{suffix}")
}

/// Redacts credentials and sensitive query parameters from a proxy URI or JSON payload.
pub fn redact_link(uri: &str) -> String {
    let trimmed = uri.trim();
    if trimmed.starts_with('{') {
        return "<redacted-json-payload>".to_string();
    }
    if let Ok(mut parsed) = url::Url::parse(trimmed) {
        if !parsed.username().is_empty() {
            let _ = parsed.set_username(&redact_secret(parsed.username()));
        }
        if parsed.password().is_some() {
            let _ = parsed.set_password(Some("***"));
        }
        if parsed.query().is_some() {
            let sensitive = [
                "pbk",
                "sid",
                "password",
                "obfs-password",
                "encryption",
                "ech",
                "auth",
                "pqv",
            ];
            let pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| {
                    let kl = k.to_ascii_lowercase();
                    if sensitive.contains(&kl.as_str()) && !v.is_empty() {
                        (k.into_owned(), redact_secret(&v))
                    } else {
                        (k.into_owned(), v.into_owned())
                    }
                })
                .collect();
            parsed.query_pairs_mut().clear().extend_pairs(pairs);
        }
        return parsed.to_string();
    }
    redact_secret(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_link_and_utf8_safety() {
        let uri = "vless://b6a03649-61f4-41aa-a51b-402c3cc6c547@example.com:443?type=ws&pbk=SECRETKEY12345&sid=deadbeef";
        let red = redact_link(uri);
        assert!(!red.contains("b6a03649-61f4-41aa-a51b-402c3cc6c547"));
        assert!(!red.contains("SECRETKEY12345"));
        assert!(!red.contains("deadbeef"));
        assert!(red.contains("@example.com:443"));

        // Must never panic on multi-byte Persian / emoji / CJK strings
        assert_eq!(redact_secret("رمزعبورفارسی۱۲۳"), "رم***۲۳");
        assert_eq!(redact_secret("🚀🔥⚡🛡️🎯🔒🌟"), "🚀🔥***🔒🌟");
    }

    #[test]
    fn test_parse_host_port_ipv6() {
        assert_eq!(
            parse_host_port("[2001:db8::1]:8443"),
            ("2001:db8::1".into(), Some(8443))
        );
        assert_eq!(parse_host_port("2001:db8::1"), ("2001:db8::1".into(), None));
        assert_eq!(
            parse_host_port("1.2.3.4:443"),
            ("1.2.3.4".into(), Some(443))
        );
        assert_eq!(format_host_port("2001:db8::1", 443), "[2001:db8::1]:443");
    }

    #[test]
    fn test_hy2_and_anytls_never_require_xray_engine() {
        let mut p = Profile::new(
            "hy2-1",
            "leopard",
            Kind::Hy2,
            "1.2.3.4:443",
            "hy2://pw@1.2.3.4:443",
        );
        p.transport = Transport::Quic;
        p.security = Security::Tls;
        assert!(!p.needs_xray_core_with(true));
        assert_eq!(p.effective_engine(), CoreEngine::SingBox);

        let mut anytls = Profile::new(
            "at-1",
            "anytls-node",
            Kind::AnyTls,
            "1.2.3.4:443",
            "anytls://pw@1.2.3.4:443",
        );
        anytls.transport = Transport::Tcp;
        anytls.security = Security::Tls;
        assert!(!anytls.needs_xray_core_with(true));
    }
}
