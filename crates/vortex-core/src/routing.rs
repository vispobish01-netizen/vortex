use crate::error::{Result, ResultExt, VortexError};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::SystemTime,
};

pub const DEFAULT_RULES_VERSION: u32 = 1;

const PRESET_AD_SUFFIXES: &[&str] = &[
    "doubleclick.net",
    "googleadservices.com",
    "adservice.google.com",
    "googlesyndication.com",
    "adnxs.com",
];

const PRESET_AD_KEYWORDS: &[&str] = &["adservice", "telemetry", "analytics"];

fn default_true() -> bool {
    true
}

pub fn rules_file_path() -> PathBuf {
    crate::crypto::user_config_dir().join("rules.toml")
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
struct LegacyRoutingJson {
    #[serde(default = "default_true")]
    pub bypass_lan: bool,
    #[serde(default)]
    pub direct_domains: Vec<String>,
    #[serde(default)]
    pub blocked_domains: Vec<String>,
}

const DEFAULT_LEGACY_DOMAINS: &[&str] = &["local", "lan", "home.arpa"];

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    #[default]
    Proxy,
    Direct,
    Block,
    ProxyGroup,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum DomainMatcher {
    Exact(String),
    Suffix(String),
    Keyword(String),
    Regex(String),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RuleItem {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: RuleAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_group: Option<String>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<DomainMatcher>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub geoip: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub geosite: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cgroups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwmark: Option<u32>,
}

impl Default for RuleItem {
    fn default() -> Self {
        Self {
            id: "rule_default".into(),
            description: None,
            enabled: true,
            action: RuleAction::Proxy,
            target_group: None,
            domains: Vec::new(),
            ip_cidrs: Vec::new(),
            geoip: Vec::new(),
            geosite: Vec::new(),
            ports: Vec::new(),
            protocols: Vec::new(),
            process_names: Vec::new(),
            uids: Vec::new(),
            cgroups: Vec::new(),
            fwmark: None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RulePresets {
    #[serde(default = "default_true")]
    pub bypass_lan: bool,
    #[serde(default = "default_true")]
    pub block_ads: bool,
    #[serde(default)]
    pub direct_domestic: bool,
    #[serde(default = "default_true")]
    pub proxy_all: bool,
    #[serde(default)]
    pub tls_fragment: bool,
    #[serde(default = "default_fragment_length")]
    pub fragment_length: String,
    #[serde(default = "default_fragment_interval")]
    pub fragment_interval: String,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub fake_dns: bool,
    #[serde(default)]
    pub stealth: bool,
    #[serde(default)]
    pub udp_noise: bool,
    #[serde(default = "default_dns_remote")]
    pub dns_remote: String,
    #[serde(default = "default_dns_direct")]
    pub dns_direct: String,
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: u16,
}

fn default_fragment_length() -> String {
    "10-50".to_string()
}

fn default_fragment_interval() -> String {
    "5-15".to_string()
}

fn default_dns_remote() -> String {
    "https://1.1.1.1/dns-query".to_string()
}

fn default_dns_direct() -> String {
    "local".to_string()
}

fn default_tun_mtu() -> u16 {
    1400
}

impl Default for RulePresets {
    fn default() -> Self {
        Self {
            bypass_lan: true,
            block_ads: true,
            direct_domestic: false,
            proxy_all: true,
            tls_fragment: false,
            fragment_length: default_fragment_length(),
            fragment_interval: default_fragment_interval(),
            ipv6: false,
            fake_dns: false,
            stealth: false,
            udp_noise: false,
            dns_remote: default_dns_remote(),
            dns_direct: default_dns_direct(),
            tun_mtu: default_tun_mtu(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RulesConfig {
    #[serde(default = "default_rules_version")]
    pub version: u32,
    #[serde(default)]
    pub presets: RulePresets,
    #[serde(default)]
    pub custom_rules: Vec<RuleItem>,
}

fn default_rules_version() -> u32 {
    DEFAULT_RULES_VERSION
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            version: DEFAULT_RULES_VERSION,
            presets: RulePresets::default(),
            custom_rules: vec![
                RuleItem {
                    id: "bypass_local".into(),
                    description: Some("Direct route for local network services".into()),
                    enabled: true,
                    action: RuleAction::Direct,
                    target_group: None,
                    domains: vec![
                        DomainMatcher::Suffix("local".into()),
                        DomainMatcher::Suffix("lan".into()),
                        DomainMatcher::Suffix("home.arpa".into()),
                        DomainMatcher::Exact("localhost".into()),
                    ],
                    ip_cidrs: vec![
                        "127.0.0.0/8".into(),
                        "10.0.0.0/8".into(),
                        "172.16.0.0/12".into(),
                        "192.168.0.0/16".into(),
                        "::1/128".into(),
                        "fe80::/10".into(),
                    ],
                    ..Default::default()
                },
                RuleItem {
                    id: "block_telemetry".into(),
                    description: Some("Block known tracker and malware domains".into()),
                    enabled: true,
                    action: RuleAction::Block,
                    target_group: None,
                    domains: vec![
                        DomainMatcher::Keyword("telemetry".into()),
                        DomainMatcher::Keyword("analytics".into()),
                        DomainMatcher::Suffix("doubleclick.net".into()),
                    ],
                    ..Default::default()
                },
            ],
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ExplainResult {
    pub target: String,
    pub matched: bool,
    pub rule_id: String,
    pub rule_index: usize,
    pub action: RuleAction,
    pub reason: String,
}

type FragCache = (PathBuf, Option<SystemTime>, bool);

fn tls_frag_cache() -> &'static Mutex<Option<FragCache>> {
    static CACHE: OnceLock<Mutex<Option<FragCache>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

impl RulesConfig {
    /// Cached lookup of `presets.tls_fragment` keyed by `(rules_path, mtime)` to avoid
    /// re-reading/parsing `rules.toml` inside tight UI or probing loops.
    pub fn cached_tls_fragment() -> bool {
        let path = rules_file_path();
        let mtime = fs::metadata(&path).and_then(|m| m.modified()).ok();
        if let Ok(guard) = tls_frag_cache().lock()
            && let Some((cp, cm, val)) = guard.as_ref()
            && *cp == path
            && *cm == mtime
        {
            return *val;
        }
        let val = Self::load_from(&path).is_ok_and(|c| c.presets.tls_fragment);
        if let Ok(mut guard) = tls_frag_cache().lock() {
            *guard = Some((path, mtime, val));
        }
        val
    }

    /// Loads rules from the given path or defaults to `~/.config/vortex/rules.toml`.
    /// Performs one-time migration of custom domains from legacy `routing.json` if present.
    pub fn load_from(path: &Path) -> Result<Self> {
        let mut cfg = if path.exists() {
            let content = fs::read_to_string(path).map_err(|e| {
                VortexError::Config(format!("Failed to read rules config from {path:?}: {e}"))
            })?;
            toml::from_str(&content).map_err(|e| {
                VortexError::Config(format!("Failed to parse TOML from {path:?}: {e}"))
            })?
        } else {
            Self::default()
        };

        for r in &mut cfg.custom_rules {
            if r.id == "block_telemetry" {
                r.geosite.retain(|g| g != "category-ads-all");
            }
        }

        let mut migrated = false;
        let legacy_candidates = [
            path.parent().map_or_else(
                || PathBuf::from("/etc/vortex/routing.json"),
                |p| p.join("routing.json"),
            ),
            PathBuf::from("/etc/vortex/routing.json"),
        ];
        for legacy_path in legacy_candidates {
            if legacy_path.exists() {
                if let Ok(raw) = fs::read_to_string(&legacy_path)
                    && let Ok(leg) = serde_json::from_str::<LegacyRoutingJson>(&raw)
                {
                    if !leg.bypass_lan && cfg.presets.bypass_lan {
                        cfg.presets.bypass_lan = false;
                        migrated = true;
                    }
                    for d in leg.direct_domains {
                        if !DEFAULT_LEGACY_DOMAINS.contains(&d.as_str()) {
                            migrated |=
                                cfg.add_domain_rule_in_memory("cli_direct", RuleAction::Direct, &d);
                        }
                    }
                    for d in leg.blocked_domains {
                        migrated |=
                            cfg.add_domain_rule_in_memory("cli_block", RuleAction::Block, &d);
                    }
                }
                let _ = fs::rename(&legacy_path, legacy_path.with_extension("json.migrated"));
                break;
            }
        }

        if !path.exists() || migrated {
            let _ = cfg.save_to(path);
        }
        Ok(cfg)
    }

    pub fn load() -> Self {
        let p = rules_file_path();
        Self::load_from(&p).unwrap_or_default()
    }

    fn add_domain_rule_in_memory(
        &mut self,
        rule_id: &str,
        action: RuleAction,
        domain: &str,
    ) -> bool {
        let dom = domain.trim().trim_start_matches('.').to_string();
        if dom.is_empty() {
            return false;
        }
        let matcher = DomainMatcher::Suffix(dom);
        if let Some(existing) = self.custom_rules.iter_mut().find(|r| r.id == rule_id) {
            if existing.domains.contains(&matcher) {
                return false;
            }
            existing.enabled = true;
            existing.domains.push(matcher);
            return true;
        }
        self.custom_rules.push(RuleItem {
            id: rule_id.to_string(),
            description: Some(match action {
                RuleAction::Direct => "User direct bypass domains".into(),
                RuleAction::Block => "User blocked domains".into(),
                _ => "User custom domain rules".into(),
            }),
            enabled: true,
            action,
            domains: vec![matcher],
            ..Default::default()
        });
        true
    }

    pub fn add_bypass_domain(&mut self, domain: &str) -> bool {
        self.add_domain_rule_in_memory("cli_direct", RuleAction::Direct, domain)
    }

    pub fn add_block_domain(&mut self, domain: &str) -> bool {
        self.add_domain_rule_in_memory("cli_block", RuleAction::Block, domain)
    }

    pub fn clear_cli_domain_rules(&mut self) -> bool {
        let before = self.custom_rules.len();
        self.custom_rules
            .retain(|r| r.id != "cli_direct" && r.id != "cli_block");
        self.custom_rules.len() != before
    }

    pub fn add_process_rule(&mut self, process: &str, action: RuleAction) -> bool {
        let proc_name = process.trim().to_string();
        if proc_name.is_empty() {
            return false;
        }
        let rule_id = match action {
            RuleAction::Direct => "cli_app_direct",
            RuleAction::Block => "cli_app_block",
            _ => "cli_app_proxy",
        };
        if let Some(existing) = self.custom_rules.iter_mut().find(|r| r.id == rule_id) {
            if !existing
                .process_names
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&proc_name))
            {
                existing.process_names.push(proc_name);
                return true;
            }
            return false;
        }
        self.custom_rules.push(RuleItem {
            id: rule_id.to_string(),
            description: Some(format!("Per-application {action:?} rules")),
            enabled: true,
            action,
            process_names: vec![proc_name],
            ..Default::default()
        });
        true
    }

    pub fn remove_rule(&mut self, target: &str) -> bool {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Ok(idx1) = trimmed.parse::<usize>()
            && idx1 >= 1
            && idx1 <= self.custom_rules.len()
        {
            self.custom_rules.remove(idx1 - 1);
            return true;
        }
        let before = self.custom_rules.len();
        self.custom_rules.retain(|r| r.id != trimmed);
        if self.custom_rules.len() != before {
            return true;
        }
        let mut removed = false;
        for r in &mut self.custom_rules {
            let db = r.domains.len();
            r.domains.retain(|d| {
                let s = match d {
                    DomainMatcher::Exact(x)
                    | DomainMatcher::Suffix(x)
                    | DomainMatcher::Keyword(x)
                    | DomainMatcher::Regex(x) => x.as_str(),
                };
                !s.eq_ignore_ascii_case(trimmed)
            });
            let pb = r.process_names.len();
            r.process_names.retain(|p| !p.eq_ignore_ascii_case(trimmed));
            if r.domains.len() != db || r.process_names.len() != pb {
                removed = true;
            }
        }
        self.custom_rules.retain(|r| {
            !r.domains.is_empty()
                || !r.ip_cidrs.is_empty()
                || !r.process_names.is_empty()
                || !r.ports.is_empty()
                || !r.geoip.is_empty()
                || !r.geosite.is_empty()
                || !r.uids.is_empty()
                || !r.protocols.is_empty()
        });
        removed
    }

    pub fn set_stealth(&mut self, enable: bool) {
        self.presets.stealth = enable;
        if enable {
            self.presets.tls_fragment = true;
            self.presets.udp_noise = true;
            self.presets.fake_dns = true;
            self.presets.ipv6 = false;
            if self.presets.fragment_length == "100-200" {
                self.presets.fragment_length = "10-50".to_string();
            }
            if self.presets.fragment_interval == "10-20" {
                self.presets.fragment_interval = "5-15".to_string();
            }
            if self.presets.dns_remote.trim() == "1.1.1.1" {
                self.presets.dns_remote = "https://1.1.1.1/dns-query".to_string();
            }
        } else {
            self.presets.udp_noise = false;
        }
    }

    pub fn toggle_preset(&mut self, key: &str) -> Result<bool, String> {
        let val = match key.trim().to_ascii_lowercase().as_str() {
            "bypass_lan" | "lan" => {
                self.presets.bypass_lan = !self.presets.bypass_lan;
                self.presets.bypass_lan
            }
            "block_ads" | "ads" => {
                self.presets.block_ads = !self.presets.block_ads;
                self.presets.block_ads
            }
            "direct_domestic" | "domestic" => {
                self.presets.direct_domestic = !self.presets.direct_domestic;
                self.presets.direct_domestic
            }
            "proxy_all" | "global" => {
                self.presets.proxy_all = !self.presets.proxy_all;
                self.presets.proxy_all
            }
            "tls_fragment" | "fragment" => {
                self.presets.tls_fragment = !self.presets.tls_fragment;
                self.presets.tls_fragment
            }
            "ipv6" | "v6" => {
                self.presets.ipv6 = !self.presets.ipv6;
                self.presets.ipv6
            }
            "fake_dns" | "fakedns" => {
                self.presets.fake_dns = !self.presets.fake_dns;
                self.presets.fake_dns
            }
            "stealth" | "anti_dpi" | "heavy" => {
                let next = !self.presets.stealth;
                self.set_stealth(next);
                next
            }
            "udp_noise" | "noise" => {
                self.presets.udp_noise = !self.presets.udp_noise;
                self.presets.udp_noise
            }
            other => {
                return Err(format!("Unknown routing preset '{other}'"));
            }
        };
        Ok(val)
    }

    /// Saves rules atomically with strict 0600 permissions and refreshes the in-process cache.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        let serialized = toml::to_string_pretty(self).err_ctx(
            VortexError::Config,
            "Failed to serialize RulesConfig to TOML",
        )?;
        crate::crypto::atomic_write_mode(path, serialized.as_bytes(), 0o600).map_err(|e| {
            VortexError::Config(format!("Failed to save rules config to {path:?}: {e}"))
        })?;
        if let Ok(mut guard) = tls_frag_cache().lock() {
            *guard = None;
        }
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        let p = rules_file_path();
        self.save_to(&p)
    }

    /// Converts routing configuration into sing-box 1.12+/1.14+ compliant routing rules JSON.
    pub fn to_singbox_rules(&self) -> Vec<serde_json::Value> {
        let mut rules = vec![
            serde_json::json!({"action": "sniff"}),
            serde_json::json!({
                "type": "logical",
                "mode": "or",
                "rules": [
                    {"protocol": "dns"},
                    {"port": 53}
                ],
                "action": "hijack-dns"
            }),
        ];

        if self.presets.bypass_lan {
            rules.push(serde_json::json!({
                "ip_is_private": true,
                "outbound": "direct"
            }));
            rules.push(serde_json::json!({
                "domain_suffix": ["local", "lan", "home.arpa", "localdomain"],
                "outbound": "direct"
            }));
        }

        if self.presets.block_ads {
            rules.push(serde_json::json!({
                "domain_suffix": PRESET_AD_SUFFIXES,
                "domain_keyword": PRESET_AD_KEYWORDS,
                "action": "reject"
            }));
        }

        if self.presets.direct_domestic {
            rules.push(serde_json::json!({
                "rule_set": ["geoip-cn", "geoip-ir", "geosite-ir"],
                "outbound": "direct"
            }));
        }

        for r in &self.custom_rules {
            if !r.enabled {
                continue;
            }
            if r.id == "bypass_local" && !self.presets.bypass_lan {
                continue;
            }
            if r.id == "block_telemetry" && !self.presets.block_ads {
                continue;
            }

            let mut obj = serde_json::Map::new();

            match r.action {
                RuleAction::Proxy | RuleAction::ProxyGroup => {
                    // Only defined outbound tags ("proxy" / "direct") exist in generated configs.
                    let tag = match r.target_group.as_deref() {
                        Some("direct") => "direct",
                        _ => "proxy",
                    };
                    obj.insert("outbound".into(), serde_json::Value::String(tag.into()));
                }
                RuleAction::Direct => {
                    obj.insert(
                        "outbound".into(),
                        serde_json::Value::String("direct".into()),
                    );
                }
                RuleAction::Block => {
                    obj.insert("action".into(), serde_json::Value::String("reject".into()));
                }
            }

            let mut exact_domains = Vec::new();
            let mut suffix_domains = Vec::new();
            let mut keyword_domains = Vec::new();
            let mut regex_domains = Vec::new();

            for d in &r.domains {
                match d {
                    DomainMatcher::Exact(v) => exact_domains.push(v.clone()),
                    DomainMatcher::Suffix(v) => suffix_domains.push(v.clone()),
                    DomainMatcher::Keyword(v) => keyword_domains.push(v.clone()),
                    DomainMatcher::Regex(v) => regex_domains.push(v.clone()),
                }
            }

            if !exact_domains.is_empty() {
                obj.insert("domain".into(), serde_json::json!(exact_domains));
            }
            if !suffix_domains.is_empty() {
                obj.insert("domain_suffix".into(), serde_json::json!(suffix_domains));
            }
            if !keyword_domains.is_empty() {
                obj.insert("domain_keyword".into(), serde_json::json!(keyword_domains));
            }
            if !regex_domains.is_empty() {
                obj.insert("domain_regex".into(), serde_json::json!(regex_domains));
            }
            if !r.ip_cidrs.is_empty() {
                obj.insert("ip_cidr".into(), serde_json::json!(r.ip_cidrs));
            }
            let mut rule_set_tags = Vec::new();
            for g in &r.geoip {
                let tag = if g.starts_with("geoip-") {
                    g.clone()
                } else {
                    format!("geoip-{g}")
                };
                rule_set_tags.push(tag);
            }
            for g in &r.geosite {
                let tag = if g.starts_with("geosite-") {
                    g.clone()
                } else {
                    format!("geosite-{g}")
                };
                rule_set_tags.push(tag);
            }
            if !rule_set_tags.is_empty() {
                obj.insert("rule_set".into(), serde_json::json!(rule_set_tags));
            }
            if !r.ports.is_empty() {
                let mut single_ports: Vec<u16> = Vec::new();
                let mut port_ranges: Vec<String> = Vec::new();
                for spec in &r.ports {
                    let s = spec.trim();
                    if let Ok(p) = s.parse::<u16>() {
                        single_ports.push(p);
                    } else if let Some((a, b)) = s.split_once('-').or_else(|| s.split_once(':'))
                        && let (Ok(start), Ok(end)) =
                            (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                    {
                        let (lo, hi) = if start <= end {
                            (start, end)
                        } else {
                            (end, start)
                        };
                        port_ranges.push(format!("{lo}:{hi}"));
                    }
                }
                if !single_ports.is_empty() {
                    obj.insert("port".into(), serde_json::json!(single_ports));
                }
                if !port_ranges.is_empty() {
                    obj.insert("port_range".into(), serde_json::json!(port_ranges));
                }
            }
            if !r.protocols.is_empty() {
                obj.insert("network".into(), serde_json::json!(r.protocols));
            }
            if !r.process_names.is_empty() {
                obj.insert("process_name".into(), serde_json::json!(r.process_names));
            }
            if !r.uids.is_empty() {
                obj.insert("user_id".into(), serde_json::json!(r.uids));
            }
            // Note: sing-box 1.14 rejects unknown keys `cgroup_path` and numeric `fwmark`; omit both.

            let has_matchers = obj
                .keys()
                .any(|k| k != "action" && k != "outbound" && k != "tag" && k != "description");
            if has_matchers {
                rules.push(serde_json::Value::Object(obj));
            }
        }

        rules
    }

    /// Evaluates target destination using the same AND/OR semantics as sing-box:
    /// OR within destination matchers (domains / `ip_cidrs`), AND across distinct categories
    /// (destination, port, protocol, process).
    pub fn explain(
        &self,
        target: &str,
        protocol: Option<&str>,
        port: Option<u16>,
        process: Option<&str>,
    ) -> ExplainResult {
        let t = target.trim().to_lowercase();

        if self.presets.bypass_lan {
            let is_lan_domain = ["local", "lan", "home.arpa", "localdomain", "localhost"]
                .iter()
                .any(|d| t == *d || t.ends_with(&format!(".{d}")));

            let is_private_ip = if let Ok(ip) = t.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
                    IpAddr::V6(v6) => {
                        v6.is_loopback()
                            || v6.is_unicast_link_local()
                            || (v6.segments()[0] & 0xfe00) == 0xfc00
                    }
                }
            } else {
                false
            };

            if is_lan_domain || is_private_ip {
                return ExplainResult {
                    target: target.to_string(),
                    matched: true,
                    rule_id: "preset_bypass_lan".into(),
                    rule_index: 0,
                    action: RuleAction::Direct,
                    reason: "Matched system preset: bypass_lan (RFC1918 / local domain)".into(),
                };
            }
        }

        if self.presets.block_ads {
            let is_ad = PRESET_AD_SUFFIXES
                .iter()
                .any(|s| t == *s || t.ends_with(&format!(".{s}")))
                || PRESET_AD_KEYWORDS.iter().any(|k| t.contains(k));
            if is_ad {
                return ExplainResult {
                    target: target.to_string(),
                    matched: true,
                    rule_id: "preset_block_ads".into(),
                    rule_index: 0,
                    action: RuleAction::Block,
                    reason: "Matched system preset: block_ads (ad/tracker domain pattern)".into(),
                };
            }
        }

        if self.presets.direct_domestic
            && (t.ends_with(".ir") || t == "ir" || t.ends_with(".cn") || t == "cn")
        {
            return ExplainResult {
                target: target.to_string(),
                matched: true,
                rule_id: "preset_direct_domestic".into(),
                rule_index: 0,
                action: RuleAction::Direct,
                reason: "Matched system preset: direct_domestic (.ir / .cn)".into(),
            };
        }

        for (idx, r) in self.custom_rules.iter().enumerate() {
            if !r.enabled {
                continue;
            }
            if r.id == "bypass_local" && !self.presets.bypass_lan {
                continue;
            }
            if r.id == "block_telemetry" && !self.presets.block_ads {
                continue;
            }

            let has_dest_cond = !r.domains.is_empty() || !r.ip_cidrs.is_empty();
            let has_port_cond = !r.ports.is_empty();
            let has_proto_cond = !r.protocols.is_empty();
            let has_proc_cond = !r.process_names.is_empty();
            if !has_dest_cond && !has_port_cond && !has_proto_cond && !has_proc_cond {
                continue;
            }

            let mut reasons = Vec::new();

            if has_dest_cond {
                let mut dest_reason = None;
                for d in &r.domains {
                    match d {
                        DomainMatcher::Exact(e) if t == e.to_lowercase() => {
                            dest_reason = Some(format!("exact domain '{e}'"));
                            break;
                        }
                        DomainMatcher::Suffix(s)
                            if t == s.to_lowercase()
                                || t.ends_with(&format!(".{}", s.to_lowercase())) =>
                        {
                            dest_reason = Some(format!("domain suffix '.{s}'"));
                            break;
                        }
                        DomainMatcher::Keyword(k) if t.contains(&k.to_lowercase()) => {
                            dest_reason = Some(format!("domain keyword '{k}'"));
                            break;
                        }
                        DomainMatcher::Regex(rx) if glob_or_pattern_match(rx, &t) => {
                            dest_reason = Some(format!("domain pattern '{rx}'"));
                            break;
                        }
                        _ => {}
                    }
                }
                if dest_reason.is_none() {
                    for cidr in &r.ip_cidrs {
                        if ip_matches_cidr(&t, cidr) {
                            dest_reason = Some(format!("IP/CIDR '{cidr}'"));
                            break;
                        }
                    }
                }
                match dest_reason {
                    Some(reason) => reasons.push(reason),
                    None => continue,
                }
            }

            if has_port_cond {
                match port {
                    Some(p_num) if r.ports.iter().any(|spec| port_matches_spec(p_num, spec)) => {
                        reasons.push(format!("port {p_num}"));
                    }
                    _ => continue,
                }
            }

            if has_proto_cond {
                match protocol {
                    Some(proto) if r.protocols.iter().any(|x| x.eq_ignore_ascii_case(proto)) => {
                        reasons.push(format!("protocol '{proto}'"));
                    }
                    _ => continue,
                }
            }

            if has_proc_cond {
                match process {
                    Some(proc_name)
                        if r.process_names
                            .iter()
                            .any(|x| x.eq_ignore_ascii_case(proc_name)) =>
                    {
                        reasons.push(format!("process '{proc_name}'"));
                    }
                    _ => continue,
                }
            }

            return ExplainResult {
                target: target.to_string(),
                matched: true,
                rule_id: r.id.clone(),
                rule_index: idx + 1,
                action: r.action,
                reason: reasons.join(" AND "),
            };
        }

        let default_action = if self.presets.proxy_all {
            RuleAction::Proxy
        } else {
            RuleAction::Direct
        };

        ExplainResult {
            target: target.to_string(),
            matched: false,
            rule_id: "default_fallback".into(),
            rule_index: self.custom_rules.len() + 1,
            action: default_action,
            reason: "No explicit rule matched; applying global proxy_all default".into(),
        }
    }
}

pub fn ip_matches_cidr(target: &str, cidr: &str) -> bool {
    let target = target.trim();
    let cidr = cidr.trim();
    if target == cidr {
        return true;
    }
    let Ok(ip) = target.parse::<IpAddr>() else {
        return false;
    };
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return cidr.parse::<IpAddr>().is_ok_and(|c| c == ip);
    };
    let Ok(net_ip) = net_str.trim().parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
        return false;
    };
    match (ip, net_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn port_matches_spec(port: u16, spec: &str) -> bool {
    let s = spec.trim();
    if let Ok(exact) = s.parse::<u16>() {
        return port == exact;
    }
    if let Some((a, b)) = s.split_once('-').or_else(|| s.split_once(':'))
        && let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
    {
        let (start, end) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        return port >= start && port <= end;
    }
    false
}

/// Lightweight domain pattern matcher avoiding a full `regex` engine dependency.
/// Supports `^`/`$` anchors, `\.` escaped dots, `.*` / `*` wildcards, and literal substring match.
fn glob_or_pattern_match(pattern: &str, text: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let t = text.trim().to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    let anchored_start = p.starts_with('^');
    let anchored_end = p.ends_with('$');
    let core = p
        .trim_start_matches('^')
        .trim_end_matches('$')
        .replace("\\.", ".")
        .replace(".*", "*")
        .replace("[^.]*", "*")
        .replace(".+", "*");
    if !core.contains('*') {
        return match (anchored_start, anchored_end) {
            (true, true) => t == core,
            (true, false) => t.starts_with(&core),
            (false, true) => t.ends_with(&core),
            (false, false) => t.contains(&core),
        };
    }
    let parts: Vec<&str> = core.split('*').collect();
    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if i == 0 && anchored_start {
            if !t[pos..].starts_with(part) {
                return false;
            }
            pos += part.len();
        } else if let Some(idx) = t[pos..].find(part) {
            pos += idx + part.len();
        } else {
            return false;
        }
    }
    if anchored_end && let Some(last) = parts.last().filter(|s| !s.is_empty()) {
        return t.ends_with(last);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rules_config_default_roundtrip() {
        let cfg = RulesConfig::default();
        let toml_str = toml::to_string_pretty(&cfg).unwrap();
        let parsed: RulesConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(cfg, parsed);
    }

    #[test]
    fn test_singbox_rules_omits_unknown_cgroup_and_fwmark() {
        let mut cfg = RulesConfig::default();
        cfg.custom_rules.push(RuleItem {
            id: "per_app_bypass".into(),
            description: Some("Per-app bypass for steam".into()),
            enabled: true,
            action: RuleAction::Direct,
            ports: vec!["8080".into()],
            protocols: vec!["tcp".into()],
            process_names: vec!["steam".into()],
            uids: vec![1000],
            cgroups: vec!["/sys/fs/cgroup/bypass".into()],
            fwmark: Some(0x100),
            ..Default::default()
        });
        let sb_rules = cfg.to_singbox_rules();
        let custom_rule = sb_rules
            .iter()
            .find(|r| r.get("process_name").is_some())
            .expect("Rule with process_name should exist");
        assert_eq!(custom_rule["outbound"], "direct");
        assert!(custom_rule.get("cgroup_path").is_none());
        assert!(custom_rule.get("fwmark").is_none());
    }

    #[test]
    fn test_explain_and_semantics_matches_singbox() {
        let mut cfg = RulesConfig::default();
        cfg.custom_rules.push(RuleItem {
            id: "steam_8080".into(),
            enabled: true,
            action: RuleAction::Direct,
            ports: vec!["8080".into()],
            process_names: vec!["steam".into()],
            ..Default::default()
        });

        // Must require BOTH process=steam AND port=8080 (matching sing-box!)
        let no_proc = cfg.explain("example.com", None, Some(8080), Some("firefox"));
        assert_eq!(no_proc.action, RuleAction::Proxy);

        let both = cfg.explain("example.com", None, Some(8080), Some("steam"));
        assert!(both.matched);
        assert_eq!(both.action, RuleAction::Direct);
        assert_eq!(both.rule_id, "steam_8080");
    }

    #[test]
    fn test_explain_presets_and_cidr() {
        let mut cfg = RulesConfig::default();
        assert_eq!(
            cfg.explain("192.168.1.1", None, None, None).action,
            RuleAction::Direct
        );
        assert_eq!(
            cfg.explain("ads.doubleclick.net", None, None, None).action,
            RuleAction::Block
        );
        assert_eq!(
            cfg.explain("github.com", None, None, None).action,
            RuleAction::Proxy
        );
        cfg.presets.direct_domestic = true;
        assert_eq!(
            cfg.explain("bank.ir", None, None, None).action,
            RuleAction::Direct
        );

        assert!(ip_matches_cidr("198.51.100.42", "198.51.100.0/24"));
        assert!(!ip_matches_cidr("198.51.101.42", "198.51.100.0/24"));
        assert!(ip_matches_cidr("2001:db8:abcd::5", "2001:db8:abcd::/48"));
        assert!(!ip_matches_cidr("2001:db8:ffff::5", "2001:db8:abcd::/48"));
    }
}
