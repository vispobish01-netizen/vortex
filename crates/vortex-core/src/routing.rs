use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

pub const DEFAULT_RULES_VERSION: u32 = 1;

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
    #[serde(default = "default_dns_remote")]
    pub dns_remote: String,
    #[serde(default = "default_dns_direct")]
    pub dns_direct: String,
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: u16,
}

fn default_fragment_length() -> String {
    "100-200".to_string()
}

fn default_fragment_interval() -> String {
    "10-20".to_string()
}

fn default_dns_remote() -> String {
    "1.1.1.1".to_string()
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
                    geoip: Vec::new(),
                    geosite: Vec::new(),
                    ports: Vec::new(),
                    protocols: Vec::new(),
                    process_names: Vec::new(),
                    uids: Vec::new(),
                    cgroups: Vec::new(),
                    fwmark: None,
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
                    ip_cidrs: Vec::new(),
                    geoip: Vec::new(),
                    geosite: Vec::new(),
                    ports: Vec::new(),
                    protocols: Vec::new(),
                    process_names: Vec::new(),
                    uids: Vec::new(),
                    cgroups: Vec::new(),
                    fwmark: None,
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

impl RulesConfig {
    /// Loads rules from the given path or defaults to `~/.config/vortex/rules.toml`.
    /// Also performs one-time migration of custom domains from legacy `routing.json` if present.
    pub fn load_from(path: &Path) -> Result<Self> {
        let mut cfg = if !path.exists() {
            Self::default()
        } else {
            let content = fs::read_to_string(path)
                .with_context(|| format!("Failed to read rules config from {path:?}"))?;
            toml::from_str(&content)
                .with_context(|| format!("Failed to parse TOML from {path:?}"))?
        };

        for r in &mut cfg.custom_rules {
            if r.id == "block_telemetry" {
                r.geosite.retain(|g| g != "category-ads-all");
            }
        }

        // One-time import from legacy routing.json in same config dir or /etc/vortex
        let mut migrated = false;
        let legacy_candidates = [
            path.parent()
                .map(|p| p.join("routing.json"))
                .unwrap_or_else(|| PathBuf::from("/etc/vortex/routing.json")),
            PathBuf::from("/etc/vortex/routing.json"),
        ];
        for legacy_path in legacy_candidates {
            if legacy_path.exists() {
                if let Ok(raw) = fs::read_to_string(&legacy_path) {
                    if let Ok(leg) = serde_json::from_str::<LegacyRoutingJson>(&raw) {
                        if !leg.bypass_lan && cfg.presets.bypass_lan {
                            cfg.presets.bypass_lan = false;
                            migrated = true;
                        }
                        for d in leg.direct_domains {
                            if !DEFAULT_LEGACY_DOMAINS.contains(&d.as_str()) {
                                migrated |= cfg.add_domain_rule_in_memory(
                                    "cli_direct",
                                    RuleAction::Direct,
                                    &d,
                                );
                            }
                        }
                        for d in leg.blocked_domains {
                            migrated |=
                                cfg.add_domain_rule_in_memory("cli_block", RuleAction::Block, &d);
                        }
                    }
                }
                if migrated {
                    let _ = fs::rename(&legacy_path, legacy_path.with_extension("json.migrated"));
                    break;
                }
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

    /// Adds a per-process routing rule (`Direct`, `Proxy`, or `Block`).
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
            description: Some(format!("Per-application {:?} rules", action)),
            enabled: true,
            action,
            process_names: vec![proc_name],
            ..Default::default()
        });
        true
    }

    /// Removes a rule by exact ID or 1-based rule index, or strips a matching domain/process entry.
    pub fn remove_rule(&mut self, target: &str) -> bool {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Ok(idx1) = trimmed.parse::<usize>() {
            if idx1 >= 1 && idx1 <= self.custom_rules.len() {
                self.custom_rules.remove(idx1 - 1);
                return true;
            }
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
                || !r.cgroups.is_empty()
                || !r.protocols.is_empty()
        });
        removed
    }

    /// Toggles a boolean routing preset by name (`bypass_lan`, `block_ads`, `direct_domestic`, `proxy_all`, `tls_fragment`, `ipv6`, `fake_dns`).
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
            other => {
                return Err(format!("Unknown routing preset '{other}'"));
            }
        };
        Ok(val)
    }

    pub fn to_legacy_routing_config(&self) -> crate::model::RoutingConfig {
        let mut direct_domains = Vec::new();
        let mut blocked_domains = Vec::new();
        for r in &self.custom_rules {
            if !r.enabled {
                continue;
            }
            for d in &r.domains {
                let val = match d {
                    DomainMatcher::Exact(s)
                    | DomainMatcher::Suffix(s)
                    | DomainMatcher::Keyword(s) => s.clone(),
                    DomainMatcher::Regex(s) => s.clone(),
                };
                match r.action {
                    RuleAction::Direct => direct_domains.push(val),
                    RuleAction::Block => blocked_domains.push(val),
                    _ => {}
                }
            }
        }
        crate::model::RoutingConfig {
            bypass_lan: self.presets.bypass_lan,
            direct_domains,
            blocked_domains,
        }
    }

    /// Saves rules atomically using temp file and rename with mode 0600.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            crate::crypto::fix_file_ownership(parent);
        }
        let serialized =
            toml::to_string_pretty(self).context("Failed to serialize RulesConfig to TOML")?;

        let tmp_path = path.with_extension(format!("tmp.{}", std::process::id()));
        fs::write(&tmp_path, serialized)
            .with_context(|| format!("Failed to write temporary rules file at {tmp_path:?}"))?;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        crate::crypto::fix_file_ownership(&tmp_path);

        fs::rename(&tmp_path, path)
            .with_context(|| format!("Failed to atomically rename {tmp_path:?} to {path:?}"))?;
        crate::crypto::fix_file_ownership(path);
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        let p = rules_file_path();
        self.save_to(&p)
    }

    /// Converts routing configuration into sing-box routing rules JSON.
    pub fn to_singbox_rules(&self) -> Vec<serde_json::Value> {
        let mut rules = vec![
            serde_json::json!({"action": "sniff"}),
            serde_json::json!({"protocol": "dns", "action": "hijack-dns"}),
        ];

        // 1. Preset: Bypass LAN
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

        // 2. Preset: Block Ads
        if self.presets.block_ads {
            rules.push(serde_json::json!({
                "domain_suffix": [
                    "doubleclick.net",
                    "googleadservices.com",
                    "adservice.google.com",
                    "googlesyndication.com",
                    "adnxs.com"
                ],
                "domain_keyword": [
                    "adservice",
                    "telemetry",
                    "analytics"
                ],
                "action": "reject"
            }));
        }

        // 3. Preset: Direct Domestic
        if self.presets.direct_domestic {
            rules.push(serde_json::json!({
                "rule_set": ["geoip-cn", "geoip-ir"],
                "outbound": "direct"
            }));
        }

        // 4. Custom User Rules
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
                RuleAction::Proxy => {
                    obj.insert("outbound".into(), serde_json::Value::String("proxy".into()));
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
                RuleAction::ProxyGroup => {
                    let group = r.target_group.as_deref().unwrap_or("proxy");
                    obj.insert("outbound".into(), serde_json::Value::String(group.into()));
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
                    } else if let Some((a, b)) = s.split_once('-').or_else(|| s.split_once(':')) {
                        if let (Ok(start), Ok(end)) =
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
            if !r.cgroups.is_empty() {
                obj.insert("cgroup_path".into(), serde_json::json!(r.cgroups));
            }
            // Note: sing-box 1.14.x route rules have no numeric fwmark matcher (`wifi_ssid` expects string SSIDs).
            // Omit `r.fwmark` from rule JSON to prevent schema FATAL errors.

            rules.push(serde_json::Value::Object(obj));
        }

        rules
    }

    /// Evaluates target destination and explains rule matching result.
    pub fn explain(
        &self,
        target: &str,
        protocol: Option<&str>,
        port: Option<u16>,
        process: Option<&str>,
    ) -> ExplainResult {
        let t = target.trim().to_lowercase();
        let port_str = port.map(|p| p.to_string());

        // 1. Evaluate Presets first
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
            let is_ad = ["doubleclick.net", "ads.", "analytics.", "telemetry."]
                .iter()
                .any(|pat| t.contains(pat));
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

        // 2. Evaluate Custom Rules sequentially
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

            let mut matched = false;
            let mut reason = String::new();

            // Match domains
            for d in &r.domains {
                match d {
                    DomainMatcher::Exact(e) if t == e.to_lowercase() => {
                        matched = true;
                        reason = format!("exact domain match '{e}'");
                        break;
                    }
                    DomainMatcher::Suffix(s)
                        if t == s.to_lowercase()
                            || t.ends_with(&format!(".{}", s.to_lowercase())) =>
                    {
                        matched = true;
                        reason = format!("domain suffix match '.{s}'");
                        break;
                    }
                    DomainMatcher::Keyword(k) if t.contains(&k.to_lowercase()) => {
                        matched = true;
                        reason = format!("domain keyword match '{k}'");
                        break;
                    }
                    DomainMatcher::Regex(rx) => {
                        if let Ok(re) = Regex::new(rx) {
                            if re.is_match(&t) {
                                matched = true;
                                reason = format!("domain regex match '{rx}'");
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            }

            // Match IP CIDR prefix or exact IP using proper bitmask arithmetic
            if !matched && !r.ip_cidrs.is_empty() {
                for cidr in &r.ip_cidrs {
                    if ip_matches_cidr(&t, cidr) {
                        matched = true;
                        reason = format!("IP/CIDR match '{cidr}'");
                        break;
                    }
                }
            }

            // Match port or port range
            if !matched && !r.ports.is_empty() {
                if let Some(p_num) = port {
                    if r.ports.iter().any(|spec| port_matches_spec(p_num, spec)) {
                        matched = true;
                        reason = format!("destination port match '{p_num}'");
                    }
                } else if let Some(ref p_str) = port_str {
                    if r.ports.contains(p_str) {
                        matched = true;
                        reason = format!("destination port match '{p_str}'");
                    }
                }
            }

            // Match protocol
            if !matched && !r.protocols.is_empty() {
                if let Some(proto) = protocol {
                    if r.protocols.iter().any(|x| x.eq_ignore_ascii_case(proto)) {
                        matched = true;
                        reason = format!("protocol match '{proto}'");
                    }
                }
            }

            // Match process name
            if !matched && !r.process_names.is_empty() {
                if let Some(proc_name) = process {
                    if r.process_names
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(proc_name))
                    {
                        matched = true;
                        reason = format!("process name match '{proc_name}'");
                    }
                }
            }

            if matched {
                return ExplainResult {
                    target: target.to_string(),
                    matched: true,
                    rule_id: r.id.clone(),
                    rule_index: idx + 1,
                    action: r.action,
                    reason,
                };
            }
        }

        // 3. Fallback default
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

/// Checks whether a parsed or string IP falls within a CIDR (`10.0.0.0/8` or `2001:db8::/32`).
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
        return cidr.parse::<IpAddr>().map(|c| c == ip).unwrap_or(false);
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
    if let Some((a, b)) = s.split_once('-').or_else(|| s.split_once(':')) {
        if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
            let (start, end) = if lo <= hi { (lo, hi) } else { (hi, lo) };
            return port >= start && port <= end;
        }
    }
    false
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
    fn test_singbox_rules_conversion() {
        let cfg = RulesConfig::default();
        let sb_rules = cfg.to_singbox_rules();
        assert!(!sb_rules.is_empty());
        let has_sniff = sb_rules.iter().any(|r| r["action"] == "sniff");
        assert!(has_sniff);
    }

    #[test]
    fn test_explain_bypass_lan() {
        let cfg = RulesConfig::default();
        let res = cfg.explain("192.168.1.1", None, None, None);
        assert!(res.matched);
        assert_eq!(res.action, RuleAction::Direct);

        let res_lan = cfg.explain("router.lan", None, None, None);
        assert!(res_lan.matched);
        assert_eq!(res_lan.action, RuleAction::Direct);
    }

    #[test]
    fn test_explain_block_ads() {
        let cfg = RulesConfig::default();
        let res = cfg.explain("ads.doubleclick.net", None, None, None);
        assert!(res.matched);
        assert_eq!(res.action, RuleAction::Block);
    }

    #[test]
    fn test_explain_fallback_proxy() {
        let cfg = RulesConfig::default();
        let res = cfg.explain("github.com", None, None, None);
        assert_eq!(res.action, RuleAction::Proxy);
    }

    #[test]
    fn test_app_and_cgroup_split_tunneling_rule_generation() {
        let mut cfg = RulesConfig::default();
        cfg.custom_rules.push(RuleItem {
            id: "per_app_bypass".into(),
            description: Some("Per-app bypass for steam and torrents".into()),
            enabled: true,
            action: RuleAction::Direct,
            target_group: None,
            domains: Vec::new(),
            ip_cidrs: Vec::new(),
            geoip: Vec::new(),
            geosite: Vec::new(),
            ports: vec!["8080".into()],
            protocols: vec!["tcp".into()],
            process_names: vec!["steam".into(), "qbittorrent".into()],
            uids: vec![1000],
            cgroups: vec!["/sys/fs/cgroup/bypass".into()],
            fwmark: Some(0x100),
        });
        let sb_rules = cfg.to_singbox_rules();
        let custom_rule = sb_rules
            .iter()
            .find(|r| r.get("process_name").is_some())
            .expect("Rule with process_name should exist");
        assert_eq!(custom_rule["outbound"], "direct");
        assert_eq!(
            custom_rule["process_name"],
            serde_json::json!(["steam", "qbittorrent"])
        );
        assert_eq!(custom_rule["user_id"], serde_json::json!([1000]));
        assert_eq!(
            custom_rule["cgroup_path"],
            serde_json::json!(["/sys/fs/cgroup/bypass"])
        );
    }

    #[test]
    fn test_legacy_routing_json_migration_and_domain_ops() {
        let tmp = std::env::temp_dir().join(format!("vortex_route_mig_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let legacy_path = tmp.join("routing.json");
        fs::write(
            &legacy_path,
            r#"{"bypass_lan": false, "direct_domains": ["mybank.example"], "blocked_domains": ["ads.example"]}"#,
        )
        .unwrap();

        let rules_path = tmp.join("rules.toml");
        let mut cfg = RulesConfig::load_from(&rules_path).unwrap();
        assert!(!cfg.presets.bypass_lan);
        assert!(!legacy_path.exists());
        assert!(tmp.join("routing.json.migrated").exists());

        let legacy_view = cfg.to_legacy_routing_config();
        assert!(legacy_view
            .direct_domains
            .contains(&"mybank.example".to_string()));
        assert!(legacy_view
            .blocked_domains
            .contains(&"ads.example".to_string()));

        assert!(cfg.add_bypass_domain("extra.direct"));
        assert!(cfg.add_block_domain("extra.block"));
        assert!(cfg.clear_cli_domain_rules());
        let cleared = cfg.to_legacy_routing_config();
        assert!(!cleared
            .direct_domains
            .contains(&"mybank.example".to_string()));
        assert!(!cleared.direct_domains.contains(&"extra.direct".to_string()));
        assert!(!cleared.blocked_domains.contains(&"extra.block".to_string()));
        assert!(cleared.direct_domains.contains(&"local".to_string()));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_ports_cidr_bitmask_and_preset_controls() {
        let mut cfg = RulesConfig::default();
        assert!(cfg.add_process_rule("firefox", RuleAction::Direct));
        assert!(!cfg.add_process_rule("firefox", RuleAction::Direct));
        let exp_app = cfg.explain("example.com", None, None, Some("firefox"));
        assert_eq!(exp_app.action, RuleAction::Direct);

        cfg.custom_rules.push(RuleItem {
            id: "cidr_and_port".into(),
            description: None,
            enabled: true,
            action: RuleAction::Block,
            ports: vec!["8080".into(), "9000-9100".into()],
            ip_cidrs: vec!["198.51.100.0/24".into(), "2001:db8:abcd::/48".into()],
            ..Default::default()
        });

        let sb = cfg.to_singbox_rules();
        let rule = sb
            .iter()
            .find(|r| r.get("port_range").is_some())
            .expect("should convert range to port_range");
        assert_eq!(rule["port"], serde_json::json!([8080]));
        assert_eq!(rule["port_range"], serde_json::json!(["9000:9100"]));
        assert!(rule.get("wifi_ssid").is_none());

        assert!(ip_matches_cidr("198.51.100.42", "198.51.100.0/24"));
        assert!(!ip_matches_cidr("198.51.101.42", "198.51.100.0/24"));
        assert!(ip_matches_cidr(
            "2001:db8:abcd:0001::5",
            "2001:db8:abcd::/48"
        ));
        assert!(!ip_matches_cidr("2001:db8:ffff::5", "2001:db8:abcd::/48"));

        assert!(cfg.explain("198.51.100.25", None, None, None).matched);
        assert!(cfg.explain("some-host", None, Some(9050), None).matched);

        assert!(cfg.toggle_preset("ipv6").unwrap());
        assert!(cfg.presets.ipv6);
        assert!(cfg.remove_rule("cidr_and_port"));
    }
}
