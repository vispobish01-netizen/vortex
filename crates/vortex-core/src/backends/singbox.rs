use crate::backend::Backend;
use crate::error::{Result, ResultExt, VortexError};
use crate::model::{Profile, ProfilePayloadKind};
use crate::privilege::{
    PrivilegeStrategy, check_sudo_passwordless, resolve_singbox_binary, run_preflight_check,
};
use crate::routing::RulesConfig;
use crate::shield::{parse_endpoint, resolve_server_ips};
use crate::tunnel::{
    Session, default_egress_interface, iface_exists, ipv6_supported, is_proxy_only_mode, kill_pid,
    now, proc_alive, spawn_detached_with_log, tail_log_from, write_secret_path,
};
use crate::xray::XrayBackend;
use crate::xray::config::extract_xray_outbound_hosts;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::sleep;
use std::time::Duration;

pub use crate::net::{
    SINGBOX_TUN_CIDR_V4, SINGBOX_TUN_CIDR_V6, SINGBOX_TUN_DNS_V4, SINGBOX_TUN_IFACE,
    SINGBOX_TUN_V4_OCTETS, SINGBOX_TUN_V6_PREFIX,
};
pub const SINGBOX_MIXED_PORT: u16 = 1080;

static SB_CHECK_SEQ: AtomicU64 = AtomicU64::new(1);

/// Sing-box tunnel backend acting as Master Router (TUN + Clash API + unified routing rules).
pub struct SingBoxBackend;

impl SingBoxBackend {
    pub fn new() -> Self {
        Self
    }

    /// Minimal local mixed-proxy sing-box configuration for ephemeral `vortex exec` invocations.
    pub fn build_ephemeral_config(outbound: Value, log_path: &Path, socks_port: u16) -> Value {
        json!({
            "log": { "level": "error", "output": log_path.to_string_lossy() },
            "dns": {
                "servers": [
                    { "type": "https", "tag": "bootstrap", "server": "1.1.1.1", "path": "/dns-query" },
                    { "type": "https", "tag": "remote", "server": "1.1.1.1", "path": "/dns-query", "detour": "proxy" }
                ],
                "final": "remote"
            },
            "inbounds": [{
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port
            }],
            "outbounds": [outbound, { "type": "direct", "tag": "direct" }],
            "route": { "default_domain_resolver": "bootstrap", "final": "proxy" }
        })
    }

    /// Extracts `(server, port)` pairs from `outbounds` and `endpoints` in a sing-box JSON config.
    pub fn extract_singbox_outbound_hosts(val: &Value) -> Vec<(String, u16)> {
        let mut hosts = Vec::new();
        for section in ["outbounds", "endpoints"] {
            if let Some(arr) = val.get(section).and_then(Value::as_array) {
                for ob in arr {
                    if let Some(srv) = ob.get("server").and_then(Value::as_str) {
                        let trimmed = srv.trim();
                        if !trimmed.is_empty() && !hosts.iter().any(|(h, _)| h == trimmed) {
                            let port = ob
                                .get("server_port")
                                .and_then(Value::as_u64)
                                .and_then(|p| u16::try_from(p).ok())
                                .unwrap_or(443);
                            hosts.push((trimmed.to_string(), port));
                        }
                    }
                }
            }
        }
        hosts
    }

    /// Applies native sing-box `tls.fragment` + `tls.record_fragment` on TCP TLS outbounds.
    pub fn apply_singbox_anti_dpi(
        outbound: &mut Value,
        rules_cfg: &RulesConfig,
        profile_has_frag: bool,
    ) {
        if !(rules_cfg.presets.tls_fragment || rules_cfg.presets.stealth || profile_has_frag) {
            return;
        }
        let ty = outbound
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(ty.as_str(), "vless" | "vmess" | "trojan" | "anytls") {
            return;
        }
        if let Some(tls) = outbound.get_mut("tls").and_then(Value::as_object_mut)
            && tls.get("enabled").and_then(Value::as_bool) == Some(true)
        {
            tls.entry("fragment").or_insert_with(|| json!(true));
            tls.entry("record_fragment").or_insert_with(|| json!(true));
        }
    }

    fn resolve_exclude_cidrs(profile: &Profile) -> (Vec<String>, Vec<String>) {
        let mut raw_ips = Vec::new();
        let mut cidrs = Vec::new();

        let mut push_ip = |ip: IpAddr| {
            let ip_s = ip.to_string();
            if !raw_ips.contains(&ip_s) {
                raw_ips.push(ip_s);
            }
            let cidr = match ip {
                IpAddr::V4(v4) => format!("{v4}/32"),
                IpAddr::V6(v6) => format!("{v6}/128"),
            };
            if !cidrs.contains(&cidr) {
                cidrs.push(cidr);
            }
        };

        let mut resolve_host = |host: &str, port: u16| {
            let trimmed = host.trim();
            if trimmed.is_empty() || trimmed == "custom" {
                return;
            }
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                push_ip(ip);
            }
            for ip in resolve_server_ips(trimmed, port) {
                push_ip(ip);
            }
        };

        let (host, port_opt) = parse_endpoint(&profile.server);
        let port = profile.port.or(port_opt).unwrap_or(443);
        resolve_host(&host, port);

        if profile.data.trim().starts_with('{')
            && let Ok(val) = serde_json::from_str::<Value>(profile.data.trim())
        {
            for (extra_host, extra_port) in Self::extract_singbox_outbound_hosts(&val) {
                resolve_host(&extra_host, extra_port);
            }
            for extra_host in extract_xray_outbound_hosts(&val) {
                resolve_host(&extra_host, port);
            }
        }

        (raw_ips, cidrs)
    }

    fn preferred_tun_stack() -> &'static str {
        match resolve_singbox_binary() {
            Some(bin) if !crate::privilege::singbox_supports_gvisor(&bin) => "mixed",
            _ => "gvisor",
        }
    }

    fn build_inbounds_with_port(
        is_proxy_only: bool,
        exclude_cidrs: &[String],
        tun_mtu: u16,
        enable_ipv6: bool,
        mixed_port: u16,
    ) -> Vec<Value> {
        let mtu = tun_mtu.clamp(1280, 9000);
        if is_proxy_only {
            vec![json!({
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": mixed_port
            })]
        } else {
            let addrs = if enable_ipv6 && ipv6_supported() {
                json!([SINGBOX_TUN_CIDR_V4, SINGBOX_TUN_CIDR_V6])
            } else {
                json!([SINGBOX_TUN_CIDR_V4])
            };
            let stack = Self::preferred_tun_stack();
            let mut tun = json!({
                "type": "tun",
                "tag": "tun-in",
                "interface_name": SINGBOX_TUN_IFACE,
                "address": addrs,
                "mtu": mtu,
                "auto_route": true,
                // Keep auto_redirect off: Linux non-root CAP_NET_ADMIN TUN works cleanly via
                // auto_route policy routing and keeps all TCP+UDP traffic visible on vx0 stats.
                "auto_redirect": false,
                "strict_route": true,
                // Use gVisor userspace TCP/IP stack whenever available: unlike `system`/`mixed`,
                // gVisor does not re-inject TCP SYNs back into IN=vx0 against default-deny host
                // firewalls (UFW / firewalld / nftables), preventing `[UFW BLOCK]` drops.
                "stack": stack,
                "endpoint_independent_nat": true
            });
            if !exclude_cidrs.is_empty() {
                tun["route_exclude_address"] = json!(exclude_cidrs);
            }
            vec![
                tun,
                json!({
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": mixed_port
                }),
            ]
        }
    }

    fn build_inbounds(
        is_proxy_only: bool,
        exclude_cidrs: &[String],
        tun_mtu: u16,
        enable_ipv6: bool,
    ) -> Vec<Value> {
        Self::build_inbounds_with_port(
            is_proxy_only,
            exclude_cidrs,
            tun_mtu,
            enable_ipv6,
            SINGBOX_MIXED_PORT,
        )
    }

    fn build_rule_sets(
        rules_cfg: &RulesConfig,
        rules: &[Value],
        dns_rules: &[Value],
    ) -> Vec<Value> {
        let mut tags: Vec<String> = Vec::new();
        if rules_cfg.presets.direct_domestic {
            for t in ["geoip-cn", "geoip-ir", "geosite-ir"] {
                tags.push(t.to_string());
            }
        }
        for r in rules.iter().chain(dns_rules.iter()) {
            if let Some(arr) = r.get("rule_set").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(tag) = item.as_str()
                        && !tags.iter().any(|t| t == tag)
                    {
                        tags.push(tag.to_string());
                    }
                }
            }
        }
        tags.into_iter()
            .filter_map(|tag| {
                if let Some(local_path) = crate::core_mgr::cached_ruleset_path(&tag) {
                    return Some(json!({
                        "tag": tag,
                        "type": "local",
                        "format": "binary",
                        "path": local_path.to_string_lossy()
                    }));
                }
                let url = crate::core_mgr::RULESET_FILES
                    .iter()
                    .find(|(file, _)| file.strip_suffix(".srs") == Some(tag.as_str()))
                    .map(|(_, u)| (*u).to_string())
                    .or_else(|| {
                        if tag.starts_with("geoip-") {
                            Some(format!(
                                "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{tag}.srs"
                            ))
                        } else if tag.starts_with("geosite-") {
                            Some(format!(
                                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{tag}.srs"
                            ))
                        } else {
                            None
                        }
                    })?;
                Some(json!({
                    "tag": tag,
                    "type": "remote",
                    "format": "binary",
                    "url": url,
                    "download_detour": "proxy"
                }))
            })
            .collect()
    }

    /// Parses `https://host:port/path`, `tls://host:port`, `udp://host:port`, or bare host/IP
    /// into a sing-box 1.12+/1.14+ DNS server object preserving port and `DoH` path.
    pub fn build_dns_server(spec: &str, tag: &str, detour: Option<&str>) -> Value {
        let s = spec.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("local") {
            return json!({"type": "local", "tag": tag});
        }

        let (kind, default_port, url_candidate) = if s.starts_with("https://") {
            ("https", 443u16, s.to_string())
        } else if s.starts_with("tls://") {
            ("tls", 853u16, s.to_string())
        } else if s.starts_with("udp://") {
            ("udp", 53u16, s.to_string())
        } else if detour.is_some() {
            let formatted = if s.contains(':') && !s.starts_with('[') && s.parse::<IpAddr>().is_ok()
            {
                format!("https://[{s}]/dns-query")
            } else {
                format!("https://{s}/dns-query")
            };
            ("https", 443u16, formatted)
        } else {
            let (h, p) = parse_endpoint(s);
            let host = if h.is_empty() {
                "1.1.1.1".to_string()
            } else {
                h
            };
            let mut obj = json!({"type": "udp", "tag": tag, "server": host});
            if let Some(port) = p
                && port != 53
            {
                obj["server_port"] = json!(port);
            }
            if host.parse::<IpAddr>().is_err() {
                obj["domain_resolver"] = json!("bootstrap");
            }
            return obj;
        };

        let (server_host, port_opt, path_opt) = if let Ok(parsed) = url::Url::parse(&url_candidate)
        {
            let h = parsed
                .host_str()
                .unwrap_or("1.1.1.1")
                .trim_matches(|c| c == '[' || c == ']')
                .to_string();
            let path = if kind == "https" && !parsed.path().is_empty() && parsed.path() != "/" {
                Some(parsed.path().to_string())
            } else {
                None
            };
            (h, parsed.port(), path)
        } else {
            let (h, p) = parse_endpoint(s);
            (if h.is_empty() { "1.1.1.1".into() } else { h }, p, None)
        };

        let mut obj = json!({
            "type": kind,
            "tag": tag,
            "server": server_host
        });
        if let Some(port) = port_opt
            && port != default_port
        {
            obj["server_port"] = json!(port);
        }
        if let Some(path) = path_opt {
            obj["path"] = json!(path);
        }
        if let Some(d) = detour {
            obj["detour"] = json!(d);
        }
        if server_host.parse::<IpAddr>().is_err() {
            obj["domain_resolver"] = json!("bootstrap");
        }
        obj
    }

    /// Builds a complete sing-box 1.14+ JSON configuration around an outbound.
    pub fn build_config_with_outbound(
        outbound: Value,
        raw_server_ips: &[String],
        exclude_cidrs: &[String],
        log_path: &Path,
        is_proxy_only: bool,
        clash_secret: &str,
    ) -> Value {
        let rules_cfg = RulesConfig::load();
        let mut rules = Vec::new();
        if !raw_server_ips.is_empty() {
            rules.push(json!({
                "ip_cidr": raw_server_ips.iter().map(|ip| {
                    if ip.contains('/') {
                        ip.clone()
                    } else if ip.contains(':') {
                        format!("{ip}/128")
                    } else {
                        format!("{ip}/32")
                    }
                }).collect::<Vec<_>>(),
                "outbound": "direct"
            }));
        }
        rules.extend(rules_cfg.to_singbox_rules());

        // Split-horizon DNS rules (domain-based ONLY — never put IP geoip rule-sets in dns.rules
        // which would leak foreign queries to local-dns first!).
        let mut dns_rules = Vec::new();
        if rules_cfg.presets.bypass_lan {
            dns_rules.push(json!({
                "domain_suffix": ["local", "lan", "home.arpa", "localdomain"],
                "server": "local-dns"
            }));
        }
        if rules_cfg.presets.direct_domestic {
            dns_rules.push(json!({
                "domain_suffix": [".ir", ".cn"],
                "rule_set": ["geosite-ir"],
                "server": "local-dns"
            }));
        }

        let rule_sets = Self::build_rule_sets(&rules_cfg, &rules, &dns_rules);
        crate::tunnel::sanitize_singbox_rules(&mut rules, &rule_sets);
        crate::tunnel::sanitize_singbox_rules(&mut dns_rules, &rule_sets);

        let direct_dns_spec = if !is_proxy_only
            && (rules_cfg.presets.dns_direct.trim().is_empty()
                || rules_cfg
                    .presets
                    .dns_direct
                    .trim()
                    .eq_ignore_ascii_case("local"))
        {
            // Avoid DNS loop when systemd-resolved (127.0.0.53) routes queries into vx0.
            crate::tunnel::non_loopback_upstream_dns()
        } else {
            rules_cfg.presets.dns_direct.clone()
        };
        let direct_dns = Self::build_dns_server(&direct_dns_spec, "local-dns", None);
        let remote_dns =
            Self::build_dns_server(&rules_cfg.presets.dns_remote, "remote", Some("proxy"));

        let mut dns_servers = vec![
            direct_dns,
            json!({"type": "https", "tag": "bootstrap", "server": "1.1.1.1", "path": "/dns-query"}),
            remote_dns,
        ];
        if rules_cfg.presets.fake_dns {
            dns_servers.push(json!({
                "type": "fakeip",
                "tag": "fakeip",
                "inet4_range": "198.18.0.0/15",
                "inet6_range": "fc00::/18"
            }));
            dns_rules.push(json!({
                "query_type": ["A", "AAAA"],
                "server": "fakeip"
            }));
        }

        let dns_strategy = if rules_cfg.presets.ipv6 && ipv6_supported() {
            "prefer_ipv4"
        } else {
            "ipv4_only"
        };
        let dns_final = if rules_cfg.presets.proxy_all {
            "remote"
        } else {
            "local-dns"
        };
        let route_final = if rules_cfg.presets.proxy_all {
            "proxy"
        } else {
            "direct"
        };
        let default_resolver = if rules_cfg.presets.stealth
            || rules_cfg.presets.tls_fragment
            || (rules_cfg.presets.proxy_all && !rules_cfg.presets.direct_domestic)
        {
            "bootstrap"
        } else {
            "local-dns"
        };

        json!({
            "log": {
                "level": "warn",
                "timestamp": true,
                "output": log_path.to_string_lossy()
            },
            "dns": {
                "servers": dns_servers,
                "rules": dns_rules,
                "final": dns_final,
                "strategy": dns_strategy,
                "cache_capacity": 8192
            },
            "inbounds": Self::build_inbounds(
                is_proxy_only,
                exclude_cidrs,
                rules_cfg.presets.tun_mtu,
                rules_cfg.presets.ipv6,
            ),
            "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
            "route": {
                "auto_detect_interface": !is_proxy_only,
                "default_domain_resolver": default_resolver,
                "final": route_final,
                "rules": rules,
                "rule_set": rule_sets
            },
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:9090",
                    "secret": clash_secret
                }
            }
        })
    }

    /// Builds a headless multi-outbound sing-box config with authenticated Clash API for batch delay probing.
    pub fn build_probe_config(outbounds: Vec<Value>, clash_port: u16, clash_secret: &str) -> Value {
        let mut all_outbounds = outbounds;
        all_outbounds.push(json!({"type": "direct", "tag": "direct"}));
        json!({
            "log": {"level": "error"},
            "dns": {
                "servers": [{"type": "https", "tag": "remote", "server": "1.1.1.1", "path": "/dns-query"}],
                "final": "remote"
            },
            "outbounds": all_outbounds,
            "route": {
                "default_domain_resolver": "remote",
                "final": "direct"
            },
            "experimental": {
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{clash_port}"),
                    "secret": clash_secret
                }
            }
        })
    }

    /// Patches a lossless full sing-box JSON config using explicit mixed/Clash ports
    /// so validation and ephemeral probing never collide with an active `1080`/`9090` session.
    pub fn patch_custom_config_with_ports(
        mut cfg: Value,
        log_path: &Path,
        is_proxy_only: bool,
        mixed_port: u16,
        clash_port: u16,
        clash_secret: &str,
    ) -> Result<Value> {
        let mut exclude_cidrs = Vec::new();
        for (srv, port) in Self::extract_singbox_outbound_hosts(&cfg) {
            for ip in resolve_server_ips(srv.trim(), port) {
                let cidr = match ip {
                    IpAddr::V4(v4) => format!("{v4}/32"),
                    IpAddr::V6(v6) => format!("{v6}/128"),
                };
                if !exclude_cidrs.contains(&cidr) {
                    exclude_cidrs.push(cidr);
                }
            }
        }
        for host in extract_xray_outbound_hosts(&cfg) {
            for ip in resolve_server_ips(host.trim(), 443) {
                let cidr = match ip {
                    IpAddr::V4(v4) => format!("{v4}/32"),
                    IpAddr::V6(v6) => format!("{v6}/128"),
                };
                if !exclude_cidrs.contains(&cidr) {
                    exclude_cidrs.push(cidr);
                }
            }
        }

        let rules_cfg = RulesConfig::load();
        let obj = cfg.as_object_mut().ok_or_else(|| {
            VortexError::Backend("Custom sing-box config must be a JSON object".into())
        })?;
        // Strip non-standard metadata field commonly included by clients (v2rayN/Throne/Vortex).
        obj.remove("remarks");

        let log_val = obj
            .entry("log")
            .or_insert_with(|| json!({"level": "warn", "timestamp": true}));
        if !log_val.is_object() {
            *log_val = json!({"level": "warn", "timestamp": true});
        }
        if let Some(log_obj) = log_val.as_object_mut() {
            log_obj.insert("output".to_string(), json!(log_path.to_string_lossy()));
        }

        obj.insert(
            "inbounds".to_string(),
            Value::Array(Self::build_inbounds_with_port(
                is_proxy_only,
                &exclude_cidrs,
                rules_cfg.presets.tun_mtu,
                rules_cfg.presets.ipv6,
                mixed_port,
            )),
        );

        let outbounds = obj
            .entry("outbounds")
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = outbounds.as_array_mut() {
            for ob in arr.iter_mut() {
                Self::apply_singbox_anti_dpi(ob, &rules_cfg, false);
            }
            if !arr.iter().any(|o| o["type"].as_str() == Some("direct")) {
                arr.push(json!({"type": "direct", "tag": "direct"}));
            }
        }

        let exp = obj
            .entry("experimental")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(exp_obj) = exp.as_object_mut() {
            let clash = exp_obj
                .entry("clash_api")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Some(clash_obj) = clash.as_object_mut() {
                clash_obj.insert(
                    "external_controller".to_string(),
                    json!(format!("127.0.0.1:{clash_port}")),
                );
                clash_obj.insert("secret".to_string(), json!(clash_secret));
            }
        }

        Ok(cfg)
    }

    /// Patches a lossless full sing-box JSON config so Vortex owns its inbounds,
    /// log output path, and authenticated Clash API telemetry endpoint.
    pub fn patch_custom_config(
        cfg: Value,
        log_path: &Path,
        is_proxy_only: bool,
        clash_secret: &str,
    ) -> Result<Value> {
        Self::patch_custom_config_with_ports(
            cfg,
            log_path,
            is_proxy_only,
            SINGBOX_MIXED_PORT,
            9090,
            clash_secret,
        )
    }

    fn generate_config(
        &self,
        profile: &Profile,
        log_path: &Path,
        is_proxy_only: bool,
        clash_secret: &str,
    ) -> Result<Value> {
        if profile.payload_kind == ProfilePayloadKind::CustomConfig {
            let cfg: Value = serde_json::from_str(profile.data.trim()).err_ctx(
                VortexError::Backend,
                "Failed to parse custom sing-box JSON config",
            )?;
            return Self::patch_custom_config(cfg, log_path, is_proxy_only, clash_secret);
        }

        let (_, mut outbound, _, _) = crate::parser::singbox_outbound_from_str(&profile.data)?;
        let rules_cfg = RulesConfig::load();
        Self::apply_singbox_anti_dpi(&mut outbound, &rules_cfg, profile.fragment.is_some());
        let (raw_ips, cidrs) = Self::resolve_exclude_cidrs(profile);
        Ok(Self::build_config_with_outbound(
            outbound,
            &raw_ips,
            &cidrs,
            log_path,
            is_proxy_only,
            clash_secret,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn launch_config(
        &self,
        profile: &Profile,
        cfg: &Value,
        runtime_dir: &Path,
        is_proxy_only: bool,
        sidecar_pid: Option<u32>,
        backend_label: &str,
        clash_secret: &str,
    ) -> Result<Session> {
        let singbox_bin = resolve_singbox_binary().ok_or_else(|| {
            VortexError::Backend(
                "sing-box binary not found (install via `pacman -S sing-box`)".to_string(),
            )
        })?;

        let conf_path = runtime_dir.join("singbox.json");
        let log_path = runtime_dir.join("core.log");
        let secret_path = runtime_dir.join("clash_secret");
        let cfg_str = serde_json::to_string_pretty(cfg)?;
        write_secret_path(&conf_path, &cfg_str)?;
        write_secret_path(&secret_path, clash_secret)?;

        let chk = Command::new(&singbox_bin)
            .args(["check", "-c"])
            .arg(&conf_path)
            .output()?;
        if !chk.status.success() {
            let _ = fs::remove_file(&conf_path);
            let _ = fs::remove_file(&secret_path);
            let e = String::from_utf8_lossy(&chk.stderr);
            return Err(VortexError::Backend(format!(
                "sing-box rejected the config: {}",
                e.trim().lines().last().unwrap_or("unknown error")
            )));
        }

        let mut cmd = if is_proxy_only {
            Command::new(&singbox_bin)
        } else {
            if let Some(other_tun) = crate::tunnel::detect_conflicting_tun() {
                let _ = fs::remove_file(&conf_path);
                let _ = fs::remove_file(&secret_path);
                return Err(VortexError::Backend(format!(
                    "Conflicting TUN interface '{other_tun}' is active. Disconnect that VPN first so Vortex can route TUN traffic, or switch Vortex to Proxy mode."
                )));
            }
            let preflight = run_preflight_check();
            if !preflight.tun_device_exists {
                let _ = fs::remove_file(&conf_path);
                return Err(VortexError::Backend("Linux TUN device /dev/net/tun is missing (run `sudo modprobe tun` to enable the kernel TUN driver)".to_string()));
            }

            match preflight.strategy {
                PrivilegeStrategy::DirectRoot | PrivilegeStrategy::FileCapabilities => {
                    Command::new(&singbox_bin)
                }
                PrivilegeStrategy::SudoPasswordless => {
                    let mut c = Command::new("sudo");
                    c.arg("-n").arg(&singbox_bin);
                    c
                }
                _ => {
                    if check_sudo_passwordless() {
                        let mut c = Command::new("sudo");
                        c.arg("-n").arg(&singbox_bin);
                        c
                    } else {
                        let _ = fs::remove_file(&conf_path);
                        return Err(VortexError::Backend("sing-box requires CAP_NET_ADMIN or root to configure TUN interface. Run `vortex setup` to grant passwordless capabilities, authenticate via sudo, or switch to proxy mode using `vortex mode proxy`.".to_string()));
                    }
                }
            }
        };
        cmd.args(["run", "-c"]).arg(&conf_path);

        // Truncate/create core.log with append mode so sing-box's log.output and stderr don't clobber offsets
        let _ = fs::remove_file(&log_path);
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o640)
            .open(&log_path)?;
        crate::crypto::fix_file_ownership(&log_path);
        let pid = spawn_detached_with_log(&mut cmd, log)?;

        if is_proxy_only {
            for _ in 0..40 {
                if !proc_alive(pid) {
                    crate::tunnel::reap_pid(pid);
                    let err_str = tail_log_from(&log_path, 4).join("\n");
                    let _ = fs::remove_file(&conf_path);
                    return Err(VortexError::Backend(format!(
                        "sing-box proxy exited: {}",
                        err_str.trim()
                    )));
                }
                if std::net::TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], SINGBOX_MIXED_PORT)),
                    Duration::from_millis(40),
                )
                .is_ok()
                {
                    return Ok(Session {
                        id: profile.id.clone(),
                        name: profile.name.clone(),
                        kind: profile.kind,
                        server: profile.server.clone(),
                        iface: format!("127.0.0.1:{SINGBOX_MIXED_PORT}"),
                        pid: Some(pid),
                        sidecar_pid,
                        backend: Some(backend_label.to_string()),
                        since: now(),
                        conf: conf_path.to_string_lossy().to_string(),
                    });
                }
                sleep(Duration::from_millis(50));
            }
            kill_pid(pid);
            let _ = fs::remove_file(&conf_path);
            let _ = fs::remove_file(&secret_path);
            return Err(VortexError::Backend(format!(
                "timed out waiting for sing-box proxy on 127.0.0.1:{SINGBOX_MIXED_PORT}"
            )));
        }

        for count in 0..100 {
            if !proc_alive(pid) {
                crate::tunnel::reap_pid(pid);
                let err_log = tail_log_from(&log_path, 5).join("\n");
                let _ = fs::remove_file(&conf_path);
                let _ = fs::remove_file(&secret_path);
                let meaningful = err_log
                    .lines()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("sing-box terminated unexpectedly")
                    .trim();
                if err_log.contains("TUNSETIFF: operation not permitted")
                    || err_log.contains("operation not permitted")
                    || err_log.contains("CAP_NET_ADMIN")
                {
                    return Err(VortexError::Backend(format!(
                        "PRIVILEGE ERROR: sing-box lacks CAP_NET_ADMIN for TUN interface. Run `vortex setup` or authenticate via sudo. (Details: {meaningful})"
                    )));
                }
                return Err(VortexError::Backend(format!(
                    "sing-box exited: {meaningful}"
                )));
            }
            if iface_exists(SINGBOX_TUN_IFACE) {
                let route_ok = Command::new("ip")
                    .args(["route", "show", "table", "all", "dev", SINGBOX_TUN_IFACE])
                    .output()
                    .is_ok_and(|o| {
                        o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty()
                    });
                if route_ok || count >= 30 {
                    crate::tunnel::configure_tun_dns(SINGBOX_TUN_IFACE, SINGBOX_TUN_DNS_V4);
                    return Ok(Session {
                        id: profile.id.clone(),
                        name: profile.name.clone(),
                        kind: profile.kind,
                        server: profile.server.clone(),
                        iface: SINGBOX_TUN_IFACE.to_string(),
                        pid: Some(pid),
                        sidecar_pid,
                        backend: Some(backend_label.to_string()),
                        since: now(),
                        conf: conf_path.to_string_lossy().to_string(),
                    });
                }
            }
            sleep(Duration::from_millis(50));
        }

        kill_pid(pid);
        let _ = fs::remove_file(&conf_path);
        let _ = fs::remove_file(&secret_path);
        Err(VortexError::Backend(
            "timed out waiting for the tunnel interface".to_string(),
        ))
    }

    pub fn start_bridged(
        &self,
        profile: &Profile,
        bridge_socks_port: u16,
        xray_session: &Session,
        runtime_dir: &Path,
    ) -> Result<Session> {
        let is_proxy_only = is_proxy_only_mode(profile);
        let log_path = runtime_dir.join("core.log");
        let clash_secret = crate::crypto::generate_secure_token()?.to_string();
        let (raw_ips, cidrs) = Self::resolve_exclude_cidrs(profile);
        let bridge_outbound = json!({
            "type": "socks",
            "tag": "proxy",
            "server": "127.0.0.1",
            "server_port": bridge_socks_port
        });
        let cfg = Self::build_config_with_outbound(
            bridge_outbound,
            &raw_ips,
            &cidrs,
            &log_path,
            is_proxy_only,
            &clash_secret,
        );
        self.launch_config(
            profile,
            &cfg,
            runtime_dir,
            is_proxy_only,
            xray_session.pid,
            "sing-box+xray",
            &clash_secret,
        )
    }
}

impl Default for SingBoxBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for SingBoxBackend {
    fn name(&self) -> &'static str {
        "sing-box"
    }

    fn is_available(&self) -> bool {
        resolve_singbox_binary().is_some()
    }

    fn validate_config(&self, config_content: &str) -> Result<()> {
        let singbox_bin = resolve_singbox_binary().ok_or_else(|| {
            VortexError::Backend(
                "sing-box binary not found (install via `pacman -S sing-box`)".to_string(),
            )
        })?;
        let seq = SB_CHECK_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp =
            std::env::temp_dir().join(format!("vortex_sb_check_{}_{seq}.json", std::process::id()));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(config_content.as_bytes())?;
        }
        let out = Command::new(singbox_bin)
            .args(["check", "-c"])
            .arg(&tmp)
            .output()?;
        let _ = fs::remove_file(&tmp);
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(VortexError::Backend(format!(
                "sing-box rejected config: {}",
                err.trim().lines().last().unwrap_or("unknown error")
            )));
        }
        Ok(())
    }

    fn start(&self, profile: &Profile, runtime_dir: &Path) -> Result<Session> {
        let is_proxy_only = is_proxy_only_mode(profile);
        let log_path = runtime_dir.join("core.log");
        let clash_secret = crate::crypto::generate_secure_token()?.to_string();
        let cfg = self.generate_config(profile, &log_path, is_proxy_only, &clash_secret)?;
        self.launch_config(
            profile,
            &cfg,
            runtime_dir,
            is_proxy_only,
            None,
            "sing-box",
            &clash_secret,
        )
    }

    fn stop(&self, session: &Session) -> Result<()> {
        if let Some(pid) = session.pid {
            kill_pid(pid);
        }
        if let Some(spid) = session.sidecar_pid {
            kill_pid(spid);
        }
        let _ = fs::remove_file(&session.conf);
        let sess_dir = Path::new(&session.conf)
            .parent()
            .map_or_else(crate::tunnel::active_run_dir, Path::to_path_buf);
        for fname in ["xray.json", "xray_api_port", "clash_secret"] {
            let _ = fs::remove_file(sess_dir.join(fname));
        }

        let had_tun = iface_exists(SINGBOX_TUN_IFACE) || !session.iface.contains(':');
        if had_tun {
            crate::tunnel::flush_dns_caches(Some(SINGBOX_TUN_IFACE));
        }

        if iface_exists(SINGBOX_TUN_IFACE) {
            let _ = Command::new("ip")
                .args(["link", "delete", "dev", SINGBOX_TUN_IFACE])
                .output();
            if iface_exists(SINGBOX_TUN_IFACE) && !crate::net::is_root() {
                let _ = Command::new("sudo")
                    .args(["-n", "ip", "link", "delete", "dev", SINGBOX_TUN_IFACE])
                    .output();
            }
        }
        Ok(())
    }
}

/// Throne-style dual-core bridge backend:
/// `sing-box` owns TUN `vx0` + authenticated Clash API `:9090` + routing rules, while
/// `Xray-core` runs behind a local SOCKS5 bridge (`127.0.0.1:<port>`) for
/// XHTTP, `XDrive`, PQ VLESS encryption, TLS fragment, dialerProxy, and custom Xray JSON.
pub struct ThroneBridgeBackend;

impl ThroneBridgeBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ThroneBridgeBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for ThroneBridgeBackend {
    fn name(&self) -> &'static str {
        "sing-box+xray"
    }

    fn is_available(&self) -> bool {
        SingBoxBackend::new().is_available() && XrayBackend::new().is_available()
    }

    fn validate_config(&self, config_content: &str) -> Result<()> {
        XrayBackend::new().validate_config(config_content)
    }

    fn start(&self, profile: &Profile, runtime_dir: &Path) -> Result<Session> {
        let egress_iface = default_egress_interface();
        let xray = XrayBackend::new();
        let (socks_port, x_sess) =
            xray.start_bridge(profile, runtime_dir, egress_iface.as_deref())?;

        match SingBoxBackend::new().start_bridged(profile, socks_port, &x_sess, runtime_dir) {
            Ok(session) => Ok(session),
            Err(err) => {
                let _ = xray.stop(&x_sess);
                Err(err)
            }
        }
    }

    fn stop(&self, session: &Session) -> Result<()> {
        SingBoxBackend::new().stop(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_builder_preserves_doh_path_port_and_omits_dead_servers() {
        let doh = SingBoxBackend::build_dns_server(
            "https://dns.nextdns.io:8443/abc123",
            "remote",
            Some("proxy"),
        );
        assert_eq!(doh["type"], "https");
        assert_eq!(doh["server"], "dns.nextdns.io");
        assert_eq!(doh["server_port"], 8443);
        assert_eq!(doh["path"], "/abc123");
        assert_eq!(doh["domain_resolver"], "bootstrap");
        assert_eq!(doh["detour"], "proxy");

        let ob = json!({
            "type": "hysteria2",
            "tag": "proxy",
            "server": "1.2.3.4",
            "server_port": 443,
            "password": "secret",
            "tls": { "enabled": true, "server_name": "example.com" }
        });
        let cfg = SingBoxBackend::build_config_with_outbound(
            ob,
            &["1.2.3.4".into()],
            &["1.2.3.4/32".into()],
            Path::new("/tmp/test_singbox.log"),
            true,
            "secret-token",
        );
        assert_eq!(cfg["experimental"]["clash_api"]["secret"], "secret-token");
        let servers = cfg["dns"]["servers"].as_array().unwrap();
        assert!(!servers.iter().any(|s| s["tag"] == "bootstrap-backup"));
        assert!(!servers.iter().any(|s| s["tag"] == "remote-backup"));

        // Never put IP-based geoip-* rule_sets in dns.rules
        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        for r in dns_rules {
            if let Some(arr) = r.get("rule_set").and_then(|v| v.as_array()) {
                assert!(
                    !arr.iter()
                        .any(|t| t.as_str().unwrap_or("").starts_with("geoip-"))
                );
            }
        }

        // Verify TUN mode inbound uses gVisor stack (UFW-safe), auto_redirect: false,
        // non-colliding 172.27.0.1/30 subnet, and logical protocol=dns||port=53 hijack rule.
        let tun_cfg = SingBoxBackend::build_config_with_outbound(
            json!({
                "type": "hysteria2",
                "tag": "proxy",
                "server": "1.2.3.4",
                "server_port": 443,
                "password": "secret",
                "tls": { "enabled": true, "server_name": "example.com" }
            }),
            &["1.2.3.4".into()],
            &["1.2.3.4/32".into()],
            Path::new("/tmp/test_singbox_tun.log"),
            false,
            "secret-token",
        );
        let tun_in = &tun_cfg["inbounds"][0];
        assert_eq!(tun_in["type"], "tun");
        assert_eq!(tun_in["interface_name"], SINGBOX_TUN_IFACE);
        assert_eq!(tun_in["auto_redirect"], false);
        assert_eq!(tun_in["address"][0], SINGBOX_TUN_CIDR_V4);
        assert_eq!(tun_in["stack"], SingBoxBackend::preferred_tun_stack());
        let tun_rules = tun_cfg["route"]["rules"].as_array().unwrap();
        let has_sniff = tun_rules.iter().any(|r| r["action"] == "sniff");
        assert!(
            has_sniff,
            "sanitize_singbox_rules must preserve sniff action"
        );
        let has_dns_hijack = tun_rules
            .iter()
            .any(|r| r["action"] == "hijack-dns" && r["type"] == "logical");
        assert!(has_dns_hijack);

        if let Some(bin) = resolve_singbox_binary() {
            let mut test_cfg = cfg.clone();
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map_or(19877, |a| a.port());
            test_cfg["inbounds"] = json!([{
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": port
            }]);
            test_cfg["experimental"] = json!({});
            let tmp = std::env::temp_dir()
                .join(format!("vortex_sb_dns_test_{}.json", std::process::id()));
            fs::write(&tmp, serde_json::to_string_pretty(&test_cfg).unwrap()).unwrap();
            let chk = Command::new(&bin)
                .args(["check", "-c"])
                .arg(&tmp)
                .output()
                .unwrap();
            let _ = fs::remove_file(&tmp);
            assert!(
                chk.status.success(),
                "sing-box check failed: {}",
                String::from_utf8_lossy(&chk.stderr)
            );
        }
    }

    #[test]
    fn test_patch_custom_config_with_custom_ports_and_anti_dpi() {
        let raw = json!({
            "outbounds": [{
                "type": "vless",
                "tag": "proxy",
                "server": "1.2.3.4",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": { "enabled": true, "server_name": "example.com" }
            }]
        });
        let patched = SingBoxBackend::patch_custom_config_with_ports(
            raw,
            Path::new("/dev/null"),
            true,
            21080,
            29090,
            "s3cr3t",
        )
        .unwrap();
        assert_eq!(patched["inbounds"][0]["listen_port"], 21080);
        assert_eq!(
            patched["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:29090"
        );
        assert!(
            patched["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["type"] == "direct")
        );

        let mut rules = RulesConfig::default();
        rules.set_stealth(true);
        assert!(rules.presets.stealth);
        assert!(rules.presets.tls_fragment);
        assert!(rules.presets.udp_noise);
        assert!(rules.presets.fake_dns);
        assert!(!rules.presets.ipv6);

        let mut ob = patched["outbounds"][0].clone();
        SingBoxBackend::apply_singbox_anti_dpi(&mut ob, &rules, false);
        assert_eq!(ob["tls"]["fragment"], true);
        assert_eq!(ob["tls"]["record_fragment"], true);
    }
}
