use crate::backend::Backend;
use crate::model::{Profile, ProfilePayloadKind};
use crate::privilege::{
    check_sudo_passwordless, resolve_singbox_binary, run_preflight_check, PrivilegeStrategy,
};
use crate::routing::RulesConfig;
use crate::shield::{parse_endpoint, resolve_server_ips};
use crate::tunnel::{
    active_run_dir, bytes, default_egress_interface, iface_exists, is_proxy_only_mode, kill_pid,
    now, proc_alive, spawn_detached_with_log, tail_log, write_secret_path, Session,
};
use crate::xray::config::extract_xray_outbound_hosts;
use crate::xray::XrayBackend;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

pub const SINGBOX_TUN_IFACE: &str = "vx0";
pub const SINGBOX_MIXED_PORT: u16 = 1080;

/// Sing-box tunnel backend acting as Master Router (TUN + Clash API + unified routing rules).
pub struct SingBoxBackend;

impl SingBoxBackend {
    pub fn new() -> Self {
        Self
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

        if profile.data.trim().starts_with('{') {
            if let Ok(val) = serde_json::from_str::<Value>(profile.data.trim()) {
                for extra_host in extract_xray_outbound_hosts(&val) {
                    resolve_host(&extra_host, port);
                }
            }
        }

        (raw_ips, cidrs)
    }

    fn build_inbounds(is_proxy_only: bool, exclude_cidrs: &[String], tun_mtu: u16) -> Vec<Value> {
        let mtu = tun_mtu.clamp(1280, 9000);
        if is_proxy_only {
            vec![json!({
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": SINGBOX_MIXED_PORT
            })]
        } else {
            let mut tun = json!({
                "type": "tun",
                "tag": "tun-in",
                "interface_name": SINGBOX_TUN_IFACE,
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "mtu": mtu,
                "auto_route": true,
                "auto_redirect": true,
                "strict_route": true,
                "stack": "mixed",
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
                    "listen_port": SINGBOX_MIXED_PORT
                }),
            ]
        }
    }

    fn build_rule_sets(rules_cfg: &RulesConfig, rules: &[Value]) -> Vec<Value> {
        let mut tags: Vec<String> = Vec::new();
        if rules_cfg.presets.direct_domestic {
            tags.push("geoip-cn".to_string());
            tags.push("geoip-ir".to_string());
        }
        for r in rules {
            if let Some(arr) = r.get("rule_set").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(tag) = item.as_str() {
                        if !tags.iter().any(|t| t == tag) {
                            tags.push(tag.to_string());
                        }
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

    fn build_remote_dns_server(spec: &str, tag: &str) -> Value {
        let s = spec.trim();
        let host = s
            .strip_prefix("https://")
            .or_else(|| s.strip_prefix("tls://"))
            .or_else(|| s.strip_prefix("udp://"))
            .unwrap_or(s)
            .split('/')
            .next()
            .unwrap_or("1.1.1.1")
            .trim();
        let server_host = if host.is_empty() { "1.1.1.1" } else { host };
        let needs_domain_resolver = server_host.parse::<IpAddr>().is_err();
        let mut obj = if s.starts_with("udp://") {
            json!({"type": "udp", "tag": tag, "server": server_host, "detour": "proxy"})
        } else if s.starts_with("tls://") {
            json!({"type": "tls", "tag": tag, "server": server_host, "detour": "proxy"})
        } else {
            json!({"type": "https", "tag": tag, "server": server_host, "detour": "proxy"})
        };
        if needs_domain_resolver {
            obj["domain_resolver"] = json!("bootstrap");
        }
        obj
    }

    /// Builds a complete sing-box JSON configuration around an already constructed outbound.
    pub fn build_config_with_outbound(
        outbound: Value,
        raw_server_ips: &[String],
        exclude_cidrs: &[String],
        log_path: &Path,
        is_proxy_only: bool,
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

        let rule_sets = Self::build_rule_sets(&rules_cfg, &rules);
        crate::tunnel::sanitize_singbox_rules(&mut rules, &rule_sets);

        let mut dns_rules = vec![
            json!({"domain_suffix": [".ir", ".cn", "local", "lan", "home.arpa", "localdomain"], "server": "local-dns"}),
        ];
        if rules_cfg.presets.direct_domestic {
            dns_rules.insert(
                0,
                json!({"rule_set": ["geoip-ir", "geoip-cn"], "server": "local-dns"}),
            );
        }

        let direct_dns = if rules_cfg
            .presets
            .dns_direct
            .trim()
            .eq_ignore_ascii_case("local")
            || rules_cfg.presets.dns_direct.trim().is_empty()
        {
            json!({"type": "local", "tag": "local-dns"})
        } else {
            json!({"type": "udp", "tag": "local-dns", "server": rules_cfg.presets.dns_direct.trim()})
        };

        let mut dns_servers = vec![
            direct_dns,
            json!({"type": "udp", "tag": "bootstrap", "server": "1.1.1.1"}),
            json!({"type": "udp", "tag": "bootstrap-backup", "server": "8.8.8.8"}),
            Self::build_remote_dns_server(&rules_cfg.presets.dns_remote, "remote"),
            json!({"type": "https", "tag": "remote-backup", "server": "8.8.8.8", "detour": "proxy"}),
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

        let dns_strategy = if rules_cfg.presets.ipv6 {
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
            "inbounds": Self::build_inbounds(is_proxy_only, exclude_cidrs, rules_cfg.presets.tun_mtu),
            "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
            "route": {
                "auto_detect_interface": !is_proxy_only,
                "default_domain_resolver": "local-dns",
                "final": route_final,
                "rules": rules,
                "rule_set": rule_sets
            },
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:9090",
                    "secret": ""
                }
            }
        })
    }

    /// Builds a headless multi-outbound sing-box config with Clash API for concurrent batch delay probing.
    pub fn build_probe_config(outbounds: Vec<Value>, clash_port: u16) -> Value {
        let mut all_outbounds = outbounds;
        all_outbounds.push(json!({"type": "direct", "tag": "direct"}));
        json!({
            "log": {"level": "error"},
            "dns": {
                "servers": [{"type": "udp", "tag": "remote", "server": "1.1.1.1"}],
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
                    "secret": ""
                }
            }
        })
    }

    /// Patches a lossless full sing-box JSON config so Vortex owns its inbounds,
    /// log output path, and Clash API telemetry endpoint.
    pub fn patch_custom_config(
        mut cfg: Value,
        log_path: &Path,
        is_proxy_only: bool,
    ) -> Result<Value> {
        let mut exclude_cidrs = Vec::new();
        if let Some(arr) = cfg.get("outbounds").and_then(|v| v.as_array()) {
            for ob in arr {
                if let Some(srv) = ob.get("server").and_then(|v| v.as_str()) {
                    let port = ob
                        .get("server_port")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(443) as u16;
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
        let obj = cfg
            .as_object_mut()
            .context("Custom sing-box config must be a JSON object")?;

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
            Value::Array(Self::build_inbounds(
                is_proxy_only,
                &exclude_cidrs,
                rules_cfg.presets.tun_mtu,
            )),
        );

        let exp = obj
            .entry("experimental")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(exp_obj) = exp.as_object_mut() {
            let clash = exp_obj
                .entry("clash_api")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Some(clash_obj) = clash.as_object_mut() {
                clash_obj
                    .entry("external_controller")
                    .or_insert_with(|| json!("127.0.0.1:9090"));
                clash_obj.entry("secret").or_insert_with(|| json!(""));
            }
        }

        Ok(cfg)
    }

    fn generate_config(
        &self,
        profile: &Profile,
        log_path: &Path,
        is_proxy_only: bool,
    ) -> Result<Value> {
        if profile.payload_kind == ProfilePayloadKind::CustomConfig {
            let cfg: Value = serde_json::from_str(profile.data.trim())
                .context("Failed to parse custom sing-box JSON config")?;
            return Self::patch_custom_config(cfg, log_path, is_proxy_only);
        }

        let (_, outbound, _, _) = crate::parser::singbox_outbound_from_str(&profile.data)?;
        let (raw_ips, cidrs) = Self::resolve_exclude_cidrs(profile);
        Ok(Self::build_config_with_outbound(
            outbound,
            &raw_ips,
            &cidrs,
            log_path,
            is_proxy_only,
        ))
    }

    fn launch_config(
        &self,
        profile: &Profile,
        cfg: &Value,
        runtime_dir: &Path,
        is_proxy_only: bool,
        sidecar_pid: Option<u32>,
        backend_label: &str,
    ) -> Result<Session> {
        let singbox_bin = resolve_singbox_binary().ok_or_else(|| {
            anyhow::anyhow!("sing-box binary not found (install via `pacman -S sing-box`)")
        })?;

        let conf_path = runtime_dir.join("singbox.json");
        let log_path = runtime_dir.join("core.log");
        let cfg_str = serde_json::to_string_pretty(cfg)?;
        write_secret_path(&conf_path, &cfg_str)?;

        let chk = Command::new(&singbox_bin)
            .args(["check", "-c", &conf_path.to_string_lossy()])
            .output()?;
        if !chk.status.success() {
            let e = String::from_utf8_lossy(&chk.stderr);
            bail!(
                "sing-box rejected the config: {}",
                e.trim().lines().last().unwrap_or("unknown error")
            );
        }

        let mut cmd = if is_proxy_only {
            Command::new(&singbox_bin)
        } else {
            let preflight = run_preflight_check();
            if !preflight.tun_device_exists {
                bail!("Linux TUN device /dev/net/tun is missing (run `sudo modprobe tun` to enable the kernel TUN driver)");
            }

            match preflight.strategy {
                PrivilegeStrategy::DirectRoot | PrivilegeStrategy::FileCapabilities => {
                    Command::new(&singbox_bin)
                }
                PrivilegeStrategy::SudoPasswordless => {
                    let mut c = Command::new("sudo");
                    c.args(["-n", &singbox_bin.to_string_lossy()]);
                    c
                }
                _ => {
                    if check_sudo_passwordless() {
                        let mut c = Command::new("sudo");
                        c.args(["-n", &singbox_bin.to_string_lossy()]);
                        c
                    } else {
                        bail!(
                            "sing-box requires CAP_NET_ADMIN or root to configure TUN interface. Run `vortex setup` to grant passwordless capabilities, authenticate via sudo, or switch to proxy mode using `vortex mode proxy`."
                        );
                    }
                }
            }
        };
        cmd.args(["run", "-c", &conf_path.to_string_lossy()]);

        let log = fs::File::create(&log_path)?;
        let pid = spawn_detached_with_log(&mut cmd, log)?;

        if is_proxy_only {
            for _ in 0..40 {
                if !proc_alive(pid) {
                    crate::tunnel::reap_pid(pid);
                    let err_str = tail_log(3).join("\n");
                    bail!("sing-box proxy exited: {}", err_str.trim());
                }
                if std::net::TcpStream::connect(format!("127.0.0.1:{SINGBOX_MIXED_PORT}")).is_ok() {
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

        for count in 0..100 {
            if !proc_alive(pid) {
                crate::tunnel::reap_pid(pid);
                let err_log = tail_log(5).join("\n");
                let meaningful = err_log
                    .lines()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("sing-box terminated unexpectedly")
                    .trim();
                if err_log.contains("TUNSETIFF: operation not permitted")
                    || err_log.contains("permission denied")
                {
                    bail!(
                        "PRIVILEGE ERROR: sing-box lacks CAP_NET_ADMIN for TUN interface. Run `vortex setup` or authenticate via sudo. (Details: {})",
                        meaningful
                    );
                } else {
                    bail!("sing-box exited: {}", meaningful);
                }
            }
            if iface_exists(SINGBOX_TUN_IFACE) {
                let route_ok = Command::new("ip")
                    .args(["route", "show", "table", "all", "dev", SINGBOX_TUN_IFACE])
                    .output()
                    .map(|o| {
                        o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty()
                    })
                    .unwrap_or(false);
                if route_ok || count >= 20 {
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
        bail!("timed out waiting for the tunnel interface")
    }

    /// Starts sing-box as Master Router owning TUN/Clash API, forwarding proxy traffic
    /// to an Xray-core SOCKS5 sidecar listening on `127.0.0.1:<bridge_socks_port>`.
    pub fn start_bridged(
        &self,
        profile: &Profile,
        bridge_socks_port: u16,
        xray_session: &Session,
        runtime_dir: &Path,
    ) -> Result<Session> {
        let is_proxy_only = is_proxy_only_mode(profile);
        let log_path = runtime_dir.join("core.log");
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
        );
        self.launch_config(
            profile,
            &cfg,
            runtime_dir,
            is_proxy_only,
            xray_session.pid,
            "sing-box+xray",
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

    fn version(&self) -> Option<String> {
        let bin = resolve_singbox_binary()?;
        let out = Command::new(bin).arg("version").output().ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .map(|l| l.trim().to_string())
    }

    fn validate_config(&self, config_content: &str) -> Result<()> {
        let singbox_bin = resolve_singbox_binary().ok_or_else(|| {
            anyhow::anyhow!("sing-box binary not found (install via `pacman -S sing-box`)")
        })?;
        let tmp = std::env::temp_dir().join(format!("vortex_sb_check_{}.json", std::process::id()));
        write_secret_path(&tmp, config_content)?;
        let out = Command::new(singbox_bin)
            .args(["check", "-c", &tmp.to_string_lossy()])
            .output()?;
        let _ = fs::remove_file(&tmp);
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!(
                "sing-box rejected config: {}",
                err.trim().lines().last().unwrap_or("unknown error")
            );
        }
        Ok(())
    }

    fn start(&self, profile: &Profile, runtime_dir: &Path) -> Result<Session> {
        let is_proxy_only = is_proxy_only_mode(profile);
        let log_path = runtime_dir.join("core.log");
        let cfg = self.generate_config(profile, &log_path, is_proxy_only)?;
        self.launch_config(profile, &cfg, runtime_dir, is_proxy_only, None, "sing-box")
    }

    fn stop(&self, session: &Session) -> Result<()> {
        if let Some(pid) = session.pid {
            kill_pid(pid);
        }
        if let Some(spid) = session.sidecar_pid {
            kill_pid(spid);
        }
        let _ = fs::remove_file(&session.conf);
        let r_dir = active_run_dir();
        let _ = fs::remove_file(r_dir.join("xray.json"));
        let _ = fs::remove_file(r_dir.join("xray_api_port"));

        let had_tun = iface_exists(SINGBOX_TUN_IFACE) || !session.iface.contains(':');
        if had_tun {
            crate::tunnel::flush_dns_caches(Some(SINGBOX_TUN_IFACE));
        }

        if iface_exists(SINGBOX_TUN_IFACE) {
            let _ = Command::new("ip")
                .args(["link", "delete", "dev", SINGBOX_TUN_IFACE])
                .output();
            if iface_exists(SINGBOX_TUN_IFACE) && unsafe { libc::geteuid() != 0 } {
                let _ = Command::new("sudo")
                    .args(["-n", "ip", "link", "delete", "dev", SINGBOX_TUN_IFACE])
                    .output();
            }
        }
        Ok(())
    }

    fn query_traffic(&self, session: &Session) -> Result<(u64, u64)> {
        if let Some((rx, tx)) = bytes(&session.iface) {
            return Ok((rx, tx));
        }
        Ok((0, 0))
    }
}

/// Throne-style dual-core bridge backend:
/// `sing-box` owns TUN `vx0` + Clash API `:9090` + routing rules, while
/// `Xray-core` runs behind a local SOCKS5 bridge (`127.0.0.1:<port>`) for
/// XHTTP, XDrive, PQ VLESS encryption, fragment, dialerProxy, and custom Xray JSON.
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

    fn version(&self) -> Option<String> {
        match (
            SingBoxBackend::new().version(),
            XrayBackend::new().version(),
        ) {
            (Some(sb), Some(xr)) => Some(format!("{sb} + {xr}")),
            (Some(sb), None) => Some(sb),
            (None, Some(xr)) => Some(xr),
            (None, None) => None,
        }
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

    fn query_traffic(&self, session: &Session) -> Result<(u64, u64)> {
        if let Some((rx, tx)) = bytes(&session.iface) {
            return Ok((rx, tx));
        }
        XrayBackend::new().query_traffic(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_servers_omit_empty_direct_detour_and_set_domain_resolver() {
        let ob = json!({
            "type": "hysteria2",
            "tag": "proxy",
            "server": "1.2.3.4",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "server_name": "example.com"
            }
        });
        let cfg = SingBoxBackend::build_config_with_outbound(
            ob,
            &["1.2.3.4".into()],
            &["1.2.3.4/32".into()],
            Path::new("/tmp/test_singbox.log"),
            true,
        );
        let servers = cfg["dns"]["servers"].as_array().unwrap();
        for srv in servers {
            assert_ne!(
                srv.get("detour").and_then(|v| v.as_str()),
                Some("direct"),
                "sing-box 1.12+ rejects detour=direct to an empty direct outbound: {srv}"
            );
        }

        let doh_domain =
            SingBoxBackend::build_remote_dns_server("https://dns.google/dns-query", "remote");
        assert_eq!(doh_domain["domain_resolver"], "bootstrap");
        assert_eq!(doh_domain["detour"], "proxy");

        if let Some(bin) = resolve_singbox_binary() {
            let mut test_cfg = cfg.clone();
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map(|a| a.port())
                .unwrap_or(19877);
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
            let mut child = Command::new(&bin)
                .args(["run", "-c", &tmp.to_string_lossy()])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            sleep(Duration::from_millis(350));
            let exited = child.try_wait().unwrap();
            if let Some(status) = exited {
                let mut err = String::new();
                if let Some(mut se) = child.stderr.take() {
                    use std::io::Read;
                    let _ = se.read_to_string(&mut err);
                }
                let _ = fs::remove_file(&tmp);
                panic!("sing-box exited unexpectedly ({status}): {err}");
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&tmp);
        }
    }
}
