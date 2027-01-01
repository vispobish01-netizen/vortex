use crate::error::{Result, ResultExt, VortexError};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    net::{IpAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tracing::{info, warn};

pub const SHIELD_STATE: &str = "/run/vortex/shield.json";
pub const SHIELD_ENABLED_FLAG: &str = "/etc/vortex/shield_enabled";
pub const NFT_TABLE_NAME: &str = "vortex";

fn shield_state_path() -> PathBuf {
    crate::tunnel::run_path("shield.json")
}

fn shield_enabled_flag_path() -> PathBuf {
    crate::crypto::user_config_dir().join("shield_enabled")
}

fn read_shield_state_file() -> Option<String> {
    let p = shield_state_path();
    if let Ok(s) = fs::read_to_string(&p) {
        return Some(s);
    }
    if p != Path::new(SHIELD_STATE)
        && let Ok(s) = fs::read_to_string(SHIELD_STATE)
    {
        return Some(s);
    }
    None
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ShieldStatus {
    pub armed: bool,
    pub iface: Option<String>,
    pub server: Option<String>,
    #[serde(default = "default_true")]
    pub allow_lan: bool,
    #[serde(default)]
    pub backend: String,
}

fn default_true() -> bool {
    true
}

fn have(bin: &str) -> bool {
    crate::tunnel::have(bin)
}

pub fn is_enabled_preference() -> bool {
    shield_enabled_flag_path().exists() || Path::new(SHIELD_ENABLED_FLAG).exists()
}

pub fn set_enabled_preference(enabled: bool) {
    let flag = shield_enabled_flag_path();
    if enabled {
        let _ = crate::crypto::atomic_write_mode(&flag, b"1", 0o644);
    } else {
        let _ = fs::remove_file(&flag);
        let _ = fs::remove_file(SHIELD_ENABLED_FLAG);
    }
}

fn is_nftables_active_inner(allow_sudo: bool) -> bool {
    if !have("nft") {
        return false;
    }
    if let Ok(out) = Command::new("nft")
        .args(["list", "table", "inet", NFT_TABLE_NAME])
        .output()
    {
        if out.status.success() {
            return true;
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.contains("Operation not permitted") && !stderr.contains("Permission denied") {
            return false;
        }
    }
    if allow_sudo && !crate::net::is_root() && crate::privilege::check_sudo_passwordless() {
        return Command::new("sudo")
            .args(["-n", "nft", "list", "table", "inet", NFT_TABLE_NAME])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    }
    false
}

/// Checks whether the `inet vortex` nftables table is currently present in kernel.
pub fn is_nftables_active() -> bool {
    is_nftables_active_inner(true)
}

fn is_iptables_active_inner(allow_sudo: bool) -> bool {
    if !have("iptables") {
        return false;
    }
    if let Ok(out) = Command::new("iptables")
        .args(["-C", "OUTPUT", "-j", "VORTEX_SHIELD"])
        .output()
    {
        if out.status.success() {
            return true;
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.contains("Permission denied") && !stderr.contains("Operation not permitted") {
            return false;
        }
    }
    if allow_sudo && !crate::net::is_root() && crate::privilege::check_sudo_passwordless() {
        return Command::new("sudo")
            .args(["-n", "iptables", "-C", "OUTPUT", "-j", "VORTEX_SHIELD"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    }
    false
}

/// Checks whether legacy iptables `VORTEX_SHIELD` chain is currently active in OUTPUT.
pub fn is_iptables_active() -> bool {
    is_iptables_active_inner(true)
}

/// Verifies live kernel firewall state rather than blindly trusting stale state files.
pub fn is_armed() -> bool {
    // Only fall back to non-interactive sudo polling if the saved state file says the shield
    // may be armed; otherwise avoid spamming auth/journal logs with `sudo -n true` every tick.
    let state_claims_armed = read_shield_state_file()
        .and_then(|s| serde_json::from_str::<ShieldStatus>(&s).ok())
        .is_some_and(|st| st.armed);
    is_nftables_active_inner(state_claims_armed) || is_iptables_active_inner(state_claims_armed)
}

pub fn status() -> ShieldStatus {
    let live_armed = is_armed();
    if let Some(s) = read_shield_state_file()
        && let Ok(mut st) = serde_json::from_str::<ShieldStatus>(&s)
    {
        st.armed = live_armed;
        return st;
    }
    ShieldStatus {
        armed: live_armed,
        iface: None,
        server: None,
        allow_lan: true,
        backend: if have("nft") { "nftables" } else { "iptables" }.into(),
    }
}

/// Parses `"host:port"`, `"[v6]:port"`, bare IPv6, or `"host"` safely.
pub fn parse_endpoint(server: &str) -> (String, Option<u16>) {
    crate::model::parse_host_port(server)
}

/// Detects poisoned or bogon DNS hijack replies commonly injected under heavy DPI/GFW filtering
/// (e.g. `10.10.34.0/24`, `0.0.0.0`, `127.0.0.0/8`, `::`, `::1`).
pub fn is_poisoned_dns_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_unspecified() || v4.is_loopback() || (o[0] == 10 && o[1] == 10 && o[2] == 34)
        }
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback(),
    }
}

fn doh_json_fallback(host: &str) -> Vec<IpAddr> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    static CACHE: OnceLock<Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some((ts, ips)) = guard.get(host)
        && ts.elapsed() < Duration::from_secs(120)
    {
        return ips.clone();
    }

    let safe_host = host.trim();
    if !crate::net::is_safe_host_or_sni(safe_host) {
        return Vec::new();
    }
    let endpoints = [
        format!("https://1.1.1.1/dns-query?name={safe_host}&type=A"),
        format!("https://8.8.4.4/dns?name={safe_host}&type=A"),
    ];
    let mut resolved = Vec::new();
    for url in endpoints {
        let mut req = crate::http::HttpRequest::get(&url);
        req.timeout = Duration::from_secs(2);
        req.headers = &["Accept: application/dns-json"];
        req.https_only = true;
        if let Ok(out) = req.send()
            && out.status.success()
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
            && let Some(answers) = val["Answer"].as_array()
        {
            for ans in answers {
                if let Some(ip_str) = ans["data"].as_str()
                    && let Ok(ip) = ip_str.trim().parse::<IpAddr>()
                    && !is_poisoned_dns_ip(&ip)
                    && !resolved.contains(&ip)
                {
                    resolved.push(ip);
                }
            }
            if !resolved.is_empty() {
                break;
            }
        }
    }
    if !resolved.is_empty()
        && let Ok(mut guard) = cache.lock()
    {
        guard.insert(host.to_string(), (Instant::now(), resolved.clone()));
    }
    resolved
}

/// Resolves a host to valid non-poisoned IPv4/IPv6 addresses, falling back to DoH JSON
/// when system UDP DNS returns poisoned bogons (e.g. `10.10.34.*`) or fails.
pub fn resolve_server_ips(host: &str, port: u16) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![ip];
    }
    let mut ips: Vec<IpAddr> = (host, port)
        .to_socket_addrs()
        .map(|iter| {
            iter.map(|sa| sa.ip())
                .filter(|ip| !is_poisoned_dns_ip(ip))
                .collect()
        })
        .unwrap_or_default();
    if ips.is_empty() {
        ips = doh_json_fallback(host);
    }
    ips.sort();
    ips.dedup();
    ips
}

fn sanitize_iface_name(iface: &str) -> Option<&str> {
    let s = iface.trim();
    if !s.is_empty()
        && s.len() <= 15
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        Some(s)
    } else {
        None
    }
}

fn sanitize_port_expr(raw_port: &str) -> Option<(u16, String)> {
    let s = raw_port.trim();
    if let Ok(p) = s.parse::<u16>() {
        if p > 0 {
            return Some((p, p.to_string()));
        }
        return None;
    }
    if let Some((a, b)) = s.split_once('-') {
        let lo = a.trim().parse::<u16>().ok()?;
        let hi = b.trim().parse::<u16>().ok()?;
        if lo > 0 && hi > 0 {
            let (start, end) = if lo <= hi { (lo, hi) } else { (hi, lo) };
            return Some((start, format!("{start}-{end}")));
        }
    }
    None
}

/// Generates an atomic, injection-safe nftables ruleset for `table inet vortex`.
pub fn generate_nftables_ruleset(
    iface: Option<&str>,
    server_endpoint: Option<&str>,
    allow_lan: bool,
) -> String {
    let mut out = String::new();
    out.push_str("# Vortex Stealth Kill Switch — Strict Leak Protection Ruleset\n");
    out.push_str("table inet vortex\n");
    out.push_str("delete table inet vortex\n");
    out.push_str("table inet vortex {\n");
    out.push_str("    chain output {\n");
    out.push_str("        type filter hook output priority 0; policy drop;\n\n");

    out.push_str("        # 1. Allow loopback\n");
    out.push_str("        oifname \"lo\" accept\n\n");

    out.push_str("        # 2. Allow DHCP client negotiation\n");
    out.push_str("        udp sport 68 udp dport 67 accept\n");
    out.push_str("        udp sport 546 udp dport 547 accept\n\n");

    out.push_str("        # 3. Allow authorized tunnel interfaces (standalone prefix rules)\n");
    out.push_str("        oifname \"vx*\" accept\n");
    out.push_str("        oifname \"tun*\" accept\n");
    if let Some(ifc) = iface.and_then(sanitize_iface_name)
        && !ifc.starts_with("vx")
        && !ifc.starts_with("tun")
        && ifc != "lo"
    {
        out.push_str(&format!("        oifname \"{ifc}\" accept\n"));
    }
    out.push('\n');

    if allow_lan {
        out.push_str("        # 4. Block cleartext LAN DNS leaks before allowing RFC1918 LAN\n");
        out.push_str(
            "        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } udp dport 53 drop\n",
        );
        out.push_str(
            "        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 53 drop\n",
        );
        out.push_str("        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } accept\n");
        out.push_str("        ip6 daddr { ::1/128, fe80::/10, ff00::/8 } accept\n\n");
    }

    if let Some(endpoint_list) = server_endpoint.filter(|s| !s.is_empty()) {
        out.push_str("        # 5. Exempt remote VPN server endpoint(s)\n");
        for endpoint in endpoint_list
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let (host, port_opt) = parse_endpoint(endpoint);
            // Check for explicit range spec after last ':' only for non-bare-IPv6
            let range_candidate = if endpoint.starts_with('[') {
                endpoint
                    .split_once("]:")
                    .map(|(_, p)| p.split('/').next().unwrap_or(p))
            } else if endpoint.matches(':').count() == 1 {
                endpoint
                    .rsplit_once(':')
                    .map(|(_, p)| p.split('/').next().unwrap_or(p))
            } else {
                None
            };

            let (resolve_port, dport_expr) = range_candidate
                .and_then(sanitize_port_expr)
                .unwrap_or_else(|| {
                    let p = port_opt.unwrap_or(443);
                    (p, p.to_string())
                });

            let ips = resolve_server_ips(&host, resolve_port);
            if ips.is_empty() {
                let safe_host: String = host
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_'))
                    .take(64)
                    .collect();
                out.push_str(&format!(
                    "        # Unresolved endpoint host: {safe_host}\n"
                ));
            } else {
                for ip in ips {
                    match ip {
                        IpAddr::V4(v4) => {
                            out.push_str(&format!(
                                "        ip daddr {v4} tcp dport {dport_expr} accept\n"
                            ));
                            out.push_str(&format!(
                                "        ip daddr {v4} udp dport {dport_expr} accept\n"
                            ));
                        }
                        IpAddr::V6(v6) => {
                            out.push_str(&format!(
                                "        ip6 daddr {v6} tcp dport {dport_expr} accept\n"
                            ));
                            out.push_str(&format!(
                                "        ip6 daddr {v6} udp dport {dport_expr} accept\n"
                            ));
                        }
                    }
                }
            }
        }
        out.push('\n');
    }

    out.push_str("        # 6. Unconditionally drop all remaining cleartext traffic\n");
    out.push_str("        drop\n");
    out.push_str("    }\n\n");

    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority 0; policy drop;\n");
    out.push_str("        oifname \"vx*\" accept\n");
    out.push_str("        oifname \"tun*\" accept\n");
    out.push_str("        drop\n");
    out.push_str("    }\n");
    out.push_str("}\n");

    out
}

fn exec_nft_stdin(use_sudo: bool, ruleset: &str) -> Result<()> {
    let mut cmd = if use_sudo {
        let mut c = Command::new("sudo");
        c.args(["-n", "nft", "-f", "-"]);
        c
    } else {
        let mut c = Command::new("nft");
        c.args(["-f", "-"]);
        c
    };

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .err_ctx(VortexError::Privilege, "Failed to spawn 'nft'")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ruleset.as_bytes()).err_ctx(
            VortexError::Privilege,
            "Failed to write ruleset to nft stdin",
        )?;
    }

    let output = child
        .wait_with_output()
        .err_ctx(VortexError::Privilege, "nft failed to finish")?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(VortexError::Privilege(format!(
            "nft error (exit status {}): {}",
            output.status,
            err.trim()
        )));
    }
    Ok(())
}

pub fn apply_nftables(ruleset: &str) -> Result<()> {
    if !have("nft") {
        return Err(VortexError::Privilege(
            "nftables binary 'nft' not found in PATH".to_string(),
        ));
    }

    if let Err(err) = exec_nft_stdin(false, ruleset) {
        if !crate::net::is_root() && crate::privilege::check_sudo_passwordless() {
            exec_nft_stdin(true, ruleset)?;
        } else {
            return Err(err);
        }
    }

    info!("Applied atomic nftables table '{NFT_TABLE_NAME}'");
    Ok(())
}

pub fn disarm_nftables() -> Result<()> {
    if !have("nft") || !is_nftables_active() {
        return Ok(());
    }

    let out = Command::new("nft")
        .args(["delete", "table", "inet", NFT_TABLE_NAME])
        .output();

    if let Ok(ref o) = out
        && o.status.success()
    {
        info!("Deleted nftables table '{NFT_TABLE_NAME}'");
        return Ok(());
    }

    if !crate::net::is_root() && crate::privilege::check_sudo_passwordless() {
        let so = Command::new("sudo")
            .args(["-n", "nft", "delete", "table", "inet", NFT_TABLE_NAME])
            .output()
            .err_ctx(VortexError::Privilege, "sudo nft delete table failed")?;
        if so.status.success() {
            info!("Deleted nftables table '{NFT_TABLE_NAME}' via sudo");
            return Ok(());
        }
        return Err(VortexError::Privilege(format!(
            "Failed to delete nftables table '{NFT_TABLE_NAME}': {}",
            String::from_utf8_lossy(&so.stderr).trim()
        )));
    }

    Err(VortexError::Privilege(format!(
        "Failed to delete nftables table '{NFT_TABLE_NAME}' (root or CAP_NET_ADMIN required)"
    )))
}

fn run_iptables_cmd(bin: &str, args: &[&str]) -> Result<()> {
    let o = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| VortexError::Privilege(format!("{bin} execution failed: {e}")))?;
    if o.status.success() {
        return Ok(());
    }
    if !crate::net::is_root() && crate::privilege::check_sudo_passwordless() {
        let so = Command::new("sudo")
            .arg("-n")
            .arg(bin)
            .args(args)
            .output()
            .map_err(|e| VortexError::Privilege(format!("sudo {bin} execution failed: {e}")))?;
        if so.status.success() {
            return Ok(());
        }
        return Err(VortexError::Privilege(format!(
            "sudo {bin} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&so.stderr).trim()
        )));
    }
    Err(VortexError::Privilege(format!(
        "{bin} {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&o.stderr).trim()
    )))
}

fn clear_iptables_chain(bin: &str) {
    if !have(bin) {
        return;
    }
    for _ in 0..8 {
        if run_iptables_cmd(bin, &["-D", "OUTPUT", "-j", "VORTEX_SHIELD"]).is_err() {
            break;
        }
    }
    let _ = run_iptables_cmd(bin, &["-F", "VORTEX_SHIELD"]);
    let _ = run_iptables_cmd(bin, &["-X", "VORTEX_SHIELD"]);
}

/// Cleans up stale kill-switch rules atomically and removes state files only once cleared.
pub fn cleanup_stale_rules() -> Result<()> {
    if !crate::net::is_root() && !is_armed() {
        return Ok(());
    }
    disarm_nftables()?;

    if is_iptables_active() || crate::net::is_root() {
        clear_iptables_chain("iptables");
        clear_iptables_chain("ip6tables");
    }

    if is_armed() {
        return Err(VortexError::Privilege(
            "Firewall kill-switch rules are still active in kernel (insufficient privileges)"
                .to_string(),
        ));
    }

    let _ = fs::remove_file(shield_state_path());
    let _ = fs::remove_file(SHIELD_STATE);
    Ok(())
}

/// Atomically arms or updates the Stealth Kill Switch firewall rules without any open leak window.
pub fn arm_with_options(
    iface: Option<&str>,
    server_endpoint: Option<&str>,
    allow_lan: bool,
) -> Result<()> {
    let clean_iface = iface
        .filter(|s| !s.is_empty() && !s.contains(':'))
        .and_then(sanitize_iface_name);

    let backend = if have("nft") {
        let ruleset = generate_nftables_ruleset(clean_iface, server_endpoint, allow_lan);
        match apply_nftables(&ruleset) {
            Ok(()) => {
                // Clean any legacy iptables chain if present
                if is_iptables_active() {
                    clear_iptables_chain("iptables");
                    clear_iptables_chain("ip6tables");
                }
                "nftables"
            }
            Err(e) => {
                warn!("nftables application failed: {e:#}; falling back to iptables");
                arm_iptables_fallback(clean_iface, server_endpoint, allow_lan)?;
                "iptables"
            }
        }
    } else {
        arm_iptables_fallback(clean_iface, server_endpoint, allow_lan)?;
        "iptables"
    };

    let status = ShieldStatus {
        armed: true,
        iface: clean_iface.map(String::from),
        server: server_endpoint.map(String::from),
        allow_lan,
        backend: backend.to_string(),
    };
    let state_path = shield_state_path();
    let _ = crate::crypto::atomic_write_mode(
        &state_path,
        serde_json::to_string_pretty(&status)?.as_bytes(),
        0o644,
    );
    Ok(())
}

fn arm_iptables_fallback(
    iface: Option<&str>,
    server_endpoint: Option<&str>,
    allow_lan: bool,
) -> Result<()> {
    if !have("iptables") {
        return Err(VortexError::Privilege(
            "Neither 'nft' nor 'iptables' found — kill-switch requires firewall tooling"
                .to_string(),
        ));
    }

    clear_iptables_chain("iptables");
    clear_iptables_chain("ip6tables");

    run_iptables_cmd("iptables", &["-N", "VORTEX_SHIELD"])?;
    run_iptables_cmd("iptables", &["-F", "VORTEX_SHIELD"])?;
    run_iptables_cmd(
        "iptables",
        &["-A", "VORTEX_SHIELD", "-o", "lo", "-j", "ACCEPT"],
    )?;
    run_iptables_cmd(
        "iptables",
        &["-A", "VORTEX_SHIELD", "-o", "vx+", "-j", "ACCEPT"],
    )?;
    run_iptables_cmd(
        "iptables",
        &["-A", "VORTEX_SHIELD", "-o", "tun+", "-j", "ACCEPT"],
    )?;
    if let Some(ifc) = iface {
        run_iptables_cmd(
            "iptables",
            &["-A", "VORTEX_SHIELD", "-o", ifc, "-j", "ACCEPT"],
        )?;
    }

    if allow_lan {
        for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
            run_iptables_cmd(
                "iptables",
                &[
                    "-A",
                    "VORTEX_SHIELD",
                    "-d",
                    cidr,
                    "-p",
                    "udp",
                    "--dport",
                    "53",
                    "-j",
                    "DROP",
                ],
            )?;
            run_iptables_cmd(
                "iptables",
                &[
                    "-A",
                    "VORTEX_SHIELD",
                    "-d",
                    cidr,
                    "-p",
                    "tcp",
                    "--dport",
                    "53",
                    "-j",
                    "DROP",
                ],
            )?;
        }
        for cidr in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255/32",
        ] {
            run_iptables_cmd(
                "iptables",
                &["-A", "VORTEX_SHIELD", "-d", cidr, "-j", "ACCEPT"],
            )?;
        }
    }

    let mut resolved_v6: Vec<(String, String)> = Vec::new();
    if let Some(endpoint_list) = server_endpoint.filter(|s| !s.is_empty()) {
        for endpoint in endpoint_list
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let (host, port_opt) = parse_endpoint(endpoint);
            let port = port_opt.unwrap_or(443);
            let p_s = port.to_string();
            for ip in resolve_server_ips(&host, port) {
                match ip {
                    IpAddr::V4(v4) => {
                        let v4_s = v4.to_string();
                        for proto in ["tcp", "udp"] {
                            run_iptables_cmd(
                                "iptables",
                                &[
                                    "-A",
                                    "VORTEX_SHIELD",
                                    "-d",
                                    &v4_s,
                                    "-p",
                                    proto,
                                    "--dport",
                                    &p_s,
                                    "-j",
                                    "ACCEPT",
                                ],
                            )?;
                        }
                    }
                    IpAddr::V6(v6) => {
                        resolved_v6.push((v6.to_string(), p_s.clone()));
                    }
                }
            }
        }
    }

    run_iptables_cmd("iptables", &["-A", "VORTEX_SHIELD", "-j", "DROP"])?;
    run_iptables_cmd("iptables", &["-I", "OUTPUT", "1", "-j", "VORTEX_SHIELD"])?;

    if have("ip6tables") {
        run_iptables_cmd("ip6tables", &["-N", "VORTEX_SHIELD"])?;
        run_iptables_cmd("ip6tables", &["-F", "VORTEX_SHIELD"])?;
        run_iptables_cmd(
            "ip6tables",
            &["-A", "VORTEX_SHIELD", "-o", "lo", "-j", "ACCEPT"],
        )?;
        run_iptables_cmd(
            "ip6tables",
            &["-A", "VORTEX_SHIELD", "-o", "vx+", "-j", "ACCEPT"],
        )?;
        run_iptables_cmd(
            "ip6tables",
            &["-A", "VORTEX_SHIELD", "-o", "tun+", "-j", "ACCEPT"],
        )?;
        if let Some(ifc) = iface {
            run_iptables_cmd(
                "ip6tables",
                &["-A", "VORTEX_SHIELD", "-o", ifc, "-j", "ACCEPT"],
            )?;
        }
        if allow_lan {
            for cidr in ["::1/128", "fe80::/10", "ff00::/8"] {
                run_iptables_cmd(
                    "ip6tables",
                    &["-A", "VORTEX_SHIELD", "-d", cidr, "-j", "ACCEPT"],
                )?;
            }
        }
        for (v6_s, p_s) in &resolved_v6 {
            for proto in ["tcp", "udp"] {
                run_iptables_cmd(
                    "ip6tables",
                    &[
                        "-A",
                        "VORTEX_SHIELD",
                        "-d",
                        v6_s,
                        "-p",
                        proto,
                        "--dport",
                        p_s,
                        "-j",
                        "ACCEPT",
                    ],
                )?;
            }
        }
        run_iptables_cmd("ip6tables", &["-A", "VORTEX_SHIELD", "-j", "DROP"])?;
        run_iptables_cmd("ip6tables", &["-I", "OUTPUT", "1", "-j", "VORTEX_SHIELD"])?;
    }

    Ok(())
}

pub fn arm(iface: Option<&str>, server_endpoint: Option<&str>) -> Result<()> {
    arm_with_options(iface, server_endpoint, true)
}

pub fn disarm() -> Result<()> {
    cleanup_stale_rules()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shield_status_serialization() {
        let st = ShieldStatus {
            armed: true,
            iface: Some("vx0".into()),
            server: Some("203.0.113.7:443".into()),
            allow_lan: true,
            backend: "nftables".into(),
        };
        let js = serde_json::to_string(&st).unwrap();
        let st2: ShieldStatus = serde_json::from_str(&js).unwrap();
        assert_eq!(st, st2);
    }

    #[test]
    fn test_generate_nftables_ruleset_safe_and_valid() {
        let ruleset = generate_nftables_ruleset(
            Some("vx0"),
            Some("198.51.100.25:8443,198.51.100.26:20000-30000"),
            true,
        );

        assert!(ruleset.contains("table inet vortex"));
        assert!(ruleset.contains("delete table inet vortex"));
        assert!(ruleset.contains("oifname \"vx*\" accept"));
        assert!(ruleset.contains("oifname \"tun*\" accept"));
        // Must NOT use wildcard anonymous set or pre-interface ct state established accept
        assert!(!ruleset.contains("oifname { \"tun*\""));
        assert!(!ruleset.contains("ct state established,related accept"));
        // Must block LAN DNS leaks and include forward chain
        assert!(ruleset.contains("udp dport 53 drop"));
        assert!(ruleset.contains("hook forward"));
        assert!(ruleset.contains("198.51.100.25 tcp dport 8443 accept"));
        assert!(ruleset.contains("198.51.100.26 udp dport 20000-30000 accept"));
    }

    #[test]
    fn test_generate_nftables_rejects_injection_payloads() {
        let malicious = generate_nftables_ruleset(
            Some("vx0\" } accept; #"),
            Some("198.51.100.25:443-444 accept; ip daddr 0.0.0.0/0,bad\nhost accept"),
            false,
        );
        assert!(!malicious.contains("0.0.0.0/0"));
        assert!(!malicious.contains("\nhost accept"));
        assert!(!malicious.contains("vx0\" }"));
    }

    #[test]
    fn test_parse_endpoint_ipv6() {
        assert_eq!(parse_endpoint("1.2.3.4:443"), ("1.2.3.4".into(), Some(443)));
        assert_eq!(
            parse_endpoint("[2001:db8::1]:8443"),
            ("2001:db8::1".into(), Some(8443))
        );
        assert_eq!(parse_endpoint("2001:db8::1"), ("2001:db8::1".into(), None));
        assert_eq!(parse_endpoint("example.com"), ("example.com".into(), None));
    }

    #[test]
    fn test_is_poisoned_dns_ip_filters_hijacks() {
        assert!(is_poisoned_dns_ip(&"10.10.34.34".parse().unwrap()));
        assert!(is_poisoned_dns_ip(&"10.10.34.36".parse().unwrap()));
        assert!(is_poisoned_dns_ip(&"0.0.0.0".parse().unwrap()));
        assert!(is_poisoned_dns_ip(&"127.0.0.1".parse().unwrap()));
        assert!(is_poisoned_dns_ip(&"::1".parse().unwrap()));
        assert!(!is_poisoned_dns_ip(&"1.1.1.1".parse().unwrap()));
        assert!(!is_poisoned_dns_ip(&"94.140.14.14".parse().unwrap()));
        assert!(!is_poisoned_dns_ip(
            &"2606:4700:4700::1111".parse().unwrap()
        ));
    }
}
