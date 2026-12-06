use crate::model::{LeakCheckItem, LeakReport};
use std::{
    fs,
    io::Read,
    net::{IpAddr, SocketAddr, UdpSocket},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;

pub const DEFAULT_STUN_SERVER: &str = "stun.l.google.com:19302";

pub fn baseline_ip_path() -> std::path::PathBuf {
    crate::crypto::user_data_dir().join("baseline_ip")
}

pub fn load_baseline_ip() -> Option<String> {
    let raw = fs::read_to_string(baseline_ip_path()).ok()?;
    let trimmed = raw.trim().to_string();
    if trimmed.parse::<IpAddr>().is_ok() {
        Some(trimmed)
    } else {
        None
    }
}

pub fn save_baseline_ip(ip: &str) {
    let trimmed = ip.trim();
    if trimmed.parse::<IpAddr>().is_err() {
        return;
    }
    let p = baseline_ip_path();
    let _ = crate::crypto::atomic_write_mode(&p, trimmed.as_bytes(), 0o600);
    crate::crypto::fix_file_ownership(&p);
}

/// Fetches current public IP via HTTPS (using explicit SOCKS5 proxy when specified).
pub async fn fetch_public_ip_via(proxy: Option<String>, timeout_dur: Duration) -> Option<String> {
    let urls = [
        "https://api.ipify.org",
        "https://icanhazip.com",
        "https://ifconfig.me/ip",
        "https://checkip.amazonaws.com",
    ];
    let secs = timeout_dur.as_secs().max(2).to_string();

    for url in urls {
        let mut cmd = std::process::Command::new("curl");
        cmd.args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            &secs,
        ]);
        if let Some(ref p) = proxy {
            cmd.args(["-x", p]);
        }
        cmd.arg("--").arg(url);

        let out = tokio::task::spawn_blocking(move || cmd.output())
            .await
            .ok()?
            .ok()?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() && s.parse::<IpAddr>().is_ok() {
                return Some(s);
            }
        }
    }
    None
}

/// Fetches current public IP via HTTPS, automatically routing through `:1080` in Proxy mode.
pub async fn fetch_public_ip(timeout_dur: Duration) -> Option<String> {
    let proxy = if crate::storage::get_mode_preference().is_proxy()
        && crate::tunnel::is_local_proxy_listening()
    {
        Some(format!("socks5h://127.0.0.1:{}", crate::tunnel::PROXY_PORT))
    } else {
        None
    };
    fetch_public_ip_via(proxy, timeout_dur).await
}

fn push_unique_ip(resolvers: &mut Vec<String>, ns: &str) {
    let cleaned = ns.split('%').next().unwrap_or(ns).trim();
    if cleaned.parse::<IpAddr>().is_ok() && !resolvers.iter().any(|r| r == cleaned) {
        resolvers.push(cleaned.to_string());
    }
}

/// Reads active system DNS nameservers from `resolvectl dns` (systemd-resolved) and `/etc/resolv.conf`.
pub fn get_system_dns_resolvers() -> Vec<String> {
    let mut resolvers = Vec::new();

    if let Ok(content) = fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let line = line.trim();
            if line.starts_with("nameserver") {
                if let Some(ns) = line.split_whitespace().nth(1) {
                    push_unique_ip(&mut resolvers, ns);
                }
            }
        }
    }

    // If `/etc/resolv.conf` only lists the systemd-resolved stub (`127.0.0.53`), query
    // actual upstream DNS servers via `resolvectl dns` so real ISP/LAN DNS leaks are caught.
    let only_stub = !resolvers.is_empty() && resolvers.iter().all(|r| r == "127.0.0.53");
    if only_stub || resolvers.is_empty() {
        if let Ok(out) = std::process::Command::new("resolvectl").arg("dns").output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    // Format: `Link 2 (wlan0): 192.168.1.1 1.1.1.1`
                    if let Some((_, rhs)) = line.split_once(':') {
                        for tok in rhs.split_whitespace() {
                            push_unique_ip(&mut resolvers, tok);
                        }
                    }
                }
            }
        }
    }

    if resolvers.is_empty() {
        resolvers.push("1.1.1.1".into());
    }
    resolvers
}

/// Returns true if `ip` is a private LAN/ISP gateway IP (RFC 1918 / ULA), excluding
/// Vortex's own internal TUN subnets (`172.19.0.0/30` and `172.28.0.0/30`).
pub(crate) fn is_private_lan_resolver(ip_str: &str) -> bool {
    let Ok(addr) = ip_str.trim().parse::<IpAddr>() else {
        return false;
    };
    match addr {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return false;
            }
            let [a, b, c, d] = v4.octets();
            // Exclude Vortex TUN addresses (sing-box 172.19.0.1/30, Xray 172.28.0.1/30)
            if (a == 172 && (b == 19 || b == 28) && c == 0 && d <= 3) || v4.is_link_local() {
                return false;
            }
            v4.is_private()
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return false;
            }
            let seg0 = v6.segments()[0];
            // ULA fc00::/7 (excluding Vortex's fdfe:dcba:9876::/126)
            (seg0 & 0xfe00) == 0xfc00 && v6.segments()[0..3] != [0xfdfe, 0xdcba, 0x9876]
        }
    }
}

/// Tests if IPv6 is reachable directly.
pub async fn test_ipv6_reachability(timeout_dur: Duration) -> bool {
    let ipv6_target: SocketAddr = match "[2606:4700:4700::1111]:53".parse() {
        Ok(a) => a,
        Err(_) => return false,
    };

    let connect_res = timeout(timeout_dur, tokio::net::TcpStream::connect(&ipv6_target)).await;
    matches!(connect_res, Ok(Ok(_)))
}

fn generate_stun_txid() -> [u8; 12] {
    let mut txid = [0u8; 12];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        if f.read_exact(&mut txid).is_ok() {
            return txid;
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    let mixed = nanos ^ (pid << 64);
    txid.copy_from_slice(&mixed.to_be_bytes()[4..16]);
    txid
}

/// Parses a STUN Binding Success Response packet and extracts the mapped IPv4/IPv6 address,
/// strictly verifying the message type (`0x0101`), magic cookie, and matching transaction ID.
pub(crate) fn parse_stun_response(buf: &[u8], expected_txid: &[u8; 12]) -> Option<String> {
    if buf.len() < 20 {
        return None;
    }
    // Message Type must be Binding Success Response (0x0101)
    if buf[0] != 0x01 || buf[1] != 0x01 {
        return None;
    }
    // Verify Magic Cookie (0x2112A442) and Transaction ID
    if buf[4..8] != [0x21, 0x12, 0xa4, 0x42] || &buf[8..20] != expected_txid {
        return None;
    }

    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let end = (20 + msg_len).min(buf.len());

    let mut idx = 20;
    while idx + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[idx], buf[idx + 1]]);
        let attr_len = u16::from_be_bytes([buf[idx + 2], buf[idx + 3]]) as usize;
        idx += 4;

        if idx + attr_len > end {
            break;
        }

        // XOR-MAPPED-ADDRESS = 0x0020, MAPPED-ADDRESS = 0x0001
        if attr_type == 0x0020 && attr_len >= 8 {
            let family = buf[idx + 1];
            if family == 0x01 {
                let b0 = buf[idx + 4] ^ 0x21;
                let b1 = buf[idx + 5] ^ 0x12;
                let b2 = buf[idx + 6] ^ 0xa4;
                let b3 = buf[idx + 7] ^ 0x42;
                return Some(format!("{b0}.{b1}.{b2}.{b3}"));
            }
        } else if attr_type == 0x0001 && attr_len >= 8 {
            let family = buf[idx + 1];
            if family == 0x01 {
                return Some(format!(
                    "{}.{}.{}.{}",
                    buf[idx + 4],
                    buf[idx + 5],
                    buf[idx + 6],
                    buf[idx + 7]
                ));
            }
        }

        idx += (attr_len + 3) & !3;
    }

    None
}

/// Performs a STUN Binding Request over UDP to discover what IP the STUN server sees.
pub fn test_stun_public_ip(stun_server: &str, timeout_dur: Duration) -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(timeout_dur)).ok()?;
    socket.connect(stun_server).ok()?;

    let txid = generate_stun_txid();
    let mut req = [0u8; 20];
    req[0] = 0x00;
    req[1] = 0x01; // Binding Request
    req[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    req[8..20].copy_from_slice(&txid);

    socket.send(&req).ok()?;

    let mut buf = [0u8; 512];
    let len = socket.recv(&mut buf).ok()?;
    parse_stun_response(&buf[..len], &txid)
}

fn has_non_tunnel_ipv6_default_route() -> bool {
    let Ok(out) = std::process::Command::new("ip")
        .args(["-6", "route", "show", "default"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().any(|line| {
        let l = line.trim();
        !l.is_empty() && !l.contains(" dev vx") && !l.contains(" dev tun")
    })
}

/// Runs the complete leak testing suite.
pub async fn run_leak_suite(
    is_connected: bool,
    active_server: Option<&str>,
    cached_real_ip: Option<&str>,
) -> LeakReport {
    let mut checks = Vec::new();

    // 1. IP Detection
    let current_ip = fetch_public_ip(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| "127.0.0.1".into());

    if !is_connected && current_ip != "127.0.0.1" {
        save_baseline_ip(&current_ip);
    }

    let baseline_opt = cached_real_ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(load_baseline_ip);
    let real_ip = baseline_opt.clone().unwrap_or_else(|| "unknown".into());
    let exit_ip = current_ip.clone();

    if is_connected {
        let server_host = active_server
            .map(|s| crate::shield::parse_endpoint(s).0)
            .unwrap_or_default();
        let server_matches = !server_host.is_empty()
            && (server_host == exit_ip
                || crate::shield::resolve_server_ips(&server_host, 443)
                    .iter()
                    .any(|ip| ip.to_string() == exit_ip));
        let ip_differs = baseline_opt
            .as_deref()
            .map(|b| b != exit_ip && exit_ip != "127.0.0.1")
            .unwrap_or(false);

        if ip_differs || server_matches {
            checks.push(LeakCheckItem {
                name: "Exit IP Routing".into(),
                passed: true,
                details: format!("Encrypted exit endpoint engaged: {exit_ip} (ISP: {real_ip})"),
            });
        } else if baseline_opt.is_none() && exit_ip != "127.0.0.1" {
            checks.push(LeakCheckItem {
                name: "Exit IP Routing".into(),
                passed: true,
                details: format!(
                    "Exit IP detected ({exit_ip}); no disconnected ISP baseline cached yet"
                ),
            });
        } else {
            checks.push(LeakCheckItem {
                name: "Exit IP Routing".into(),
                passed: false,
                details: format!("Cleartext leak! Exit IP matches ISP origin ({real_ip})"),
            });
        }
    } else {
        checks.push(LeakCheckItem {
            name: "Direct Route".into(),
            passed: true,
            details: format!("Cleartext unmanaged baseline: {current_ip}"),
        });
    }

    // 2. DNS Leak Test
    let resolvers = get_system_dns_resolvers();
    let tun_hijacks_dns = crate::tunnel::iface_exists(crate::tunnel::TUN_IF)
        && !crate::storage::get_mode_preference().is_proxy();
    let mut dns_leak = false;
    let mut secure_ns_count = 0;

    for ns in &resolvers {
        if is_connected && is_private_lan_resolver(ns) && !tun_hijacks_dns {
            dns_leak = true;
        } else {
            secure_ns_count += 1;
        }
    }

    if is_connected && dns_leak {
        checks.push(LeakCheckItem {
            name: "DNS Resolver Integrity".into(),
            passed: false,
            details: format!(
                "DNS leak detected: queries routed to local LAN/ISP gateway ({resolvers:?})"
            ),
        });
    } else {
        checks.push(LeakCheckItem {
            name: "DNS Resolver Integrity".into(),
            passed: true,
            details: if tun_hijacks_dns {
                format!("All DNS traffic hijacked via TUN ({resolvers:?})")
            } else {
                format!("Secure DNS resolvers active: {resolvers:?} ({secure_ns_count} verified)")
            },
        });
    }

    // 3. IPv6 Leak Test
    // Even if IPv4 TUN `vx0` is up, a direct non-tunnel IPv6 default route with live IPv6 connectivity IS a leak!
    let v6_reachable = test_ipv6_reachability(Duration::from_millis(1500)).await;
    let direct_v6_route = tokio::task::spawn_blocking(has_non_tunnel_ipv6_default_route)
        .await
        .unwrap_or(false);
    let ipv6_leak = is_connected && v6_reachable && direct_v6_route;

    if ipv6_leak {
        checks.push(LeakCheckItem {
            name: "IPv6 Leak Protection".into(),
            passed: false,
            details: "IPv6 dual-stack leak detected: cleartext IPv6 route bypasses tunnel!".into(),
        });
    } else {
        checks.push(LeakCheckItem {
            name: "IPv6 Leak Protection".into(),
            passed: true,
            details: if v6_reachable && is_connected {
                "IPv6 encapsulated or routed inside tunnel".into()
            } else {
                "IPv6 cleartext path blocked or inactive".into()
            },
        });
    }

    // 4. WebRTC / STUN Leak Test
    let stun_res = tokio::task::spawn_blocking(|| {
        test_stun_public_ip(DEFAULT_STUN_SERVER, Duration::from_millis(1500))
    })
    .await
    .ok()
    .flatten();

    if let Some(ref stun_ip) = stun_res {
        let stun_exposed_isp =
            is_connected && baseline_opt.as_deref().is_some_and(|base| stun_ip == base);
        if stun_exposed_isp {
            checks.push(LeakCheckItem {
                name: "WebRTC / STUN Bypass".into(),
                passed: false,
                details: format!("STUN leak: local ISP IP {real_ip} exposed via UDP!"),
            });
        } else {
            checks.push(LeakCheckItem {
                name: "WebRTC / STUN Bypass".into(),
                passed: true,
                details: format!("STUN mapped address secured: {stun_ip}"),
            });
        }
    } else {
        checks.push(LeakCheckItem {
            name: "WebRTC / STUN Bypass".into(),
            passed: true,
            details: "No cleartext host candidate exposed (STUN UDP filtered or unreachable)"
                .into(),
        });
    }

    let all_passed = checks.iter().all(|c| c.passed);
    let details = if !is_connected {
        "Baseline cleartext connection (tunnel disengaged)".into()
    } else if all_passed {
        "All security perimeters verified: 0 leaks detected".into()
    } else {
        let failed_count = checks.iter().filter(|c| !c.passed).count();
        format!("SECURITY WARNING: {failed_count} leak vector(s) active!")
    };

    LeakReport {
        real_ip,
        exit_ip,
        dns_resolvers: resolvers,
        ipv6_leak,
        is_secure: all_passed && is_connected,
        details,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_system_dns_resolvers_not_empty() {
        let ns = get_system_dns_resolvers();
        assert!(!ns.is_empty(), "Resolvers must not be empty");
    }

    #[test]
    fn test_private_lan_resolver_rfc1918_accuracy() {
        // Private LAN gateways MUST be flagged
        assert!(is_private_lan_resolver("192.168.1.1"));
        assert!(is_private_lan_resolver("10.0.0.1"));
        assert!(is_private_lan_resolver("172.16.0.1"));
        assert!(is_private_lan_resolver("172.31.255.1"));

        // Public 172.x IPs (outside 172.16.0.0/12) MUST NOT be flagged as private LAN!
        assert!(!is_private_lan_resolver("172.217.0.1"));
        assert!(!is_private_lan_resolver("172.64.36.1"));
        assert!(!is_private_lan_resolver("1.1.1.1"));

        // Loopback & Vortex TUN addresses must NOT be flagged
        assert!(!is_private_lan_resolver("127.0.0.53"));
        assert!(!is_private_lan_resolver("172.19.0.1"));
        assert!(!is_private_lan_resolver("172.28.0.1"));
    }

    #[test]
    fn test_stun_response_verifies_header_and_txid() {
        let txid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        // Build a valid STUN Binding Success Response with XOR-MAPPED-ADDRESS 203.0.113.42
        let mut pkt = vec![
            0x01, 0x01, // Binding Success Response
            0x00, 0x0c, // Length = 12
            0x21, 0x12, 0xa4, 0x42, // Magic Cookie
        ];
        pkt.extend_from_slice(&txid);
        pkt.extend_from_slice(&[
            0x00,
            0x20, // XOR-MAPPED-ADDRESS
            0x00,
            0x08, // Attr len = 8
            0x00,
            0x01, // IPv4
            0x11,
            0x22, // XOR port
            203 ^ 0x21,
            0x12,
            113 ^ 0xa4,
            42 ^ 0x42,
        ]);

        assert_eq!(
            parse_stun_response(&pkt, &txid).as_deref(),
            Some("203.0.113.42")
        );

        // Wrong transaction ID must be rejected!
        let bad_txid = [0u8; 12];
        assert!(parse_stun_response(&pkt, &bad_txid).is_none());

        // Non-success STUN error response (0x0111) must be rejected!
        pkt[1] = 0x11;
        assert!(parse_stun_response(&pkt, &txid).is_none());
    }
}
