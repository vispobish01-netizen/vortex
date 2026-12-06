use crate::model::{format_host_port, parse_host_port, Profile};
use anyhow::Result;
use serde_json::Value;
use std::{
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    process::Command,
    time::{Duration, Instant},
};

pub use crate::model::ReconReport;

fn is_safe_hostname_or_ip(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with('-')
        && trimmed.len() <= 255
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
}

pub fn probe_recon(p: &Profile) -> Result<ReconReport> {
    let (raw_host, port_opt) = parse_host_port(&p.server);
    let host = if raw_host.is_empty() {
        p.server.trim().to_string()
    } else {
        raw_host
    };
    let port = port_opt.or(p.port).unwrap_or(443);

    // 1. Resolve host to IP addresses
    let mut resolved_ips = vec![];
    if let Ok(addrs) = format_host_port(&host, port).to_socket_addrs() {
        for a in addrs {
            let ip_s = a.ip().to_string();
            if !resolved_ips.contains(&ip_s) {
                resolved_ips.push(ip_s);
            }
        }
    }

    let primary_ip = resolved_ips
        .first()
        .cloned()
        .unwrap_or_else(|| host.clone());

    // 2. Reverse DNS lookup (only when primary_ip is a valid IP or safe hostname)
    let reverse_dns = if is_safe_hostname_or_ip(&primary_ip) {
        Command::new("host")
            .args(["-W", "2", "--", &primary_ip])
            .output()
            .ok()
            .and_then(|o| {
                if o.status.success() {
                    let out = String::from_utf8_lossy(&o.stdout);
                    out.lines()
                        .find(|l| l.contains("domain name pointer"))
                        .and_then(|l| l.split_whitespace().last())
                        .map(|s| s.trim_end_matches('.').to_string())
                } else {
                    None
                }
            })
    } else {
        None
    };

    let connect_target = format_host_port(&primary_ip, port);

    // 3. Multi-probe TCP latency & Jitter (3 probes; skipped if UDP-only or unresolvable)
    let mut pings = vec![];
    if !p.kind.is_udp_native() {
        let probe_addr: Option<SocketAddr> = connect_target
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next());
        if let Some(target) = probe_addr {
            for _ in 0..3 {
                let start = Instant::now();
                if TcpStream::connect_timeout(&target, Duration::from_millis(1500)).is_ok() {
                    pings.push((start.elapsed().as_millis() as u32).max(1));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let (rtt_min, rtt_avg, rtt_max, jitter) = if !pings.is_empty() {
        let min = *pings.iter().min().unwrap_or(&0);
        let max = *pings.iter().max().unwrap_or(&0);
        let avg = pings.iter().sum::<u32>() / pings.len() as u32;
        let jit = max.saturating_sub(min);
        (min, avg, max, jit)
    } else {
        (0, 0, 0, 0)
    };

    let use_proxy = crate::storage::get_mode_preference().is_proxy()
        && crate::tunnel::is_local_proxy_listening();
    let proxy_url = format!("socks5h://127.0.0.1:{}", crate::tunnel::PROXY_PORT);

    // 4. GeoIP & ASN Intelligence (via ipinfo.io — strictly validated IP to prevent URL injection)
    let geo_out = if primary_ip.parse::<IpAddr>().is_ok() {
        let mut geo_cmd = Command::new("curl");
        geo_cmd.args(["-fsS", "--max-time", "3"]);
        if use_proxy {
            geo_cmd.args(["-x", &proxy_url]);
        }
        geo_cmd
            .arg("--")
            .arg(format!("https://ipinfo.io/{primary_ip}/json"))
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
    } else {
        None
    };

    let (asn, org, city, country, loc) = match geo_out {
        Some(v) => {
            let full_org = v["org"].as_str().unwrap_or("").to_string();
            let (asn_part, org_part) = if let Some((a, o)) = full_org.split_once(' ') {
                (Some(a.to_string()), Some(o.to_string()))
            } else if !full_org.is_empty() {
                (Some(full_org.clone()), Some(full_org))
            } else {
                (None, None)
            };
            let city = v["city"].as_str().map(String::from);
            let country = v["country"].as_str().map(String::from);
            let loc = v["loc"].as_str().map(String::from);
            (asn_part, org_part, city, country, loc)
        }
        None => (None, None, None, None, None),
    };

    // 5. TLS Fingerprint & Certificate inspection (TCP+TLS nodes only; skip UDP/QUIC-native Hy2/TUIC)
    let is_tcp_tls = !p.kind.is_udp_native()
        && (p.security != crate::model::Security::None || port == 443)
        && is_safe_hostname_or_ip(&primary_ip);
    let (tls_version, tls_cipher, tls_cert_subject, tls_cert_issuer) = if is_tcp_tls {
        let sni = crate::store::outbound(&p.data)
            .ok()
            .and_then(|(_, ob, _, _)| ob["tls"]["server_name"].as_str().map(String::from))
            .or_else(|| p.sni.clone())
            .filter(|s| is_safe_hostname_or_ip(s))
            .unwrap_or_else(|| {
                if is_safe_hostname_or_ip(&host) {
                    host.clone()
                } else {
                    primary_ip.clone()
                }
            });

        let tls_cmd = Command::new("timeout")
            .args([
                "4",
                "openssl",
                "s_client",
                "-connect",
                &connect_target,
                "-servername",
                &sni,
                "-brief",
            ])
            .stdin(std::process::Stdio::null())
            .output()
            .or_else(|_| {
                Command::new("openssl")
                    .args([
                        "s_client",
                        "-connect",
                        &connect_target,
                        "-servername",
                        &sni,
                        "-brief",
                    ])
                    .stdin(std::process::Stdio::null())
                    .output()
            });

        match tls_cmd {
            Ok(o) => {
                let text = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                );
                let mut proto = None;
                let mut cipher = None;
                let mut subj = None;
                let mut iss = None;

                for l in text.lines() {
                    let t = l.trim();
                    if t.starts_with("Protocol:") || t.starts_with("Protocol version:") {
                        proto = t.split_once(':').map(|(_, v)| v.trim().to_string());
                    } else if t.starts_with("Cipher:")
                        || t.starts_with("Ciphersuite:")
                        || t.contains("Cipher is ")
                    {
                        cipher = if let Some((_, c)) = t.split_once("Cipher is ") {
                            Some(c.trim().to_string())
                        } else {
                            t.split_once(':').map(|(_, v)| v.trim().to_string())
                        };
                    } else if t.starts_with("subject=") || t.starts_with("Peer certificate:") {
                        subj = Some(
                            t.trim_start_matches("subject=")
                                .trim_start_matches("Peer certificate:")
                                .trim()
                                .to_string(),
                        );
                    } else if t.starts_with("issuer=") {
                        iss = Some(t.trim_start_matches("issuer=").trim().to_string());
                    }
                }
                (proto, cipher, subj, iss)
            }
            Err(_) => (None, None, None, None),
        }
    } else {
        (None, None, None, None)
    };

    // 6. Trace Exit Info (proxy-aware when local :1080 is active in Proxy mode)
    let mut trace_cmd = Command::new("curl");
    trace_cmd.args(["-fsS", "--max-time", "3"]);
    if use_proxy {
        trace_cmd.args(["-x", &proxy_url]);
    }
    let trace_out = trace_cmd
        .arg("https://cloudflare.com/cdn-cgi/trace")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string());

    let (exit_ip, exit_colo) = match trace_out {
        Some(t) => {
            let mut ip = None;
            let mut colo = None;
            for l in t.lines() {
                if let Some((k, v)) = l.split_once('=') {
                    if k == "ip" {
                        ip = Some(v.to_string());
                    } else if k == "colo" {
                        colo = Some(v.to_string());
                    }
                }
            }
            (ip, colo)
        }
        None => (None, None),
    };

    Ok(ReconReport {
        node_name: p.name.clone(),
        kind: p.kind.tag().to_string(),
        target_endpoint: p.server.clone(),
        host,
        port,
        resolved_ips,
        reverse_dns,
        asn,
        org,
        city,
        country,
        loc,
        rtt_min,
        rtt_avg,
        rtt_max,
        jitter,
        tls_version,
        tls_cipher,
        tls_cert_subject,
        tls_cert_issuer,
        exit_ip,
        exit_colo,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safe_hostname_rejects_injection() {
        assert!(is_safe_hostname_or_ip("1.2.3.4"));
        assert!(is_safe_hostname_or_ip("2001:db8::1"));
        assert!(is_safe_hostname_or_ip("edge.example.com"));
        assert!(!is_safe_hostname_or_ip("-help"));
        assert!(!is_safe_hostname_or_ip("1.2.3.4/../../etc"));
        assert!(!is_safe_hostname_or_ip("host;rm -rf /"));
    }
}
