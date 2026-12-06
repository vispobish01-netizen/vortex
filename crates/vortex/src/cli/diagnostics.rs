use anyhow::{bail, Result};
use std::process::Command;
use vortex_core::ipc::{IpcRequest, IpcResponse};
use vortex_core::model::OperationalMode;
use vortex_core::{benchmark, ping, recon, storage, tunnel};

use super::get_ipc;
use super::notify::send_notification;
use super::profiles::{find, load_profiles};
use super::status::{detect_country_flag, fmt_ping, trunc_str};

fn parse_since_secs(raw: &str) -> Result<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(n) = s.strip_suffix('d') {
        return Ok(n.parse::<u64>()?.saturating_mul(86400));
    }
    if let Some(n) = s.strip_suffix('h') {
        return Ok(n.parse::<u64>()?.saturating_mul(3600));
    }
    if let Some(n) = s.strip_suffix('m') {
        return Ok(n.parse::<u64>()?.saturating_mul(60));
    }
    if let Some(n) = s.strip_suffix('s') {
        return Ok(n.parse::<u64>()?);
    }
    Ok(s.parse::<u64>()?)
}

pub fn handle_proxy(args: &[String]) -> Result<()> {
    let sub = args.get(1).map(String::as_str).unwrap_or("status");
    match sub {
        "env" => {
            let is_fish = args.iter().any(|a| a == "--fish")
                || std::env::var("SHELL")
                    .map(|s| s.ends_with("/fish") || s == "fish")
                    .unwrap_or(false);
            if is_fish {
                println!("set -gx http_proxy http://127.0.0.1:1080");
                println!("set -gx https_proxy http://127.0.0.1:1080");
                println!("set -gx all_proxy socks5h://127.0.0.1:1080");
                println!("set -gx no_proxy localhost,127.0.0.1,::1");
                println!("set -gx HTTP_PROXY http://127.0.0.1:1080");
                println!("set -gx HTTPS_PROXY http://127.0.0.1:1080");
                println!("set -gx ALL_PROXY socks5h://127.0.0.1:1080");
                println!("set -gx NO_PROXY localhost,127.0.0.1,::1");
            } else {
                println!("export http_proxy=http://127.0.0.1:1080");
                println!("export https_proxy=http://127.0.0.1:1080");
                println!("export all_proxy=socks5h://127.0.0.1:1080");
                println!("export no_proxy=localhost,127.0.0.1,::1");
                println!("export HTTP_PROXY=http://127.0.0.1:1080");
                println!("export HTTPS_PROXY=http://127.0.0.1:1080");
                println!("export ALL_PROXY=socks5h://127.0.0.1:1080");
                println!("export NO_PROXY=localhost,127.0.0.1,::1");
            }
        }
        "set" | "system" | "on" => {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "'manual'"])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "host", "'127.0.0.1'"])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "port", "1080"])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.https", "host", "'127.0.0.1'"])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.https", "port", "1080"])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.socks", "host", "'127.0.0.1'"])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.socks", "port", "1080"])
                .output();
            println!(
                "\x1b[1;32m✔ Desktop system proxy set to 127.0.0.1:1080 (if supported)\x1b[0m"
            );
            println!("  Terminal environment export:");
            println!("    export http_proxy=http://127.0.0.1:1080");
            println!("    export https_proxy=http://127.0.0.1:1080");
            println!("    export all_proxy=socks5h://127.0.0.1:1080");
        }
        "unset" | "off" => {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "'none'"])
                .output();
            let is_fish = args.iter().any(|a| a == "--fish")
                || std::env::var("SHELL")
                    .map(|s| s.ends_with("/fish") || s == "fish")
                    .unwrap_or(false);
            if is_fish {
                println!("set -e http_proxy https_proxy ftp_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY");
            } else {
                println!("unset http_proxy https_proxy ftp_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY");
            }
        }
        "test" => {
            let out = Command::new("curl")
                .args([
                    "-fsS",
                    "--max-time",
                    "5",
                    "-x",
                    "socks5h://127.0.0.1:1080",
                    "https://cloudflare.com/cdn-cgi/trace",
                ])
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    let s = String::from_utf8_lossy(&o.stdout);
                    println!("\x1b[1;32m✔ Proxy bridge operational on 127.0.0.1:1080\x1b[0m");
                    for l in s.lines().take(4) {
                        println!("  {l}");
                    }
                }
                _ => {
                    bail!("Proxy bridge not responding on 127.0.0.1:1080 (is tunnel active?)");
                }
            }
        }
        "status" => {
            let sess = tunnel::load_session();
            println!("\x1b[1;36m◈ 0xPROXY // LOCAL PROXY BRIDGE & TOOL INGRESS\x1b[0m");
            println!("  SOCKS5 Bridge : \x1b[1;32msocks5h://127.0.0.1:1080\x1b[0m");
            println!("  HTTP Bridge   : \x1b[1;32mhttp://127.0.0.1:1080\x1b[0m");
            match sess {
                Some(s) => println!(
                    "  Tunnel Link   : \x1b[1;32m● ACTIVE\x1b[0m -> {} ({})",
                    s.name,
                    s.kind.tag()
                ),
                None => println!("  Tunnel Link   : \x1b[2m○ INACTIVE (run `vortex up`)\x1b[0m"),
            }
            println!("\n\x1b[1mTerminal Environment Export:\x1b[0m");
            println!("  export http_proxy=http://127.0.0.1:1080");
            println!("  export https_proxy=http://127.0.0.1:1080");
            println!("  export all_proxy=socks5h://127.0.0.1:1080");
            println!("\n\x1b[2mOne-line shell evaluation: eval $(vortex proxy env)\x1b[0m");
        }
        other => bail!("unknown proxy command '{other}' — choices: status, env, set, unset, test"),
    }
    Ok(())
}

pub fn set_mode_internal(mode: OperationalMode) -> Result<()> {
    if let Some(client) = get_ipc() {
        if let IpcResponse::Error(e) = client.request_sync(&IpcRequest::SetMode { mode })? {
            bail!("{e}");
        }
    } else {
        let prev = storage::get_mode_preference();
        storage::set_mode_preference(mode)?;
        if let Some(sess) = tunnel::load_session() {
            let sess_is_proxy = sess.iface.contains(':');
            if sess_is_proxy != mode.is_proxy() {
                if let Some(p) = vortex_core::store::load_all()
                    .into_iter()
                    .find(|p| p.id == sess.id)
                {
                    if let Err(e) = tunnel::connect(&p) {
                        let _ = storage::set_mode_preference(prev);
                        let _ = tunnel::connect(&p);
                        bail!("Failed to switch active session to {}: {e}", mode.as_str());
                    }
                }
            }
        }
    }
    match mode {
        OperationalMode::Tunnel => {
            println!("\x1b[1;32m✔ Switched to TUNNEL MODE\x1b[0m (Whole-system VPN via vx0)");
            println!("  All system traffic routed through the encrypted virtual tunnel.");
        }
        OperationalMode::Proxy => {
            println!("\x1b[1;33m✔ Switched to PROXY MODE\x1b[0m (Local unprivileged SOCKS5/HTTP on 127.0.0.1:1080)");
            println!(
                "  No root privileges required. Set your browser or terminal to 127.0.0.1:1080."
            );
            println!("  Shell setup: eval $(vortex proxy env)");
        }
    }
    send_notification(
        "Vortex Mode Changed",
        match mode {
            OperationalMode::Tunnel => "Operational Mode: TUNNEL (Whole-system VPN)",
            OperationalMode::Proxy => "Operational Mode: PROXY (127.0.0.1:1080)",
        },
        Some("network-vpn"),
    );
    Ok(())
}

pub fn handle_mode(args: &[String]) -> Result<()> {
    let sub = args.get(1).map(String::as_str);
    let cur = storage::get_mode_preference();

    match sub {
        None | Some("status") | Some("get") => {
            let ipc_mode = if let Some(client) = get_ipc() {
                match client.request_sync(&IpcRequest::GetMode) {
                    Ok(IpcResponse::Mode(m)) => Some(m),
                    _ => None,
                }
            } else {
                None
            };
            let effective = ipc_mode.unwrap_or(cur);
            match effective {
                OperationalMode::Tunnel => {
                    println!("\x1b[1;36m◈ 0xMODE // TUNNEL MODE (FULL VPN)\x1b[0m");
                    println!("  Interface   : \x1b[1;32mvx0\x1b[0m (virtual TUN device)");
                    println!(
                        "  Scope       : Whole-system network routing & anti-leak kill-switch"
                    );
                    println!("  Permissions : Requires CAP_NET_ADMIN / root (managed via vortexd or sudo)");
                    println!("  Proxy Bridge: SOCKS5 & HTTP also available on 127.0.0.1:1080");
                }
                OperationalMode::Proxy => {
                    println!("\x1b[1;33m◈ 0xMODE // PROXY MODE (LOCAL SOCKS5/HTTP)\x1b[0m");
                    println!(
                        "  Interface   : \x1b[1;32m127.0.0.1:1080\x1b[0m (SOCKS5 & HTTP inbound)"
                    );
                    println!(
                        "  Scope       : Local user applications, browser, curl, git, telegram"
                    );
                    println!("  Permissions : \x1b[1;32m100% UNPRIVILEGED\x1b[0m (no root, no sudo, no TUN device)");
                    println!("  Tunnel (TUN): Disabled");
                }
            }
            println!("\nSwitch mode with:");
            println!("  vortex mode tunnel   (enable full system VPN)");
            println!("  vortex mode proxy    (enable local user-space proxy)");
            println!("  vortex mode toggle   (switch between tunnel and proxy)");
        }
        Some("toggle") => {
            let next = match cur {
                OperationalMode::Tunnel => OperationalMode::Proxy,
                OperationalMode::Proxy => OperationalMode::Tunnel,
            };
            set_mode_internal(next)?;
        }
        Some("tunnel") | Some("tun") | Some("vpn") => {
            set_mode_internal(OperationalMode::Tunnel)?;
        }
        Some("proxy") | Some("socks") | Some("http") => {
            set_mode_internal(OperationalMode::Proxy)?;
        }
        Some(other) => {
            bail!(
                "unknown mode '{other}' — valid modes are 'tunnel', 'proxy', 'toggle', or 'status'"
            );
        }
    }
    Ok(())
}

pub fn handle_speed(args: &[String]) -> Result<()> {
    let json_mode = args.iter().any(|a| a == "--json" || a == "-j");
    let sess = tunnel::load_session();
    if !json_mode {
        match &sess {
            Some(s) => println!("\x1b[1;36m⚡ VORTEX // RUNNING LIVE THROUGHPUT BENCHMARK (TUNNEL: {})\x1b[0m...", s.name),
            None => println!("\x1b[1;33m⚡ VORTEX // RUNNING DIRECT THROUGHPUT BENCHMARK (NO TUNNEL ENGAGED)\x1b[0m..."),
        }
    }
    let res = if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::RunSpeedTest)? {
            IpcResponse::Speed(r) => r,
            IpcResponse::Error(e) => bail!("Speed test failed: {e}"),
            _ => benchmark::run_speed_test(benchmark::DEFAULT_TEST_DURATION_SECS)?,
        }
    } else {
        benchmark::run_speed_test(benchmark::DEFAULT_TEST_DURATION_SECS)?
    };
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&res)?);
        return Ok(());
    }
    println!("\x1b[1;32m✔ Benchmark Complete\x1b[0m");
    println!(
        "  Download    : \x1b[1;32m{:.2} Mbps\x1b[0m ({:.2} MB/s)",
        res.mbps, res.mbs
    );
    if let (Some(up_mbps), Some(up_mbs)) = (res.upload_mbps, res.upload_mbs) {
        println!("  Upload      : \x1b[1;35m{up_mbps:.2} Mbps\x1b[0m ({up_mbs:.2} MB/s)");
    }
    if let Some(lat) = res.loaded_latency_ms {
        println!("  Loaded RTT  : \x1b[1;36m{lat} ms\x1b[0m (under load)");
    }
    println!(
        "  Transferred : {:.2} MB in {:.2}s",
        res.bytes as f64 / 1_048_576.0,
        res.duration_secs
    );
    let rating = if res.mbps > 50.0 {
        "ULTRA-FAST // OPTIMAL PERFORMANCE"
    } else if res.mbps > 15.0 {
        "STABLE HIGH-SPEED // NORMAL OPERATION"
    } else {
        "DEGRADED // HIGH CONGESTION OR RESTRICTED ROUTE"
    };
    println!("  Rating      : \x1b[1;36m{rating}\x1b[0m");
    Ok(())
}

pub fn handle_flows(args: &[String]) -> Result<()> {
    let json_mode = args.iter().any(|a| a == "--json" || a == "-j");
    if let Some(pos) = args.iter().position(|a| a == "--kill" || a == "-k") {
        let id = args
            .get(pos + 1)
            .ok_or_else(|| anyhow::anyhow!("usage: vortex flows --kill <flow_id>"))?;
        if let Some(client) = get_ipc() {
            match client.request_sync(&IpcRequest::KillFlow { id: id.clone() })? {
                IpcResponse::Ok => {
                    println!("✔ terminated flow {id}");
                    return Ok(());
                }
                IpcResponse::Error(e) => bail!("Kill flow error: {e}"),
                _ => {}
            }
        }
        tunnel::kill_flow(id)?;
        println!("✔ terminated flow {id}");
        return Ok(());
    }

    let flows = if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::GetFlows) {
            Ok(IpcResponse::Flows(f)) => f,
            _ => tunnel::active_flows(),
        }
    } else {
        tunnel::active_flows()
    };
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&flows)?);
        return Ok(());
    }
    println!(
        "\x1b[1;36m◈ 0xNET // ACTIVE FLOWS & SOCKET MATRIX ({} ESTABLISHED)\x1b[0m",
        flows.len()
    );
    if flows.is_empty() {
        println!("  No active flows captured.");
        return Ok(());
    }
    println!(
        "{:<10} {:<5} {:<16} {:<30} {:<22}",
        "ID", "PROTO", "PROCESS", "TARGET DESTINATION", "LOCAL SOURCE"
    );
    for f in flows.iter().take(40) {
        let target = if !f.host.is_empty() {
            format!("{} ({})", f.destination, f.host)
        } else {
            f.destination.clone()
        };
        println!(
            "{:<10} {:<5} {:<16} {:<30} {:<22}",
            trunc_str(&f.id, 10),
            f.network.to_uppercase(),
            trunc_str(&f.process, 16),
            trunc_str(&target, 30),
            f.source
        );
    }
    Ok(())
}

pub fn handle_history(args: &[String]) -> Result<()> {
    let json_mode = args.iter().any(|a| a == "--json" || a == "-j");
    let csv_mode = args.iter().any(|a| a == "--csv");
    let since_secs = if let Some(pos) = args.iter().position(|a| a == "--since") {
        let raw = args.get(pos + 1).ok_or_else(|| {
            anyhow::anyhow!("--since requires a duration like 24h, 7d, or seconds")
        })?;
        Some(parse_since_secs(raw)?)
    } else {
        None
    };

    if csv_mode || (json_mode && since_secs.is_some()) {
        let fmt = if csv_mode { "csv" } else { "json" };
        if let Some(client) = get_ipc() {
            if let Ok(IpcResponse::Export(out)) = client.request_sync(&IpcRequest::ExportHistory {
                format: fmt.to_string(),
                since_secs,
            }) {
                print!("{out}");
                if !out.ends_with('\n') {
                    println!();
                }
                return Ok(());
            }
        }
        let hist = vortex_core::history::TrafficHistory::load();
        let out = if csv_mode {
            hist.export_csv(since_secs)
        } else {
            hist.export_json(since_secs)
        };
        print!("{out}");
        if !out.ends_with('\n') {
            println!();
        }
        return Ok(());
    }

    let hist = if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::GetHistory) {
            Ok(IpcResponse::History(h)) => h,
            _ => vortex_core::history::TrafficHistory::load(),
        }
    } else {
        vortex_core::history::TrafficHistory::load()
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&hist)?);
        return Ok(());
    }

    let total_vol = hist.total_rx.saturating_add(hist.total_tx);
    println!("\x1b[1;36m◈ 0xHIST // PERSISTENT TRAFFIC & USAGE ACCOUNTING\x1b[0m");
    println!("  Lifetime Egress Metrics:");
    println!(
        "    Total Inbound  (Rx) : \x1b[1;32m{:.2} MB\x1b[0m ({:.3} GB)",
        hist.total_rx as f64 / 1_048_576.0,
        hist.total_rx as f64 / 1_073_741_824.0
    );
    println!(
        "    Total Outbound (Tx) : \x1b[1;34m{:.2} MB\x1b[0m ({:.3} GB)",
        hist.total_tx as f64 / 1_048_576.0,
        hist.total_tx as f64 / 1_073_741_824.0
    );
    println!(
        "    Aggregated Volume   : \x1b[1;36m{:.2} MB\x1b[0m ({:.3} GB)",
        total_vol as f64 / 1_048_576.0,
        total_vol as f64 / 1_073_741_824.0
    );

    if !hist.daily.is_empty() {
        println!("\n  Recent Daily Volume (Last 7 Days):");
        for rec in hist.daily.iter().rev().take(7) {
            let diff = tunnel::now().saturating_sub(rec.timestamp);
            let time_str = if diff < 86400 {
                "Today".to_string()
            } else {
                format!("{}d ago", diff / 86400)
            };
            let mb = rec.rx_bytes.saturating_add(rec.tx_bytes) as f64 / 1_048_576.0;
            println!(
                "    {:<12} : {:>8.2} MB  (↓ {:>7.2} MB  ↑ {:>7.2} MB)",
                time_str,
                mb,
                rec.rx_bytes as f64 / 1_048_576.0,
                rec.tx_bytes as f64 / 1_048_576.0
            );
        }
    }

    if !hist.hourly.is_empty() {
        println!("\n  Last 5 Hours Activity:");
        for rec in hist.hourly.iter().rev().take(5) {
            let diff = tunnel::now().saturating_sub(rec.timestamp);
            let time_str = if diff < 3600 {
                format!("{}m ago", diff / 60)
            } else {
                format!("{}h ago", diff / 3600)
            };
            let mb = rec.rx_bytes.saturating_add(rec.tx_bytes) as f64 / 1_048_576.0;
            println!(
                "    {:<16} : {:>7.2} MB  [Node: {}]",
                time_str,
                mb,
                rec.node_name.as_deref().unwrap_or("none")
            );
        }
    }
    println!("\n\x1b[2mRun `vortex history --json` or `vortex history --csv --since 7d` to export.\x1b[0m");
    Ok(())
}

pub fn handle_ping(args: &[String]) -> Result<()> {
    let json_mode = args.iter().any(|a| a == "--json" || a == "-j");
    let profiles = load_profiles();
    if profiles.is_empty() {
        if json_mode {
            println!("[]");
        } else {
            println!("no profiles yet — run `vortex add <link>`");
        }
        return Ok(());
    }

    if let Some(client) = get_ipc() {
        if let Ok(IpcResponse::Probe(results)) =
            client.request_sync(&IpcRequest::RunProbe { profile_id: None })
        {
            let res_map: std::collections::HashMap<_, _> = results
                .into_iter()
                .map(|r| (r.profile_id.clone(), r))
                .collect();

            if json_mode {
                let json_rows: Vec<_> = profiles
                    .iter()
                    .map(|p| {
                        let pr = res_map.get(&p.id);
                        serde_json::json!({
                            "id": p.id,
                            "name": p.name,
                            "kind": p.kind.tag(),
                            "server": p.server,
                            "is_available": pr.map(|r| r.is_available).unwrap_or(false),
                            "rtt_ms": pr.and_then(|r| r.rtt_ms),
                            "real_delay_ms": pr.and_then(|r| r.real_delay_ms),
                            "tcp_ms": pr.and_then(|r| r.tcp_ms),
                            "tls_ms": pr.and_then(|r| r.tls_ms),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&json_rows)?);
                return Ok(());
            }
            for p in &profiles {
                let flag = detect_country_flag(&p.name);
                let pr = res_map.get(&p.id);
                let ping_str = match pr {
                    Some(r) if r.real_delay_ms.is_some() => {
                        format!("\x1b[1;32m{:>4} ms\x1b[0m (HTTP)", r.real_delay_ms.unwrap())
                    }
                    Some(r) if r.rtt_ms.is_some() => {
                        format!("{:>4} ms (TLS/TCP)", r.rtt_ms.unwrap())
                    }
                    _ => "\x1b[1;31m timeout\x1b[0m        ".to_string(),
                };
                println!(
                    "{}  {flag} [{:<5}] {:<28} {}",
                    ping_str,
                    p.kind.tag(),
                    p.name,
                    p.server
                );
            }
            return Ok(());
        }
    }

    if !json_mode && tunnel::load_session().is_some() {
        eprintln!("note: a tunnel is active — numbers are measured through it. `vortex down` first for real ones.");
    }
    let measured = ping::measure_all(profiles);
    if json_mode {
        let json_rows: Vec<_> = measured
            .iter()
            .map(|(p, r)| {
                let rtt = match r {
                    ping::Ping::Ms(ms) => Some(*ms),
                    ping::Ping::Timeout => None,
                };
                serde_json::json!({
                    "id": p.id,
                    "name": p.name,
                    "kind": p.kind.tag(),
                    "server": p.server,
                    "is_available": rtt.is_some(),
                    "rtt_ms": rtt,
                    "real_delay_ms": serde_json::Value::Null,
                    "tcp_ms": rtt,
                    "tls_ms": serde_json::Value::Null,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&json_rows)?);
        return Ok(());
    }
    for (p, r) in measured {
        let flag = detect_country_flag(&p.name);
        println!(
            "{}  {flag} [{:<5}] {:<28} {}",
            fmt_ping(r),
            p.kind.tag(),
            p.name,
            p.server
        );
    }
    Ok(())
}

pub fn handle_recon(args: &[String]) -> Result<()> {
    let q = args.get(1).map(String::as_str).unwrap_or("");
    let p = find(q)?;
    println!("\x1b[1;36m⚡ VORTEX // EXECUTING DEEP NODE RECONNAISSANCE...\x1b[0m");
    println!("  Target: {} ({})\n", p.name, p.server);
    let rep = if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::RunRecon {
            profile_id: p.id.clone(),
        })? {
            IpcResponse::Recon(r) => r,
            IpcResponse::Error(e) => bail!("Recon failed: {e}"),
            _ => recon::probe_recon(&p)?,
        }
    } else {
        recon::probe_recon(&p)?
    };
    println!("\x1b[1;32m[+] ENDPOINT INTELLIGENCE\x1b[0m");
    println!("    Host / Target : {}:{}", rep.host, rep.port);
    println!("    Resolved IP   : {}", rep.resolved_ips.join(", "));
    if let Some(r) = rep.reverse_dns {
        println!("    Reverse DNS   : {r}");
    }
    if let Some(asn) = rep.asn {
        println!(
            "    ASN & Carrier : {} ({})",
            asn,
            rep.org.unwrap_or_default()
        );
    }
    if let Some(c) = rep.country {
        println!(
            "    Location      : {}, {}",
            rep.city.unwrap_or_default(),
            c
        );
    }
    if let Some(loc) = rep.loc {
        println!("    Coordinates   : {loc}");
    }
    println!("\n\x1b[1;32m[+] LATENCY & JITTER TELEMETRY\x1b[0m");
    println!("    Min Latency   : {} ms", rep.rtt_min);
    println!("    Avg Latency   : {} ms", rep.rtt_avg);
    println!("    Max Latency   : {} ms", rep.rtt_max);
    println!("    Jitter        : {} ms", rep.jitter);
    if let Some(v) = rep.tls_version {
        println!("\n\x1b[1;32m[+] CRYPTOGRAPHIC FINGERPRINT\x1b[0m");
        println!("    TLS Protocol  : {v}");
        if let Some(c) = rep.tls_cipher {
            println!("    Cipher Suite  : {c}");
        }
        if let Some(s) = rep.tls_cert_subject {
            println!("    Subject       : {s}");
        }
        if let Some(i) = rep.tls_cert_issuer {
            println!("    Issuer        : {i}");
        }
    }
    if let Some(ip) = rep.exit_ip {
        println!("\n\x1b[1;32m[+] ROUTE EXIT STATUS\x1b[0m");
        println!(
            "    Live Exit IP  : {} (Cloudflare Datacenter: {})",
            ip,
            rep.exit_colo.unwrap_or_default()
        );
    }
    Ok(())
}

fn run_leak_local() -> Result<vortex_core::model::LeakReport> {
    let sess = tunnel::load_session();
    let is_sec = sess.is_some();
    let srv = sess.as_ref().map(|s| s.server.as_str());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    Ok(rt.block_on(vortex_core::leak::run_leak_suite(is_sec, srv, None)))
}

pub fn handle_leaks(args: &[String]) -> Result<()> {
    let json_mode = args.iter().any(|a| a == "--json" || a == "-j");
    if !json_mode {
        println!("\x1b[1;36m🛡 VORTEX // EXECUTING LEAK INTEGRITY SUITE...\x1b[0m\n");
    }
    let rep = if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::RunLeakTest)? {
            IpcResponse::Leak(r) => r,
            IpcResponse::Error(e) => bail!("Leak check failed: {e}"),
            _ => run_leak_local()?,
        }
    } else {
        run_leak_local()?
    };

    let any_failed = rep.checks.iter().any(|c| !c.passed);

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&rep)?);
        if any_failed {
            bail!("leak check detected active leak(s)");
        }
        return Ok(());
    }

    println!(
        "  \x1b[1mStatus:\x1b[0m       {}",
        if rep.is_secure {
            "\x1b[1;32m[PASS] SECURE\x1b[0m"
        } else if !any_failed {
            "\x1b[1;33m[IDLE] BASELINE\x1b[0m"
        } else {
            "\x1b[1;31m[FAIL] LEAK DETECTED\x1b[0m"
        }
    );
    println!("  \x1b[1mOrigin IP:\x1b[0m    {}", rep.real_ip);
    println!("  \x1b[1mExit IP:\x1b[0m      {}", rep.exit_ip);
    println!(
        "  \x1b[1mResolvers:\x1b[0m    {}",
        rep.dns_resolvers.join(", ")
    );
    println!("\n\x1b[1;32m[+] PERIMETER AUDIT\x1b[0m");
    for chk in &rep.checks {
        let badge = if chk.passed {
            "\x1b[1;32m[PASS]\x1b[0m"
        } else {
            "\x1b[1;31m[FAIL]\x1b[0m"
        };
        println!("    {badge} {:<24} : {}", chk.name, chk.details);
    }
    println!("\n  \x1b[2mSummary: {}\x1b[0m\n", rep.details);
    if any_failed {
        bail!("leak audit failed: {}", rep.details);
    }
    Ok(())
}

pub fn handle_check() -> Result<()> {
    let rep = vortex_core::privilege::run_preflight_check();
    println!("\x1b[1;36m◈ VORTEX // PREFLIGHT PRIVILEGE & CAPABILITY AUDIT\x1b[0m");
    println!("──────────────────────────────────────────────────────────");
    println!(
        "  Root Privilege       : {}",
        if rep.is_root {
            "\x1b[1;32mYES (UID 0)\x1b[0m"
        } else {
            "\x1b[2mNO (Unprivileged user)\x1b[0m"
        }
    );
    println!(
        "  Process Capabilities : {}",
        if rep.has_process_caps {
            "\x1b[1;32mCAP_NET_ADMIN present in process\x1b[0m"
        } else {
            "\x1b[2mNo ambient CAP_NET_ADMIN\x1b[0m"
        }
    );
    println!(
        "  Linux TUN Device     : {} {}",
        if rep.tun_device_exists {
            "\x1b[1;32m/dev/net/tun present\x1b[0m"
        } else {
            "\x1b[1;31m/dev/net/tun MISSING\x1b[0m"
        },
        if rep.tun_accessible {
            "(read/write accessible)"
        } else {
            "(access restricted)"
        }
    );
    println!(
        "  Sing-Box Binary      : {}",
        rep.singbox_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "\x1b[1;31mNOT FOUND\x1b[0m".into())
    );
    println!(
        "  Managed Sing-Box     : {}",
        if rep.is_managed_binary {
            "\x1b[1;32mYES (~/.local/share/vortex/bin/sing-box)\x1b[0m"
        } else {
            "\x1b[2mNO (using system binary)\x1b[0m"
        }
    );
    println!(
        "  Sing-Box Caps        : {}",
        if rep.singbox_has_caps {
            "\x1b[1;32mVALID (cap_net_admin enabled)\x1b[0m"
        } else {
            "\x1b[1;33mNONE (missing cap_net_admin)\x1b[0m"
        }
    );
    println!(
        "  Xray-Core Binary     : {}",
        rep.xray_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "\x1b[1;33mNOT FOUND (`vortex xray install`)\x1b[0m".into())
    );
    println!(
        "  Xray-Core Caps       : {}",
        if rep.xray_has_caps {
            "\x1b[1;32mVALID (cap_net_admin,cap_net_raw enabled)\x1b[0m"
        } else if rep.xray_found {
            "\x1b[2mNONE (runs bridged via Sing-Box; standalone TUN needs caps)\x1b[0m"
        } else {
            "\x1b[2mN/A\x1b[0m"
        }
    );
    println!(
        "  Dual-Core Bridge     : {}",
        if rep.singbox_found && rep.xray_found {
            "\x1b[1;32mREADY (Sing-Box Master Router + Xray Bridge)\x1b[0m"
        } else {
            "\x1b[1;33mPARTIAL (single-core mode active)\x1b[0m"
        }
    );
    println!(
        "  Sudo Elevation       : {}",
        if rep.can_sudo_passwordless {
            "\x1b[1;32mPASSWORDLESS (sudo -n active)\x1b[0m"
        } else {
            "\x1b[2mPassword prompt required\x1b[0m"
        }
    );
    println!(
        "  Polkit Elevation     : {}",
        if rep.has_pkexec {
            "\x1b[1;32mAVAILABLE (pkexec found)\x1b[0m"
        } else {
            "\x1b[2mNOT FOUND\x1b[0m"
        }
    );
    println!(
        "  Privilege Strategy   : \x1b[1;35m{:?}\x1b[0m",
        rep.strategy
    );
    println!("──────────────────────────────────────────────────────────");
    println!(
        "  TUN Tunnel Readiness : {}",
        if rep.ready_for_tun {
            "\x1b[1;32m[PASS] OPERATIONAL FOR TUNNELING\x1b[0m"
        } else {
            "\x1b[1;31m[WARN] ELEVATION / CAPABILITIES NEEDED\x1b[0m"
        }
    );
    if let Some(rec) = rep.recommendation {
        println!("\n  \x1b[1mActionable Solution:\x1b[0m\n  👉 {rec}");
    }
    println!();
    if !rep.ready_for_tun {
        bail!("preflight check reported missing TUN readiness");
    }
    Ok(())
}

pub fn handle_doctor(args: &[String]) -> Result<()> {
    let json_mode = args.iter().any(|a| a == "--json" || a == "-j");
    let xray_rep = vortex_core::xray::run_xray_doctor();
    let singbox_path = vortex_core::privilege::resolve_singbox_binary();
    let singbox_ver = singbox_path
        .as_ref()
        .and_then(|p| vortex_core::privilege::get_singbox_version(p));
    let cached_rules: Vec<&str> = vortex_core::core_mgr::RULESET_FILES
        .iter()
        .filter_map(|(f, _)| vortex_core::core_mgr::cached_ruleset_path(f).map(|_| *f))
        .collect();
    let tun_ok = std::path::Path::new("/dev/net/tun").exists();
    let nft_ok = vortex_core::shield::is_nftables_active()
        || vortex_core::xray::which_in_path("nft").is_some();
    let iptables_ok = vortex_core::xray::which_in_path("iptables").is_some();
    let resolvers = vortex_core::leak::get_system_dns_resolvers();
    let preflight = vortex_core::privilege::run_preflight_check();
    let sock_path = vortex_core::ipc::active_socket_path();
    let sock_active = get_ipc().is_some();

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "singbox": { "path": singbox_path, "version": singbox_ver },
                "xray": { "path": xray_rep.binary_path, "version": xray_rep.binary_version, "healthy": xray_rep.is_healthy() },
                "cached_rulesets": cached_rules,
                "tun_device": tun_ok,
                "nftables": nft_ok,
                "iptables": iptables_ok,
                "resolvers": resolvers,
                "tun_ready": preflight.ready_for_tun,
                "daemon_online": sock_active,
                "daemon_socket": sock_path,
            }))?
        );
        return Ok(());
    }

    println!("\x1b[1;36m◈ VORTEX // SYSTEM & ENVIRONMENT DOCTOR\x1b[0m");
    println!("──────────────────────────────────────────────────────────");

    println!("  [CORES & ASSETS]");
    println!(
        "  • Sing-Box Binary    : {} {}",
        singbox_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(
                || "\x1b[1;31mNOT FOUND (`vortex core install sing-box`)\x1b[0m".into()
            ),
        singbox_ver
            .as_deref()
            .map(|v| format!("\x1b[1;32m({v})\x1b[0m"))
            .unwrap_or_default()
    );
    println!(
        "  • Xray-Core Binary   : {} {}",
        xray_rep
            .binary_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "\x1b[1;33mNOT FOUND (`vortex xray install`)\x1b[0m".into()),
        xray_rep
            .binary_version
            .as_deref()
            .map(|v| format!("\x1b[1;32m({v})\x1b[0m"))
            .unwrap_or_default()
    );
    println!(
        "  • Cached Rule-Sets   : {}",
        if cached_rules.is_empty() {
            "none (`vortex core rules-update`)".to_string()
        } else {
            cached_rules.join(", ")
        }
    );

    println!("\n  [NETWORK STACK & FIREWALL]");
    println!(
        "  • Linux TUN Device   : {}",
        if tun_ok {
            "\x1b[1;32mAVAILABLE (/dev/net/tun)\x1b[0m"
        } else {
            "\x1b[1;31mMISSING (run `sudo modprobe tun`)\x1b[0m"
        }
    );
    println!(
        "  • NFTables Firewall  : {}",
        if nft_ok {
            "\x1b[1;32mREADY (table inet vortex supported)\x1b[0m"
        } else {
            "\x1b[1;33mNFT not found (iptables fallback active)\x1b[0m"
        }
    );
    println!(
        "  • Legacy IPtables    : {}",
        if iptables_ok {
            "\x1b[1;32mAVAILABLE\x1b[0m"
        } else {
            "\x1b[2mNOT FOUND\x1b[0m"
        }
    );

    println!("\n  [DNS RESOLUTION & PRIVILEGES]");
    println!("  • System Resolvers   : {}", resolvers.join(", "));
    println!(
        "  • Tunnel Readiness   : {}",
        if preflight.ready_for_tun {
            "\x1b[1;32m[PASS] OPERATIONAL FOR WHOLE-SYSTEM TUNNEL\x1b[0m"
        } else {
            "\x1b[1;33m[WARN] CAPABILITIES OR ROOT NEEDED (run `vortex setup`)\x1b[0m"
        }
    );

    println!(
        "  • Vortex Daemon IPC  : {}",
        if sock_active {
            format!("\x1b[1;32mONLINE ({})\x1b[0m", sock_path.display())
        } else {
            format!("\x1b[2mOFFLINE ({})\x1b[0m", sock_path.display())
        }
    );

    println!("──────────────────────────────────────────────────────────\n");
    Ok(())
}

pub fn handle_core(args: &[String]) -> Result<()> {
    let sub = args.get(1).map(String::as_str).unwrap_or("status");
    let target = args.get(2).cloned().unwrap_or_else(|| "all".to_string());
    match sub {
        "status" | "version" | "info" => {
            if let Some(client) = get_ipc() {
                if let Ok(IpcResponse::CoreInfo {
                    singbox_version,
                    singbox_path,
                    singbox_managed,
                    xray_version,
                    xray_path,
                    xray_managed,
                    cached_rules,
                }) = client.request_sync(&IpcRequest::CoreVersion)
                {
                    println!("\x1b[1;36m◈ VORTEX // MANAGED CORE STATUS\x1b[0m");
                    println!(
                        "  sing-box : {} ({}, managed={})",
                        singbox_version.unwrap_or_else(|| "missing".into()),
                        singbox_path.unwrap_or_else(|| "none".into()),
                        singbox_managed
                    );
                    println!(
                        "  xray     : {} ({}, managed={})",
                        xray_version.unwrap_or_else(|| "missing".into()),
                        xray_path.unwrap_or_else(|| "none".into()),
                        xray_managed
                    );
                    println!(
                        "  rules    : {}",
                        if cached_rules.is_empty() {
                            "none".into()
                        } else {
                            cached_rules.join(", ")
                        }
                    );
                    return Ok(());
                }
            }
            handle_doctor(&[])
        }
        "install" => {
            let t = args.get(2).cloned().unwrap_or_else(|| "sing-box".into());
            if let Some(client) = get_ipc() {
                if let Ok(IpcResponse::CoreAction { ok, message, .. }) =
                    client.request_sync(&IpcRequest::CoreInstall { target: t.clone() })
                {
                    if ok {
                        println!("\x1b[1;32m✔ {message}\x1b[0m");
                        return Ok(());
                    }
                    bail!("{message}");
                }
            }
            match t.as_str() {
                "xray" => {
                    let v = vortex_core::xray::install_xray(None)?;
                    println!("\x1b[1;32m✔ Installed xray {v}\x1b[0m");
                }
                _ => {
                    let v = vortex_core::core_mgr::install_singbox(None)?;
                    println!("\x1b[1;32m✔ Installed static sing-box {v}\x1b[0m");
                }
            }
            Ok(())
        }
        "update" => {
            if let Some(client) = get_ipc() {
                if let Ok(IpcResponse::CoreAction { ok, message, .. }) =
                    client.request_sync(&IpcRequest::CoreUpdate {
                        target: target.clone(),
                    })
                {
                    if ok {
                        println!("\x1b[1;32m✔ {message}\x1b[0m");
                        return Ok(());
                    }
                    bail!("{message}");
                }
            }
            if target == "xray" || target == "all" {
                let v = vortex_core::xray::install_xray(None)?;
                let _ = vortex_core::xray::refresh_geo_databases();
                println!("\x1b[1;32m✔ xray {v} + geo databases updated\x1b[0m");
            }
            if target == "sing-box" || target == "singbox" || target == "all" {
                let v = vortex_core::core_mgr::install_singbox(None)?;
                let rules = vortex_core::core_mgr::refresh_rulesets().unwrap_or_default();
                println!(
                    "\x1b[1;32m✔ sing-box {v} updated (rules: {})\x1b[0m",
                    rules.join(", ")
                );
            }
            Ok(())
        }
        "rollback" => {
            let t = args.get(2).cloned().unwrap_or_else(|| "sing-box".into());
            if let Some(client) = get_ipc() {
                if let Ok(IpcResponse::CoreAction { ok, message, .. }) =
                    client.request_sync(&IpcRequest::CoreRollback { target: t.clone() })
                {
                    if ok {
                        println!("\x1b[1;32m✔ {message}\x1b[0m");
                        return Ok(());
                    }
                    bail!("{message}");
                }
            }
            match t.as_str() {
                "xray" => {
                    let v = vortex_core::xray::rollback_xray()?;
                    println!("\x1b[1;32m✔ Rolled back xray to {v}\x1b[0m");
                }
                _ => {
                    let v = vortex_core::core_mgr::rollback_singbox()?;
                    println!("\x1b[1;32m✔ Rolled back sing-box to {v}\x1b[0m");
                }
            }
            Ok(())
        }
        "rules-update" | "rules" => {
            if let Some(client) = get_ipc() {
                if let Ok(IpcResponse::CoreAction { ok, message, .. }) =
                    client.request_sync(&IpcRequest::CoreRulesUpdate)
                {
                    if ok {
                        println!("\x1b[1;32m✔ {message}\x1b[0m");
                        return Ok(());
                    }
                    bail!("{message}");
                }
            }
            let files = vortex_core::core_mgr::refresh_rulesets()?;
            println!(
                "\x1b[1;32m✔ Updated .srs rules: {}\x1b[0m",
                files.join(", ")
            );
            Ok(())
        }
        other => bail!(
            "unknown core command '{other}' — try status, install, update, rollback, rules-update"
        ),
    }
}

pub fn handle_failover(args: &[String]) -> Result<()> {
    use vortex_core::probe::SelectionMode;
    let client = get_ipc().ok_or_else(|| {
        anyhow::anyhow!(
            "vortexd must be running (`systemctl --user start vortexd`) to manage daemon failover"
        )
    })?;
    let sub = args.get(1).map(String::as_str).unwrap_or("status");
    if sub == "status" || sub == "get" {
        match client.request_sync(&IpcRequest::GetSelectionMode)? {
            IpcResponse::SelectionMode(m) => {
                println!("failover mode: {m:?}");
                return Ok(());
            }
            IpcResponse::Error(e) => bail!("{e}"),
            _ => bail!("unexpected daemon response"),
        }
    }
    let next = match sub.to_ascii_lowercase().as_str() {
        "manual" | "off" => SelectionMode::Manual,
        "auto" | "auto_best" | "best" => SelectionMode::AutoBest,
        "fallback" => SelectionMode::FallbackGroup,
        "lb" | "load_balance" | "loadbalance" => SelectionMode::LoadBalanceGroup,
        other => {
            bail!("unknown failover mode '{other}' — choices: manual, auto, fallback, load_balance")
        }
    };
    match client.request_sync(&IpcRequest::SetSelectionMode { mode: next })? {
        IpcResponse::SelectionMode(m) => {
            println!("\x1b[1;32m✔ Daemon failover policy set to {m:?}\x1b[0m");
            Ok(())
        }
        IpcResponse::Error(e) => bail!("{e}"),
        _ => bail!("unexpected daemon response"),
    }
}

pub fn handle_logs(args: &[String]) -> Result<()> {
    let follow = args.iter().any(|a| a == "-f" || a == "--follow");
    let json_mode = args.iter().any(|a| a == "--json" || a == "-j");
    let lines_n = args
        .iter()
        .position(|a| a == "-n" || a == "--lines")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(60);

    let initial = if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::GetLogs { lines: lines_n }) {
            Ok(IpcResponse::Logs(l)) => l,
            _ => tunnel::tail_log(lines_n),
        }
    } else {
        tunnel::tail_log(lines_n)
    };
    for line in &initial {
        if json_mode {
            println!("{}", serde_json::json!({"line": line}));
        } else {
            println!("{line}");
        }
    }
    if !follow {
        return Ok(());
    }

    if let Some(client) = get_ipc() {
        let mut stream = std::os::unix::net::UnixStream::connect(&client.sock_path)?;
        vortex_core::ipc::write_frame_sync(&mut stream, &IpcRequest::SubscribeEvents)?;
        while let Ok(ev) =
            vortex_core::ipc::read_frame_sync::<_, vortex_core::ipc::DaemonEvent>(&mut stream)
        {
            if let vortex_core::ipc::DaemonEvent::LogLine(line) = ev {
                if json_mode {
                    println!("{}", serde_json::json!({"line": line}));
                } else {
                    println!("{line}");
                }
            }
        }
    } else {
        use std::io::{BufRead, BufReader, Seek, SeekFrom};
        let path = tunnel::run_path("core.log");
        let mut offset = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        loop {
            std::thread::sleep(std::time::Duration::from_millis(250));
            if let Ok(meta) = std::fs::metadata(&path) {
                if meta.len() < offset {
                    offset = 0;
                }
                if meta.len() > offset {
                    if let Ok(mut f) = std::fs::File::open(&path) {
                        if f.seek(SeekFrom::Start(offset)).is_ok() {
                            let mut reader = BufReader::new(f);
                            let mut buf = String::new();
                            while let Ok(n) = reader.read_line(&mut buf) {
                                if n == 0 {
                                    break;
                                }
                                offset += n as u64;
                                let trimmed = buf.trim_end();
                                if json_mode {
                                    println!("{}", serde_json::json!({"line": trimmed}));
                                } else {
                                    println!("{trimmed}");
                                }
                                buf.clear();
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn handle_watch() -> Result<()> {
    let client = get_ipc()
        .ok_or_else(|| anyhow::anyhow!("vortexd must be running to watch daemon events"))?;
    let mut stream = std::os::unix::net::UnixStream::connect(&client.sock_path)?;
    vortex_core::ipc::write_frame_sync(&mut stream, &IpcRequest::SubscribeEvents)?;
    // Send banner to stderr so stdout stays pure JSONL for `jq` and log pipelines!
    eprintln!(
        "\x1b[1;36m◈ VORTEX WATCH // Subscribed to live daemon events (Ctrl-C to exit)\x1b[0m"
    );
    while let Ok(ev) =
        vortex_core::ipc::read_frame_sync::<_, vortex_core::ipc::DaemonEvent>(&mut stream)
    {
        println!("{}", serde_json::to_string(&ev)?);
    }
    Ok(())
}

pub fn handle_setup(_args: &[String]) -> Result<()> {
    println!("\x1b[1;36m◈ VORTEX // MANAGED CORE CAPABILITY & DNS SETUP\x1b[0m");
    println!("  Assigning network capabilities and systemd-resolved TUN DNS policy...\n");

    let paths = vortex_core::privilege::setup_managed_caps()?;
    for path in &paths {
        let label = if path.extension().and_then(|e| e.to_str()) == Some("rules") {
            "Polkit systemd-resolved DNS rule installed"
        } else {
            "Binary endowed with capabilities"
        };
        println!(
            "\x1b[1;32m✔ SUCCESS // {label}:\x1b[0m\n  {}",
            path.display()
        );
    }
    println!("\n  Cap spec: cap_net_admin,cap_net_bind_service,cap_net_raw+ep");
    println!("  Future whole-system TUN connections and DNS routing will run without root or sudo prompts!");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_since_secs() {
        assert_eq!(parse_since_secs("7d").unwrap(), 7 * 86400);
        assert_eq!(parse_since_secs("24h").unwrap(), 24 * 3600);
        assert_eq!(parse_since_secs("30m").unwrap(), 1800);
        assert_eq!(parse_since_secs("120").unwrap(), 120);
        assert!(parse_since_secs("bad").is_err());
    }
}
