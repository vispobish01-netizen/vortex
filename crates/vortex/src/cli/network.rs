use anyhow::{Result, bail};
use std::process::Command;
use vortex_core::ipc::{IpcRequest, IpcResponse};
use vortex_core::model::OperationalMode;
use vortex_core::{benchmark, ping, recon, storage, tunnel};

use super::get_ipc;
use super::notify::send_notification;
use super::profiles::{find, load_profiles};
use super::status::{detect_country_flag, fmt_ping, trunc_str};

pub(crate) fn parse_since_secs(raw: &str) -> Result<u64> {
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
    let sub = args.get(1).map_or("status", String::as_str);
    match sub {
        "env" => {
            let is_fish = args.iter().any(|a| a == "--fish")
                || std::env::var("SHELL").is_ok_and(|s| s.ends_with("/fish") || s == "fish");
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
                || std::env::var("SHELL").is_ok_and(|s| s.ends_with("/fish") || s == "fish");
            if is_fish {
                println!(
                    "set -e http_proxy https_proxy ftp_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY"
                );
            } else {
                println!(
                    "unset http_proxy https_proxy ftp_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY"
                );
            }
        }
        "test" => {
            let mut req =
                vortex_core::http::HttpRequest::get("https://cloudflare.com/cdn-cgi/trace");
            req.timeout = std::time::Duration::from_secs(5);
            req.proxy = Some("socks5h://127.0.0.1:1080");
            req.follow_redirects = false;
            req.https_only = true;
            let out = req.send();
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
            println!("\x1b[1;36m0xPROXY // LOCAL PROXY BRIDGE & TOOL INGRESS\x1b[0m");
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
        "add" => {
            let mut scheme = "socks5".to_string();
            let mut user: Option<String> = None;
            let mut pass: Option<String> = None;
            let mut name: Option<String> = None;
            let mut positional: Vec<String> = Vec::new();
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--type" | "-t" | "--scheme" => {
                        let v = args.get(i + 1).ok_or_else(|| {
                            anyhow::anyhow!("--type requires socks5, socks4, http, or https")
                        })?;
                        scheme = v.clone();
                        i += 2;
                    }
                    "--user" | "-u" => {
                        let v = args
                            .get(i + 1)
                            .ok_or_else(|| anyhow::anyhow!("--user requires a value"))?;
                        user = Some(v.clone());
                        i += 2;
                    }
                    "--pass" | "-p" => {
                        let v = args
                            .get(i + 1)
                            .ok_or_else(|| anyhow::anyhow!("--pass requires a value"))?;
                        pass = Some(v.clone());
                        i += 2;
                    }
                    "--name" | "-n" => {
                        let v = args
                            .get(i + 1)
                            .ok_or_else(|| anyhow::anyhow!("--name requires a value"))?;
                        name = Some(v.clone());
                        i += 2;
                    }
                    other => {
                        positional.push(other.to_string());
                        i += 1;
                    }
                }
            }

            let (host, port) = match positional.as_slice() {
                [addr] => {
                    let (h, p_opt) = vortex_core::model::parse_host_port(addr);
                    let p = p_opt.ok_or_else(|| {
                        anyhow::anyhow!(
                            "usage: vortex proxy add <host:port | host port> [--type socks5|socks4|http|https] [--user U] [--pass P] [--name NAME]"
                        )
                    })?;
                    (h, p)
                }
                [h, p_s] => {
                    let p = p_s.parse::<u16>().map_err(|_| {
                        anyhow::anyhow!("invalid port '{p_s}' (expected 1..=65535)")
                    })?;
                    (h.clone(), p)
                }
                _ => bail!(
                    "usage: vortex proxy add <host:port | host port> [--type socks5|socks4|http|https] [--user U] [--pass P] [--name NAME]"
                ),
            };

            let uri = vortex_core::parser::build_proxy_uri(
                &scheme,
                &host,
                port,
                user.as_deref(),
                pass.as_deref(),
                name.as_deref(),
            )?;
            if let Some(client) = get_ipc() {
                match client.request_sync(&IpcRequest::AddProfile { raw: uri.clone() })? {
                    IpcResponse::ProfileAdded { count } => {
                        if count == 0 {
                            println!("proxy {host}:{port} already exists");
                        } else {
                            println!(
                                "\x1b[1;32m✔ Added {} proxy '{host}:{port}'\x1b[0m",
                                scheme.to_ascii_uppercase()
                            );
                        }
                        return Ok(());
                    }
                    IpcResponse::Error(e) => bail!("Add proxy error: {e}"),
                    _ => {}
                }
            }
            storage::ensure_dirs()?;
            let n = storage::import_str(&uri)?;
            if n == 0 {
                println!("proxy {host}:{port} already exists");
            } else {
                println!(
                    "\x1b[1;32m✔ Added {} proxy '{host}:{port}'\x1b[0m",
                    scheme.to_ascii_uppercase()
                );
            }
        }
        other => {
            bail!("unknown proxy command '{other}' — choices: status, add, env, set, unset, test")
        }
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
            if sess_is_proxy != mode.is_proxy()
                && let Ok(p) = vortex_core::storage::load_by_id(&sess.id)
                && let Err(e) = tunnel::connect(&p)
            {
                let _ = storage::set_mode_preference(prev);
                let _ = tunnel::connect(&p);
                bail!("Failed to switch active session to {}: {e}", mode.as_str());
            }
        }
    }
    match mode {
        OperationalMode::Tunnel => {
            println!("\x1b[1;32m✔ Switched to TUNNEL MODE\x1b[0m (Whole-system VPN via vx0)");
            println!("  All system traffic routed through the encrypted virtual tunnel.");
        }
        OperationalMode::Proxy => {
            println!(
                "\x1b[1;33m✔ Switched to PROXY MODE\x1b[0m (Local unprivileged SOCKS5/HTTP on 127.0.0.1:1080)"
            );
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
        None | Some("status" | "get") => {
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
                    println!("\x1b[1;36m0xMODE // TUNNEL MODE (FULL VPN)\x1b[0m");
                    println!("  Interface   : \x1b[1;32mvx0\x1b[0m (virtual TUN device)");
                    println!(
                        "  Scope       : Whole-system network routing & anti-leak kill-switch"
                    );
                    println!(
                        "  Permissions : Requires CAP_NET_ADMIN / root (managed via vortexd or sudo)"
                    );
                    println!("  Proxy Bridge: SOCKS5 & HTTP also available on 127.0.0.1:1080");
                }
                OperationalMode::Proxy => {
                    println!("\x1b[1;33m0xMODE // PROXY MODE (LOCAL SOCKS5/HTTP)\x1b[0m");
                    println!(
                        "  Interface   : \x1b[1;32m127.0.0.1:1080\x1b[0m (SOCKS5 & HTTP inbound)"
                    );
                    println!(
                        "  Scope       : Local user applications, browser, curl, git, telegram"
                    );
                    println!(
                        "  Permissions : \x1b[1;32m100% UNPRIVILEGED\x1b[0m (no root, no sudo, no TUN device)"
                    );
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
        Some("tunnel" | "tun" | "vpn") => {
            set_mode_internal(OperationalMode::Tunnel)?;
        }
        Some("proxy" | "socks" | "http") => {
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
            Some(s) => println!(
                "\x1b[1;36mRUNNING LIVE THROUGHPUT BENCHMARK (TUNNEL: {})\x1b[0m...",
                s.name
            ),
            None => println!(
                "\x1b[1;33mRUNNING DIRECT THROUGHPUT BENCHMARK (NO TUNNEL ENGAGED)\x1b[0m..."
            ),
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
        "\x1b[1;36m0xNET // ACTIVE FLOWS & SOCKET MATRIX ({} ESTABLISHED)\x1b[0m",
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
        let target = if f.host.is_empty() {
            f.destination.clone()
        } else {
            format!("{} ({})", f.destination, f.host)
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
        let fmt = if csv_mode {
            vortex_core::ipc::HistoryFormat::Csv
        } else {
            vortex_core::ipc::HistoryFormat::Json
        };
        if let Some(client) = get_ipc()
            && let Ok(IpcResponse::Export(out)) = client.request_sync(&IpcRequest::ExportHistory {
                format: fmt,
                since_secs,
            })
        {
            print!("{out}");
            if !out.ends_with('\n') {
                println!();
            }
            return Ok(());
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
            Ok(IpcResponse::History(h)) => *h,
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
    println!("\x1b[1;36m0xHIST // PERSISTENT TRAFFIC & USAGE ACCOUNTING\x1b[0m");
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
    println!(
        "\n\x1b[2mRun `vortex history --json` or `vortex history --csv --since 7d` to export.\x1b[0m"
    );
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

    if let Some(client) = get_ipc()
        && let Ok(IpcResponse::Probe(results)) =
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
                        "is_available": pr.is_some_and(|r| r.is_available),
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
                Some(r) if let Some(ms) = r.real_delay_ms => {
                    format!("\x1b[1;32m{ms:>4} ms\x1b[0m (HTTP)")
                }
                Some(r) if let Some(ms) = r.rtt_ms => {
                    format!("{ms:>4} ms (TLS/TCP)")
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

    if !json_mode && tunnel::load_session().is_some() {
        eprintln!(
            "note: a tunnel is active — numbers are measured through it. `vortex down` first for real ones."
        );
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
    let q = args.get(1).map_or("", String::as_str);
    let p = find(q)?;
    println!("\x1b[1;36mEXECUTING DEEP NODE RECONNAISSANCE...\x1b[0m");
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
