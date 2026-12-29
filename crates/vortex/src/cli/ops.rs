use anyhow::{Result, bail};
use vortex_core::ipc::{IpcRequest, IpcResponse};
use vortex_core::tunnel;

use super::get_ipc;

pub fn handle_check() -> Result<()> {
    let rep = vortex_core::privilege::run_preflight_check();
    println!("\x1b[1;36mVORTEX // PREFLIGHT PRIVILEGE & CAPABILITY AUDIT\x1b[0m");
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
        rep.singbox_path.as_ref().map_or_else(
            || "\x1b[1;31mNOT FOUND\x1b[0m".into(),
            |p| p.display().to_string()
        )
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
        rep.xray_path.as_ref().map_or_else(
            || "\x1b[1;33mNOT FOUND (`vortex xray install`)\x1b[0m".into(),
            |p| p.display().to_string()
        )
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

    println!("\x1b[1;36mVORTEX // SYSTEM & ENVIRONMENT DOCTOR\x1b[0m");
    println!("──────────────────────────────────────────────────────────");

    println!("  [CORES & ASSETS]");
    println!(
        "  • Sing-Box Binary    : {} {}",
        singbox_path.as_ref().map_or_else(
            || "\x1b[1;31mNOT FOUND (`vortex core install sing-box`)\x1b[0m".into(),
            |p| p.display().to_string()
        ),
        singbox_ver
            .as_deref()
            .map(|v| format!("\x1b[1;32m({v})\x1b[0m"))
            .unwrap_or_default()
    );
    println!(
        "  • Xray-Core Binary   : {} {}",
        xray_rep.binary_path.as_ref().map_or_else(
            || "\x1b[1;33mNOT FOUND (`vortex xray install`)\x1b[0m".into(),
            |p| p.display().to_string()
        ),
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

fn parse_core_target(s: &str) -> vortex_core::ipc::CoreTarget {
    match s.trim().to_ascii_lowercase().as_str() {
        "xray" => vortex_core::ipc::CoreTarget::Xray,
        "all" => vortex_core::ipc::CoreTarget::All,
        _ => vortex_core::ipc::CoreTarget::SingBox,
    }
}

pub fn handle_core(args: &[String]) -> Result<()> {
    let sub = args.get(1).map_or("status", String::as_str);
    let target = args.get(2).cloned().unwrap_or_else(|| "all".to_string());
    match sub {
        "status" | "version" | "info" => {
            if let Some(client) = get_ipc()
                && let Ok(IpcResponse::CoreInfo {
                    singbox_version,
                    singbox_path,
                    singbox_managed,
                    xray_version,
                    xray_path,
                    xray_managed,
                    cached_rules,
                }) = client.request_sync(&IpcRequest::CoreVersion)
            {
                println!("\x1b[1;36mVORTEX // MANAGED CORE STATUS\x1b[0m");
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
            handle_doctor(&[])
        }
        "install" => {
            let t = args.get(2).cloned().unwrap_or_else(|| "sing-box".into());
            let ct = parse_core_target(&t);
            if let Some(client) = get_ipc()
                && let Ok(IpcResponse::CoreAction { ok, message, .. }) =
                    client.request_sync(&IpcRequest::CoreInstall { target: ct })
            {
                if ok {
                    println!("\x1b[1;32m{message}\x1b[0m");
                    return Ok(());
                }
                bail!("{message}");
            }
            if t.as_str() == "xray" {
                let v = vortex_core::xray::install_xray(None)?;
                println!("\x1b[1;32m✔ Installed xray {v}\x1b[0m");
            } else {
                let v = vortex_core::core_mgr::install_singbox(None)?;
                println!("\x1b[1;32m✔ Installed static sing-box {v}\x1b[0m");
            }
            Ok(())
        }
        "update" => {
            let ct = parse_core_target(&target);
            if let Some(client) = get_ipc()
                && let Ok(IpcResponse::CoreAction { ok, message, .. }) =
                    client.request_sync(&IpcRequest::CoreUpdate { target: ct })
            {
                if ok {
                    println!("\x1b[1;32m{message}\x1b[0m");
                    return Ok(());
                }
                bail!("{message}");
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
            let ct = parse_core_target(&t);
            if let Some(client) = get_ipc()
                && let Ok(IpcResponse::CoreAction { ok, message, .. }) =
                    client.request_sync(&IpcRequest::CoreRollback { target: ct })
            {
                if ok {
                    println!("\x1b[1;32m{message}\x1b[0m");
                    return Ok(());
                }
                bail!("{message}");
            }
            if t.as_str() == "xray" {
                let v = vortex_core::xray::rollback_xray()?;
                println!("\x1b[1;32m✔ Rolled back xray to {v}\x1b[0m");
            } else {
                let v = vortex_core::core_mgr::rollback_singbox()?;
                println!("\x1b[1;32m✔ Rolled back sing-box to {v}\x1b[0m");
            }
            Ok(())
        }
        "rules-update" | "rules" => {
            if let Some(client) = get_ipc()
                && let Ok(IpcResponse::CoreAction { ok, message, .. }) =
                    client.request_sync(&IpcRequest::CoreRulesUpdate)
            {
                if ok {
                    println!("\x1b[1;32m✔ {message}\x1b[0m");
                    return Ok(());
                }
                bail!("{message}");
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
    let sub = args.get(1).map_or("status", String::as_str);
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
        let mut offset = std::fs::metadata(&path).map_or(0, |m| m.len());
        loop {
            std::thread::sleep(std::time::Duration::from_millis(250));
            if let Ok(meta) = std::fs::metadata(&path) {
                if meta.len() < offset {
                    offset = 0;
                }
                if meta.len() > offset
                    && let Ok(mut f) = std::fs::File::open(&path)
                    && f.seek(SeekFrom::Start(offset)).is_ok()
                {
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
    Ok(())
}

pub fn handle_watch() -> Result<()> {
    let client = get_ipc()
        .ok_or_else(|| anyhow::anyhow!("vortexd must be running to watch daemon events"))?;
    let mut stream = std::os::unix::net::UnixStream::connect(&client.sock_path)?;
    vortex_core::ipc::write_frame_sync(&mut stream, &IpcRequest::SubscribeEvents)?;
    // Send banner to stderr so stdout stays pure JSONL for `jq` and log pipelines!
    eprintln!("\x1b[1;36mVORTEX WATCH // Subscribed to live daemon events (Ctrl-C to exit)\x1b[0m");
    while let Ok(ev) =
        vortex_core::ipc::read_frame_sync::<_, vortex_core::ipc::DaemonEvent>(&mut stream)
    {
        println!("{}", serde_json::to_string(&ev)?);
    }
    Ok(())
}

pub fn handle_setup(_args: &[String]) -> Result<()> {
    println!("\x1b[1;36mVORTEX // MANAGED CORE CAPABILITY & DNS SETUP\x1b[0m");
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
    println!(
        "  Future whole-system TUN connections and DNS routing will run without root or sudo prompts!"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::cli::network::parse_since_secs;

    #[test]
    fn test_parse_since_secs() {
        assert_eq!(parse_since_secs("7d").unwrap(), 7 * 86400);
        assert_eq!(parse_since_secs("24h").unwrap(), 24 * 3600);
        assert_eq!(parse_since_secs("30m").unwrap(), 1800);
        assert_eq!(parse_since_secs("120").unwrap(), 120);
        assert!(parse_since_secs("bad").is_err());
    }
}
