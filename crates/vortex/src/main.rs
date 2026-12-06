use anyhow::{bail, Result};
use vortex_core::{storage, store};

mod cli;
mod keymap;
mod ui;

use cli::*;

const HELP: &str = "\
vortex — lightweight Xray-core & sing-box VPN / proxy manager for Linux

  vortex                         open the interactive TUI
  vortex status [--json|--waybar] inspect active tunnel, mode & kill-switch status
  vortex mode [tunnel|proxy|toggle] inspect or set operational mode (VPN vs SOCKS5/HTTP)
  vortex add <x>                 import share link, sub URL, QR image, Clash YAML, or Xray/sing-box JSON
  vortex list [--json]           list profiles (redacted in JSON output)
  vortex up|connect [n|name]     connect (number from `list`, or part of name; no arg = last used)
  vortex down                    disconnect active tunnel
  vortex toggle                  toggle connection (disconnect if up, connect best/last if down)
  vortex best                    test every server, connect to the fastest
  vortex ping [--json]           test latency of every profile
  vortex exec [--node X] -- CMD  run command via isolated node SOCKS5/HTTP proxy (per-app)
  vortex pick [query]            interactive fuzzy node picker (rofi / fuzzel / zenity / menu)
  vortex qr [n|name]             render compact terminal QR code for mobile scanning
  vortex conf [n|name]           show full config text (--copy to clipboard, --export to file)
  vortex proxy [env|unset|test]  manage local SOCKS5/HTTP proxy bridge (:1080) (--fish supported)
  vortex shield [on|off|toggle]  stealth kill switch & anti-leak shield (alias: killswitch)
  vortex failover [mode]         configure daemon failover (manual|auto|fallback|load_balance)
  vortex leaks [--json]          comprehensive leak audit (IP, DNS, IPv6, WebRTC/STUN)
  vortex recon [n|name]          deep node reconnaissance (ASN, GeoIP, TLS cert, jitter)
  vortex speed [--json]          measure live download, upload & loaded latency
  vortex flows [--kill ID|--json] live socket & traffic sniffer (active connections)
  vortex logs [-f] [-n N]        stream or tail tunnel core logs (--json supported)
  vortex watch                   stream real-time daemon events as JSONL
  vortex route                   split tunneling (list|explain|bypass|block|app|rm|preset|clear)
  vortex history [--json|--csv]  inspect or export cumulative traffic accounting (--since 24h|7d)
  vortex sub list|add|update|rm  manage tracked subscriptions & quota tracking
  vortex update                  sync all subscriptions
  vortex rename <n|name> <new>   rename a profile
  vortex rm <n|name>             delete a profile
  vortex core [cmd]              manage cores & rule-sets (status|install|update|rollback|rules-update)
  vortex xray [cmd]              manage Xray-core backend (install|update|version|doctor|rollback|test)
  vortex check                   preflight audit of root, capabilities, and TUN device
  vortex doctor [--json]         system & runtime environment health check
  vortex setup                   grant network capabilities to Vortex managed binaries
  vortex completion <shell>      generate shell autocompletions (bash, zsh, fish)

cores:     sing-box (primary TUN/proxy router) + Xray-core (v2ray / REALITY / XHTTP / XDrive bridge)
protocols: VLESS · VMess · Trojan · Shadowsocks · Hysteria2 · TUIC · AnyTLS
           Clash/Mihomo YAML · Raw Xray & sing-box JSON · Base64 Subscriptions
";

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(
        args.first().map(String::as_str),
        Some("-h" | "--help" | "help")
    ) {
        print!("{HELP}");
        return Ok(());
    }
    if matches!(
        args.first().map(String::as_str),
        Some("-V" | "-v" | "--version" | "version")
    ) {
        println!("vortex {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    match args.first().map(String::as_str) {
        Some("doctor") => return handle_doctor(&args),
        Some("check") | Some("--check") => return handle_check(),
        Some("setup") => return handle_setup(&args),
        Some("proxy") => return handle_proxy(&args),
        Some("mode") => return handle_mode(&args),
        Some("speed") | Some("benchmark") => return handle_speed(&args),
        Some("flows") | Some("net") | Some("connections") => return handle_flows(&args),
        Some("logs") | Some("log") => return handle_logs(&args),
        Some("watch") => return handle_watch(),
        Some("failover") => return handle_failover(&args),
        Some("core") => return handle_core(&args),
        Some("exec") => return handle_exec(&args),
        Some("status") => return handle_status(&args),
        Some("toggle") => return handle_toggle(),
        Some("down") | Some("disconnect") => return handle_down(),
        Some("pick") => return handle_pick(&args),
        Some("shield") | Some("killswitch") | Some("kill-switch") => return handle_shield(&args),
        Some("history") | Some("hist") => return handle_history(&args),
        Some("completion") => return handle_completion(&args),
        Some("list") | Some("ls") => return handle_list(&args),
        Some("ping") | Some("test") => return handle_ping(&args),
        Some("qr") => return handle_qr(&args),
        Some("conf") | Some("config") | Some("export") => return handle_conf(&args),
        Some("recon") | Some("inspect") => return handle_recon(&args),
        Some("leaks") | Some("leak") => return handle_leaks(&args),
        Some("route") | Some("routing") | Some("routes") => return handle_route(&args),
        Some("sub") | Some("subs") => return handle_sub(&args),
        Some("add") | Some("import") => return handle_add(&args),
        Some("rm") | Some("remove") => return handle_rm(&args),
        Some("rename") => return handle_rename(&args),
        Some("update") | Some("sync") => return handle_update(),
        Some("xray") => return handle_xray(&args),
        Some("best") => return handle_best(),
        Some("up") | Some("connect") => {
            if matches!(args.get(1).map(String::as_str), Some("-h" | "--help")) {
                println!("usage: vortex up [number|name]");
                return Ok(());
            }
            let p = find(&args[1..].join(" "))?;
            return connect_profile(&p);
        }
        _ => {}
    }

    match args.first().map(String::as_str) {
        None => {
            if unsafe { libc::geteuid() } != 0
                && !storage::get_mode_preference().is_proxy()
                && cli::get_ipc().is_none()
            {
                let preflight = vortex_core::privilege::run_preflight_check();
                let caps_ok = preflight.singbox_has_caps
                    || (!preflight.singbox_found && preflight.xray_has_caps);
                if !caps_ok {
                    return reexec_sudo(&args, false);
                }
            }
            store::ensure_dirs()?;
            ui::run()
        }
        Some(x) => bail!("unknown command '{x}' — try `vortex --help`"),
    }
}
