use anyhow::{Result, bail};
use vortex_core::ipc::{IpcRequest, IpcResponse};
use vortex_core::{shield, tunnel};

use super::connect::reexec_sudo;
use super::get_ipc;
use super::notify::send_notification;

fn announce_shield_state(armed: bool) {
    println!(
        "shield: {}",
        if armed {
            "\x1b[1;32m[ARMED]\x1b[0m stealth kill-switch active"
        } else {
            "\x1b[1;33m[OFF]\x1b[0m stealth kill-switch disarmed"
        }
    );
    send_notification(
        "Vortex Shield",
        if armed {
            "Kill-switch armed"
        } else {
            "Kill-switch disarmed"
        },
        Some(if armed {
            "security-high"
        } else {
            "security-medium"
        }),
    );
}

fn apply_shield_action(args: &[String], enable: Option<bool>) -> Result<()> {
    if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::ToggleShield { enable })? {
            IpcResponse::Status(st) => {
                announce_shield_state(st.shield_armed);
                return Ok(());
            }
            IpcResponse::Error(e) => bail!("Shield toggle error: {e}"),
            _ => {}
        }
    }

    if !vortex_core::net::is_root() {
        return reexec_sudo(args, false);
    }

    let target = enable.unwrap_or_else(|| !shield::is_armed());
    if target {
        let sess = tunnel::load_session();
        let iface = sess.as_ref().map(|s| s.iface.as_str());
        let srv = sess.as_ref().map(|s| s.server.as_str());
        shield::arm(iface, srv)?;
        shield::set_enabled_preference(true);
        println!("\x1b[1;32m✔ Stealth Shield ARMED // Zero-leak killswitch engaged\x1b[0m");
        if let Some(s) = sess {
            println!(
                "  Secured on interface {} via endpoint {}",
                s.iface, s.server
            );
        }
    } else {
        shield::disarm()?;
        shield::set_enabled_preference(false);
        println!("\x1b[1;33m○ Stealth Shield DISARMED // Firewall rules cleared\x1b[0m");
    }
    Ok(())
}

pub fn handle_shield(args: &[String]) -> Result<()> {
    // Always default to read-only `status` when invoked with no subcommand (safe even when piped!)
    let sub = args.get(1).map_or("status", String::as_str);
    match sub {
        "toggle" => apply_shield_action(args, None),
        "on" | "enable" | "arm" => apply_shield_action(args, Some(true)),
        "off" | "disable" | "disarm" => apply_shield_action(args, Some(false)),
        "status" | "get" => {
            let (armed, iface, srv) = if let Some(client) = get_ipc() {
                if let Ok(IpcResponse::Status(st)) = client.request_sync(&IpcRequest::GetStatus) {
                    (st.shield_armed, st.iface, st.server_endpoint)
                } else {
                    let st = shield::status();
                    (st.armed, st.iface, st.server)
                }
            } else {
                let st = shield::status();
                (st.armed, st.iface, st.server)
            };
            let pref = shield::is_enabled_preference();
            println!("\x1b[1;36m◈ 0xSHIELD // STEALTH KILL SWITCH & ANTI-LEAK FIREWALL\x1b[0m");
            let armed_str = if armed {
                "\x1b[1;32mARMED (ACTIVE ENFORCEMENT)\x1b[0m"
            } else {
                "\x1b[2mDISARMED (OFF)\x1b[0m"
            };
            println!("  Firewall Status : {armed_str}");
            println!(
                "  Auto-Arm On Up  : {}",
                if pref {
                    "\x1b[1;32mENABLED\x1b[0m"
                } else {
                    "\x1b[2mDISABLED\x1b[0m"
                }
            );
            if let Some(ifc) = iface {
                println!("  Tunnel Interface: {ifc}");
            }
            if let Some(s) = srv {
                println!("  Exempt Server   : {s}");
            }
            println!(
                "\n\x1b[2mToggle with `vortex shield on`, `vortex shield off`, or `vortex shield toggle`\x1b[0m"
            );
            Ok(())
        }
        other => bail!("unknown shield action '{other}' — choices: on, off, toggle, status"),
    }
}
