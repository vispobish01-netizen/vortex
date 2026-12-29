use anyhow::Result;
use vortex_core::ipc::{IpcRequest, IpcResponse};
use vortex_core::model::OperationalMode;
use vortex_core::{shield, storage, tunnel};

use super::get_ipc;

pub use crate::fmt::{detect_country_flag, fmt_ping, trunc_str};

pub fn format_node_with_flag(name: &str, max_len: usize) -> String {
    let flag = detect_country_flag(name);
    let trimmed = name.trim();
    if trimmed.starts_with(&flag) {
        trunc_str(trimmed, max_len)
    } else {
        format!("{flag} {}", trunc_str(trimmed, max_len.saturating_sub(3)))
    }
}

pub fn escape_pango(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn format_status_json(
    connected: bool,
    name: &str,
    kind_tag: &str,
    server: &str,
    uptime_secs: u64,
    armed: bool,
    mode: OperationalMode,
) -> serde_json::Value {
    let shield_class = if armed { "shield-armed" } else { "shield-off" };
    if connected {
        let uptime_fmt = if uptime_secs < 60 {
            format!("{uptime_secs}s")
        } else if uptime_secs < 3600 {
            format!("{}m {}s", uptime_secs / 60, uptime_secs % 60)
        } else {
            format!("{}h {}m", uptime_secs / 3600, (uptime_secs % 3600) / 60)
        };

        let raw_text = format_node_with_flag(name, 16);
        let text = escape_pango(&raw_text);
        let tooltip = format!(
            "<b>Vortex VPN &amp; Proxy</b>\n<b>Mode:</b> {}\n<b>Status:</b> Connected\n<b>Node:</b> {} ({})\n<b>Endpoint:</b> {}\n<b>Shield:</b> {}\n<b>Uptime:</b> {}\n<i>Left-click: toggle · Right-click: menu</i>",
            escape_pango(mode.display_name()),
            escape_pango(name),
            escape_pango(kind_tag),
            escape_pango(server),
            if armed { "ARMED 🛡️" } else { "OFF" },
            uptime_fmt
        );

        serde_json::json!({
            "text": text,
            "alt": "connected",
            "tooltip": tooltip,
            "class": ["connected", shield_class],
            "connected": true,
            "mode": mode.as_str(),
            "node": name,
            "protocol": kind_tag,
            "server": server,
            "shield": armed,
            "uptime_secs": uptime_secs,
        })
    } else {
        let text = if armed {
            "󰌙 Off 🛡️"
        } else {
            "󰌙 Off"
        };
        let tooltip = format!(
            "<b>Vortex VPN &amp; Proxy</b>\n<b>Mode:</b> {}\n<b>Status:</b> Disconnected\n<b>Shield:</b> {}\n<i>Left-click: connect · Right-click: menu</i>",
            escape_pango(mode.display_name()),
            if armed { "ARMED 🛡️" } else { "OFF" }
        );

        serde_json::json!({
            "text": text,
            "alt": "disconnected",
            "tooltip": tooltip,
            "class": ["disconnected", shield_class],
            "connected": false,
            "mode": mode.as_str(),
            "shield": armed,
        })
    }
}

pub fn format_status_error_json(err: &str) -> serde_json::Value {
    serde_json::json!({
        "text": "vortex ?",
        "class": ["error"],
        "tooltip": escape_pango(err),
    })
}

struct StatusView {
    connected: bool,
    active_id: String,
    name: String,
    kind_tag: String,
    server: String,
    uptime_secs: u64,
    armed: bool,
    mode: OperationalMode,
    is_daemon: bool,
    cached_exit_ip: Option<String>,
    iface: Option<String>,
    backend: Option<String>,
    singbox_version: Option<String>,
    xray_version: Option<String>,
    selection_mode: String,
    rx_bytes_sec: u64,
    tx_bytes_sec: u64,
    rx_bytes: u64,
    tx_bytes: u64,
}

fn collect_status_view() -> StatusView {
    let daemon_status =
        get_ipc().and_then(|client| match client.request_sync(&IpcRequest::GetStatus) {
            Ok(IpcResponse::Status(st)) => Some(st),
            _ => None,
        });

    if let Some(st) = daemon_status {
        let (active_id, name, kind_tag) = if let Some(p) = &st.active_profile {
            (p.id.clone(), p.name.clone(), p.kind.tag().to_string())
        } else if let Some(s) = tunnel::load_session() {
            (s.id, s.name, s.kind.tag().to_string())
        } else {
            (String::new(), "Connected".to_string(), String::new())
        };
        let (rx_bytes, tx_bytes) = if st.connected {
            if st.rx_bytes > 0 || st.tx_bytes > 0 {
                (st.rx_bytes, st.tx_bytes)
            } else {
                st.iface
                    .as_deref()
                    .and_then(tunnel::bytes)
                    .unwrap_or((0, 0))
            }
        } else {
            (0, 0)
        };
        StatusView {
            connected: st.connected,
            active_id,
            name,
            kind_tag,
            server: st.server_endpoint.unwrap_or_default(),
            uptime_secs: st.uptime_secs,
            armed: st.shield_armed,
            mode: st.mode,
            is_daemon: true,
            cached_exit_ip: st.exit_ip,
            iface: st.iface,
            backend: st.backend,
            singbox_version: st.singbox_version,
            xray_version: st.xray_version,
            selection_mode: format!("{:?}", st.selection_mode),
            rx_bytes_sec: st.rx_bytes_sec,
            tx_bytes_sec: st.tx_bytes_sec,
            rx_bytes,
            tx_bytes,
        }
    } else {
        let sess = tunnel::load_session();
        let armed = shield::is_armed();
        let mode = match sess.as_ref() {
            Some(s) if s.iface.contains(':') => OperationalMode::Proxy,
            Some(_) => OperationalMode::Tunnel,
            None => storage::get_mode_preference(),
        };
        match sess {
            Some(s) => {
                let (rx_bytes, tx_bytes) = tunnel::bytes(&s.iface).unwrap_or((0, 0));
                StatusView {
                    connected: true,
                    active_id: s.id,
                    name: s.name,
                    kind_tag: s.kind.tag().to_string(),
                    server: s.server,
                    uptime_secs: tunnel::now().saturating_sub(s.since),
                    armed,
                    mode,
                    is_daemon: false,
                    cached_exit_ip: None,
                    iface: Some(s.iface),
                    backend: s.backend,
                    singbox_version: None,
                    xray_version: None,
                    selection_mode: "Manual".to_string(),
                    rx_bytes_sec: 0,
                    tx_bytes_sec: 0,
                    rx_bytes,
                    tx_bytes,
                }
            }
            None => StatusView {
                connected: false,
                active_id: String::new(),
                name: String::new(),
                kind_tag: String::new(),
                server: String::new(),
                uptime_secs: 0,
                armed,
                mode,
                is_daemon: false,
                cached_exit_ip: None,
                iface: None,
                backend: None,
                singbox_version: None,
                xray_version: None,
                selection_mode: "Manual".to_string(),
                rx_bytes_sec: 0,
                tx_bytes_sec: 0,
                rx_bytes: 0,
                tx_bytes: 0,
            },
        }
    }
}

pub fn handle_status(args: &[String]) -> Result<()> {
    let json_mode = args
        .iter()
        .any(|a| a == "--json" || a == "--waybar" || a == "-j");

    let view = collect_status_view();

    if json_mode {
        let mut json = format_status_json(
            view.connected,
            &view.name,
            &view.kind_tag,
            &view.server,
            view.uptime_secs,
            view.armed,
            view.mode,
        );
        if let Some(obj) = json.as_object_mut() {
            obj.insert("daemon_online".into(), serde_json::json!(view.is_daemon));
            obj.insert(
                "selection_mode".into(),
                serde_json::json!(view.selection_mode),
            );
            obj.insert("rx_bytes_sec".into(), serde_json::json!(view.rx_bytes_sec));
            obj.insert("tx_bytes_sec".into(), serde_json::json!(view.tx_bytes_sec));
            obj.insert("rx_bytes".into(), serde_json::json!(view.rx_bytes));
            obj.insert("tx_bytes".into(), serde_json::json!(view.tx_bytes));
            if !view.active_id.is_empty() {
                obj.insert("active_id".into(), serde_json::json!(view.active_id));
            }
            if let Some(ref ip) = view.cached_exit_ip {
                obj.insert("exit_ip".into(), serde_json::json!(ip));
            }
            if let Some(ref iface) = view.iface {
                obj.insert("iface".into(), serde_json::json!(iface));
            }
            if let Some(ref backend) = view.backend {
                obj.insert("backend".into(), serde_json::json!(backend));
            }
            if let Some(ref v) = view.singbox_version {
                obj.insert("singbox_version".into(), serde_json::json!(v));
            }
            if let Some(ref v) = view.xray_version {
                obj.insert("xray_version".into(), serde_json::json!(v));
            }
        }
        match serde_json::to_string(&json) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                let err_json = format_status_error_json(&e.to_string());
                println!(
                    "{}",
                    serde_json::to_string(&err_json).unwrap_or_else(|_| {
                        "{\"class\":[\"error\"],\"text\":\"vortex ?\",\"tooltip\":\"error\"}"
                            .to_string()
                    })
                );
            }
        }
        return Ok(());
    }

    let daemon_str = if view.is_daemon {
        "\x1b[1;32mvortexd active\x1b[0m"
    } else {
        "\x1b[2mvortexd inactive (direct mode)\x1b[0m"
    };

    let shield_str = if view.armed {
        "\x1b[1;32m[SHIELD: ARMED]\x1b[0m"
    } else {
        "\x1b[2m[SHIELD: OFF]\x1b[0m"
    };

    let mode_str = match view.mode {
        OperationalMode::Tunnel => "\x1b[1;36m[TUNNEL]\x1b[0m",
        OperationalMode::Proxy => "\x1b[1;33m[PROXY]\x1b[0m",
    };

    if view.connected {
        let exit = view.cached_exit_ip.unwrap_or_else(tunnel::public_ip);
        println!(
            "● {} ({}) via {}  {}  {}  [{daemon_str}]",
            view.name, view.kind_tag, view.server, mode_str, shield_str
        );
        println!("  uptime {}s · exit {exit}", view.uptime_secs);
        println!("  proxy bridge: socks5://127.0.0.1:1080 · http://127.0.0.1:1080");
    } else {
        println!("○ Disconnected  {mode_str}  {shield_str}  [{daemon_str}]");
        println!("  proxy bridge: socks5://127.0.0.1:1080 · http://127.0.0.1:1080");
        println!("  run `vortex up` to connect, `vortex proxy` to manage environment");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_country_flag_existing_emoji() {
        assert_eq!(detect_country_flag("🇩🇪 Frankfurt"), "🇩🇪");
        assert_eq!(detect_country_flag("🇺🇸 US-Ashburn"), "🇺🇸");
        assert_eq!(detect_country_flag("🇯🇵 Tokyo 01"), "🇯🇵");
    }

    #[test]
    fn test_detect_country_flag_keywords_and_no_false_positives() {
        assert_eq!(detect_country_flag("Frankfurt Fast-01"), "🇩🇪");
        assert_eq!(detect_country_flag("DE-01"), "🇩🇪");
        assert_eq!(detect_country_flag("DE01"), "🇩🇪");
        assert_eq!(detect_country_flag("Amsterdam-1"), "🇳🇱");
        assert_eq!(detect_country_flag("Tokyo VIP"), "🇯🇵");
        assert_eq!(detect_country_flag("China-Direct"), "🇨🇳");
        assert_eq!(detect_country_flag("Ireland-Dublin"), "🇮🇪");

        // Common English words that previously false-triggered 2-letter prefixes!
        assert_eq!(detect_country_flag("Node-1"), "🌐");
        assert_eq!(detect_country_flag("Default"), "🌐");
        assert_eq!(detect_country_flag("Server-Alpha"), "🌐");
        assert_eq!(detect_country_flag("Auto"), "🌐");
        assert_eq!(detect_country_flag("Free-Proxy"), "🌐");
        assert_eq!(detect_country_flag("Custom Unknown"), "🌐");
    }

    #[test]
    fn test_format_node_with_flag_no_duplicates() {
        assert_eq!(format_node_with_flag("🇩🇪 Frankfurt", 20), "🇩🇪 Frankfurt");
        assert_eq!(
            format_node_with_flag("Frankfurt Fast", 20),
            "🇩🇪 Frankfurt Fast"
        );
    }

    #[test]
    fn test_status_json_waybar_format() {
        let node_name = "A & <B>";
        let val = format_status_json(
            true,
            node_name,
            "vless",
            "1.2.3.4:443",
            120,
            true,
            OperationalMode::Tunnel,
        );

        let json_str = serde_json::to_string(&val).expect("must be valid JSON");
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("must parse back");

        let class = parsed["class"]
            .as_array()
            .expect("class must be a JSON array");
        assert_eq!(
            class,
            serde_json::json!(["connected", "shield-armed"])
                .as_array()
                .unwrap()
        );

        let text = parsed["text"].as_str().expect("text must be string");
        let tooltip = parsed["tooltip"].as_str().expect("tooltip must be string");

        assert!(text.contains("A &amp; &lt;B&gt;"));
        assert!(!text.contains("A & <B>"));
        assert!(!text.contains('<'));

        assert!(tooltip.contains("A &amp; &lt;B&gt;"));
        assert!(!tooltip.contains("A & <B>"));
        assert!(tooltip.contains("<b>Vortex VPN &amp; Proxy</b>"));

        let disc_val = format_status_json(false, "", "", "", 0, false, OperationalMode::Proxy);
        let disc_parsed: serde_json::Value = serde_json::from_str(&disc_val.to_string()).unwrap();
        assert_eq!(
            disc_parsed["class"].as_array().unwrap(),
            serde_json::json!(["disconnected", "shield-off"])
                .as_array()
                .unwrap()
        );

        let err_val =
            format_status_error_json("internal error: connection to <daemon> & socket failed");
        let err_parsed: serde_json::Value = serde_json::from_str(&err_val.to_string()).unwrap();
        assert_eq!(err_parsed["text"], "vortex ?");
        assert!(
            err_parsed["tooltip"]
                .as_str()
                .unwrap()
                .contains("&lt;daemon&gt; &amp; socket failed")
        );
    }
}
