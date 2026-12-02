use super::*;
use ratatui::{prelude::*, widgets::*};
use vortex_core::model::OperationalMode;
use vortex_core::ping::Ping;
use vortex_core::probe::SelectionMode;
use vortex_core::store::{self, Kind};
use vortex_core::tunnel;

pub(crate) fn header(f: &mut Frame, a: Rect, app: &App) {
    if a.height == 0 {
        return;
    }
    let cur_mode = app.op_mode;
    let p = pal();
    let mode_btn = match cur_mode {
        OperationalMode::Tunnel => vec![
            Span::styled(" [m] ", Style::new().fg(p.black).bg(p.cyan).bold()),
            Span::styled("● TUNNEL ", Style::new().fg(p.black).bg(p.cyan).bold()),
            Span::styled("○ proxy ", Style::new().fg(p.fg_dim).bg(p.bg_dark)),
        ],
        OperationalMode::Proxy => vec![
            Span::styled(" [m] ", Style::new().fg(p.black).bg(p.yellow).bold()),
            Span::styled("○ tunnel ", Style::new().fg(p.fg_dim).bg(p.bg_dark)),
            Span::styled("● PROXY ", Style::new().fg(p.black).bg(p.yellow).bold()),
        ],
    };
    let mut left_spans = vec![
        Span::styled("⚡ VORTEX", Style::new().fg(p.green).bold()),
        Span::styled(" // ", Style::new().fg(p.border)),
        Span::styled("NETWORK TUNNEL", Style::new().fg(p.cyan).bold()),
        Span::styled(
            format!("  v{}", env!("CARGO_PKG_VERSION")),
            Style::new().fg(p.fg_dim),
        ),
        Span::styled("  ", Style::new()),
    ];
    left_spans.extend(mode_btn);
    let left_title = Line::from(left_spans);

    let right_status = if let Some(b) = app.busy {
        let sp = SPIN[(app.busy_since.elapsed().as_millis() / 90) as usize % SPIN.len()];
        Line::from(vec![
            Span::styled(
                format!("[⌁ SWEEP: {b} {sp}] "),
                Style::new().fg(p.yellow).bold(),
            ),
            Span::styled("SCANNING ROUTE...", Style::new().fg(p.fg_dim)),
        ])
    } else if let Some(s) = &app.session {
        let mut v = vec![
            Span::styled("[● LINK ENGAGED] ", Style::new().fg(p.green).bold()),
            Span::styled(
                format!("{}: ", s.kind.tag()),
                Style::new().fg(kind_color(s.kind)).bold(),
            ),
            Span::styled(
                format!("{} ", trunc(&s.name, 18)),
                Style::new().fg(p.fg).bold(),
            ),
        ];
        if let Some(ms) = app.rtt {
            v.push(Span::styled(
                format!("{ms}ms "),
                Style::new().fg(ms_color(ms)).bold(),
            ));
        }
        v.push(Span::styled(
            format!("[UP: {}] ", fmt_dur(tunnel::now().saturating_sub(s.since))),
            Style::new().fg(p.fg_dim),
        ));
        Line::from(v)
    } else {
        Line::from(vec![
            Span::styled(
                "[○ STANDBY // DIRECT PROBE ACTIVE] ",
                Style::new().fg(p.fg_dim),
            ),
            Span::styled("[PROXY: 127.0.0.1:1080] ", Style::new().fg(p.purple).bold()),
        ])
    };

    if a.height == 1 {
        f.render_widget(Paragraph::new(left_title), a);
        f.render_widget(Paragraph::new(right_status).alignment(Alignment::Right), a);
        return;
    }

    let armed = app.shield_armed;
    let xray_ver = app.xray_ver.as_deref().unwrap_or("");
    let sb_ver = app.singbox_ver.as_deref().unwrap_or("");
    let (core_tag, core_val) = if let Some(s) = &app.session {
        match s.backend.as_deref() {
            Some("sing-box+xray") => (
                "  BRIDGE: ",
                if xray_ver.is_empty() {
                    "sing-box + xray".to_string()
                } else {
                    format!("sing-box + xray {xray_ver}")
                },
            ),
            Some("xray") | Some("xray-bridge") => (
                "  XRAY: ",
                if xray_ver.is_empty() {
                    "xray-core".to_string()
                } else {
                    format!("xray {xray_ver}")
                },
            ),
            Some("wireguard") => ("  SYS: ", "wireguard".to_string()),
            Some("amnezia") | Some("amneziawg") => ("  SYS: ", "amneziawg".to_string()),
            Some("openvpn") => ("  SYS: ", "openvpn".to_string()),
            Some("hysteria2") => ("  SYS: ", "hysteria2".to_string()),
            Some("sing-box") => (
                "  CORE: ",
                if sb_ver.is_empty() {
                    "sing-box".to_string()
                } else {
                    format!("sing-box {sb_ver}")
                },
            ),
            _ if s.kind == Kind::Xray || s.conf.contains("xray") => (
                "  XRAY: ",
                if xray_ver.is_empty() {
                    "xray-core".to_string()
                } else {
                    format!("xray {xray_ver}")
                },
            ),
            _ if s.kind == Kind::Wg => ("  SYS: ", "wireguard".to_string()),
            _ if s.kind == Kind::Awg => ("  SYS: ", "amneziawg".to_string()),
            _ if s.kind == Kind::Ovpn => ("  SYS: ", "openvpn".to_string()),
            _ => ("  CORE: ", "sing-box".to_string()),
        }
    } else if !sb_ver.is_empty() && !xray_ver.is_empty() {
        ("  BRIDGE: ", format!("sing-box {sb_ver} + xray"))
    } else if !sb_ver.is_empty() {
        ("  CORE: ", format!("sing-box {sb_ver}"))
    } else if !xray_ver.is_empty() {
        ("  XRAY: ", format!("xray {xray_ver}"))
    } else {
        ("  SYS: ", "no core".to_string())
    };

    let kernel_val = if cur_mode.is_tunnel() {
        "vx0"
    } else {
        "none (proxy)"
    };
    let (mode_lbl, mode_lbl_color) = match cur_mode {
        OperationalMode::Tunnel => ("TUNNEL", p.cyan),
        OperationalMode::Proxy => ("PROXY", p.yellow),
    };
    let dns_lbl = if app.rules_cfg.presets.fake_dns {
        format!("{}+FakeIP", app.rules_cfg.presets.dns_remote)
    } else {
        format!("{}:DoH", app.rules_cfg.presets.dns_remote)
    };
    let failover_lbl = match app.selection_mode {
        SelectionMode::Manual => "MANUAL",
        SelectionMode::AutoBest => "AUTO",
        SelectionMode::FallbackGroup => "FALLBK",
        SelectionMode::LoadBalanceGroup => "LB",
    };

    let (sub_line, right_sub) = if a.width >= 100 {
        (
            Line::from(vec![
                Span::styled(core_tag, Style::new().fg(p.dim).bold()),
                Span::styled(trunc(&core_val, 24).into_owned(), Style::new().fg(p.cyan)),
                Span::styled("  ◈  KERNEL: ", Style::new().fg(p.dim).bold()),
                Span::styled(kernel_val, Style::new().fg(p.fg)),
                Span::styled("  ◈  PROXY: ", Style::new().fg(p.dim).bold()),
                Span::styled("127.0.0.1:1080", Style::new().fg(p.cyan)),
                Span::styled("  ◈  DNS: ", Style::new().fg(p.dim).bold()),
                Span::styled(trunc(&dns_lbl, 18).into_owned(), Style::new().fg(p.green)),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("[FAIL:{failover_lbl} · MODE:"),
                    Style::new().fg(p.dim),
                ),
                Span::styled(mode_lbl, Style::new().fg(mode_lbl_color).bold()),
                Span::styled(" · SHIELD:", Style::new().fg(p.dim)),
                if armed {
                    Span::styled("ARMED] ", Style::new().fg(p.green).bold())
                } else {
                    Span::styled("OFF] ", Style::new().fg(p.red).bold())
                },
            ]),
        )
    } else {
        (
            Line::from(vec![
                Span::styled("  CORE: ", Style::new().fg(p.dim).bold()),
                Span::styled(trunc(&core_val, 18).into_owned(), Style::new().fg(p.cyan)),
                Span::styled("  ◈  PROXY: :1080", Style::new().fg(p.fg_dim)),
            ]),
            Line::from(vec![
                Span::styled("[", Style::new().fg(p.dim)),
                Span::styled(mode_lbl, Style::new().fg(mode_lbl_color).bold()),
                Span::styled(" · SHIELD:", Style::new().fg(p.dim)),
                if armed {
                    Span::styled("ARMED] ", Style::new().fg(p.green).bold())
                } else {
                    Span::styled("OFF] ", Style::new().fg(p.red).bold())
                },
            ]),
        )
    };

    let rows = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(a);
    f.render_widget(Paragraph::new(left_title), rows[0]);
    f.render_widget(
        Paragraph::new(right_status).alignment(Alignment::Right),
        rows[0],
    );
    let right_len = if a.width >= 100 { 44 } else { 22 };
    let sub_cols =
        Layout::horizontal([Constraint::Min(20), Constraint::Length(right_len)]).split(rows[1]);
    f.render_widget(Paragraph::new(sub_line), sub_cols[0]);
    f.render_widget(
        Paragraph::new(right_sub).alignment(Alignment::Right),
        sub_cols[1],
    );
}

pub(crate) fn circuit_diagram(
    local_iface: &str,
    node: &str,
    cipher: &str,
    exit_ip: &str,
    width: usize,
) -> Line<'static> {
    let clean_exit = if exit_ip.is_empty() {
        "ANALYZING..."
    } else {
        exit_ip
    };
    if width >= 58 {
        let fixed = 2 + local_iface.len() + 6 + cipher.len() + 7 + 7 + clean_exit.len() + 4;
        let max_node_w = width.saturating_sub(fixed).max(6);
        Line::from(vec![
            Span::styled(" [", Style::new().fg(DIM)),
            Span::styled(local_iface.to_string(), Style::new().fg(CYAN).bold()),
            Span::styled("] ══[ ", Style::new().fg(BORDER)),
            Span::styled(cipher.to_string(), Style::new().fg(PURPLE).bold()),
            Span::styled(" ]══► [", Style::new().fg(BORDER)),
            Span::styled(
                trunc(node, max_node_w).into_owned(),
                Style::new().fg(FG).bold(),
            ),
            Span::styled("] ══► [", Style::new().fg(BORDER)),
            Span::styled(clean_exit.to_string(), Style::new().fg(GREEN).bold()),
            Span::styled(" 🌐]", Style::new().fg(GREEN)),
        ])
    } else if width >= 44 {
        Line::from(vec![
            Span::styled(" [", Style::new().fg(DIM)),
            Span::styled(local_iface.to_string(), Style::new().fg(CYAN).bold()),
            Span::styled("] ──► [", Style::new().fg(BORDER)),
            Span::styled(trunc(node, 12).into_owned(), Style::new().fg(FG).bold()),
            Span::styled("] ──► [", Style::new().fg(BORDER)),
            Span::styled(clean_exit.to_string(), Style::new().fg(GREEN).bold()),
            Span::styled("]", Style::new().fg(DIM)),
        ])
    } else {
        Line::from(vec![
            Span::styled(" TUNNEL: ", Style::new().fg(DIM)),
            Span::styled(local_iface.to_string(), Style::new().fg(CYAN).bold()),
            Span::styled(" ──► ", Style::new().fg(BORDER)),
            Span::styled(clean_exit.to_string(), Style::new().fg(GREEN).bold()),
        ])
    }
}

pub(crate) fn circuit_diagram_direct(width: usize) -> Line<'static> {
    if width >= 66 {
        Line::from(vec![
            Span::styled(" [LOCAL: DIRECT] ", Style::new().fg(DIM)),
            Span::styled(
                "──────[ UNENCRYPTED CLEAR-NET ]──────► ",
                Style::new().fg(RED).bold(),
            ),
            Span::styled("[PUBLIC GATEWAY]", Style::new().fg(DIM)),
        ])
    } else if width >= 50 {
        Line::from(vec![
            Span::styled(" [LOCAL: DIRECT] ", Style::new().fg(DIM)),
            Span::styled("──[ UNENCRYPTED ]──► ", Style::new().fg(RED).bold()),
            Span::styled("[GATEWAY]", Style::new().fg(DIM)),
        ])
    } else {
        Line::from(vec![
            Span::styled(" [DIRECT] ", Style::new().fg(DIM)),
            Span::styled("──[ CLEAR-NET ]──► ", Style::new().fg(RED).bold()),
            Span::styled("[GATEWAY]", Style::new().fg(DIM)),
        ])
    }
}

pub(crate) fn spark(f: &mut Frame, r: Rect, data: &[u64], c: Color) {
    let w = r.width as usize;
    let d = &data[data.len().saturating_sub(w)..];
    f.render_widget(Sparkline::default().data(d).style(Style::new().fg(c)), r);
}

pub(crate) fn info(f: &mut Frame, area: Rect, app: &mut App) {
    let p = pal();
    if app.show_log {
        let pause_tag = if app.log_paused {
            " [PAUSED · Z]"
        } else {
            " [LIVE · Z:PAUSE · PgUp/Dn:SCROLL]"
        };
        let blk = block(
            &format!("0x04 // [2] KERNEL AUDIT & CORE LOGS{pause_tag}"),
            app.focused_panel == 2,
        );
        let inner = blk.inner(area);
        f.render_widget(blk, area);
        let inner = inner.inner(Margin::new(1, 1));
        let max_lines = inner.height.max(1) as usize;
        let total = app.logs.len();
        let skip = total.saturating_sub(max_lines + app.log_scroll);
        let visible = app.logs.iter().skip(skip).take(max_lines);
        let lines: Vec<Line> = visible
            .map(|l| {
                let lower = l.to_lowercase();
                let (prefix, c) = if lower.contains("error")
                    || lower.contains("fatal")
                    || lower.contains("panic")
                {
                    ("[✕ ALERT] ", p.red)
                } else if lower.contains("warn") {
                    ("[! WARN ] ", p.yellow)
                } else if lower.contains("connected")
                    || lower.contains("ready")
                    || lower.contains("success")
                    || lower.contains("started")
                {
                    ("[✔ OK   ] ", p.green)
                } else if lower.contains("dns")
                    || lower.contains("route")
                    || lower.contains("tun")
                    || lower.contains("inbound")
                {
                    ("[◈ NET  ] ", p.cyan)
                } else {
                    ("[· CORE ] ", p.fg_dim)
                };
                Line::from(vec![
                    Span::styled(prefix, Style::new().fg(c).bold()),
                    Span::styled(
                        l.clone(),
                        Style::new().fg(if c == p.red { p.red } else { p.fg }),
                    ),
                ])
            })
            .collect();
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        return;
    }

    let sel = app.cur();
    let shown = match (&app.session, sel) {
        (Some(s), _) => Some((s.name.clone(), s.kind, s.server.clone())),
        (None, Some(p)) => Some((p.name.clone(), p.kind, p.server.clone())),
        _ => None,
    };
    let Some((name, kind, server)) = shown else {
        if app.show_flows {
            flows_table(f, area, app);
            return;
        }
        f.render_widget(
            block(
                "0x02 // [2] TELEMETRY // NO SELECTION",
                app.focused_panel == 2,
            ),
            area,
        );
        return;
    };

    let parts = Layout::vertical([Constraint::Length(14), Constraint::Min(4)]).split(area);
    let is_connected = app.session.is_some();

    let cur_p = match &app.session {
        Some(s) => app.profiles.iter().find(|p| p.id == s.id).or(sel),
        None => sel,
    };
    let transport_str = cur_p
        .map(|p| p.display_transport())
        .unwrap_or_else(|| "--".to_string());
    let (sec_str, is_warn_sec) = if let Some(p) = cur_p {
        let s_disp = p.display_security();
        let is_warn = p.security == vortex_core::model::Security::None
            && p.kind != Kind::Wg
            && p.kind != Kind::Awg;
        (s_disp, is_warn)
    } else {
        ("--".to_string(), false)
    };
    let ep_str = if let Some(port) = cur_p.and_then(|p| p.port) {
        if server.ends_with(&format!(":{port}")) {
            format!("{server} (port {port})")
        } else {
            format!("{server}:{port} (port {port})")
        }
    } else {
        server.clone()
    };

    // ── connection card
    let blk = block("0x02 // [2] TELEMETRY", app.focused_panel == 2);
    let inner = blk.inner(parts[0]).inner(Margin::new(1, 0));
    f.render_widget(blk, parts[0]);
    let nw = (inner.width as usize).saturating_sub(16);
    let mut lines = vec![];
    match &app.session {
        Some(s) => {
            let cipher_tag = match s.kind {
                Kind::Wg | Kind::Awg => {
                    if inner.width >= 72 {
                        "CHACHA20-NOISE"
                    } else {
                        "CHACHA20"
                    }
                }
                _ => {
                    let sec = cur_p
                        .map(|pr| pr.display_security())
                        .unwrap_or_else(|| "TLS 1.3".into());
                    if sec.to_ascii_lowercase().contains("reality") {
                        "REALITY-TLS1.3"
                    } else if sec.to_ascii_lowercase().contains("tls") {
                        "TLS1.3-AEAD"
                    } else if s.kind == Kind::Hy2 || s.kind == Kind::Tuic {
                        "QUIC-TLS1.3"
                    } else {
                        "AEAD-TUNNEL"
                    }
                }
            };
            lines.push(circuit_diagram(
                &s.iface,
                &s.server,
                cipher_tag,
                &app.ip,
                inner.width as usize,
            ));
            lines.push(Line::from(""));
            lines.push(kv("status", "● ENGAGED // ENCRYPTED TUNNEL ACTIVE", GREEN));
            lines.push(kv("target", trunc(&name, nw), FG));
            let route_label = if app.op_mode.is_proxy() {
                "PROXY / :1080"
            } else {
                "STRICT-ROUTE / TUN"
            };
            lines.push(kv(
                "protocol",
                format!("{} [{route_label}]", s.kind.tag()),
                kind_color(s.kind),
            ));
            lines.push(kv("transport", transport_str, CYAN));
            if is_warn_sec {
                lines.push(kv("security", format!("⚠ {sec_str}"), YELLOW));
            } else {
                lines.push(kv("security", sec_str, CYAN));
            }
            lines.push(kv("endpoint", trunc(&ep_str, nw), FG));
            if is_warn_sec {
                lines.push(Line::from(vec![
                    Span::styled("  [!] WARN: ", Style::new().fg(YELLOW).bold()),
                    Span::styled(
                        "Unencrypted transport without TLS / encapsulation poses interception risk",
                        Style::new().fg(YELLOW),
                    ),
                ]));
            }
            lines.push(kv(
                "exit ip",
                if app.ip.is_empty() {
                    "ANALYZING IP..."
                } else {
                    &app.ip
                },
                CYAN,
            ));
            lines.push(kv(
                "uptime",
                format!(
                    "{} [SESSION: 0x{:04X}]",
                    fmt_dur(tunnel::now().saturating_sub(s.since)),
                    s.pid.unwrap_or(0) & 0xFFFF
                ),
                FG_DIM,
            ));
            lines.push(match app.rtt {
                Some(ms) => kv("latency", format!("{ms} ms [LIVE ECHO]"), ms_color(ms)),
                None => kv("latency", "PROBING...", FG_DIM),
            });
            lines.push(kv(
                "proxy",
                "127.0.0.1:1080 [SOCKS5 / HTTP MIXED BRIDGE]",
                PURPLE,
            ));
            lines.push(kv(
                "shield",
                if app.shield_armed {
                    "ARMED // STRICT LEAK-PREVENTION ACTIVE"
                } else {
                    "OFF // CLEAR-NET UNPROTECTED ON DROP"
                },
                if app.shield_armed { GREEN } else { RED },
            ));
        }
        None => {
            lines.push(circuit_diagram_direct(inner.width as usize));
            lines.push(Line::from(vec![
                Span::styled("  [!] ALERT: ", Style::new().fg(RED).bold()),
                Span::styled(
                    "INTERNET TRAFFIC UNPROTECTED · LOCAL IP VISIBLE",
                    Style::new().fg(FG_DIM),
                ),
            ]));
            lines.push(Line::from(""));
            lines.push(kv("status", "○ STANDBY // ROUTE DISENGAGED", FG_DIM));
            lines.push(kv("target", trunc(&name, nw), FG));
            lines.push(kv("protocol", kind.tag(), kind_color(kind)));
            lines.push(kv("transport", transport_str, CYAN));
            if is_warn_sec {
                lines.push(kv("security", format!("⚠ {sec_str}"), YELLOW));
            } else {
                lines.push(kv("security", sec_str, CYAN));
            }
            lines.push(kv("endpoint", trunc(&ep_str, nw), FG));
            if is_warn_sec {
                lines.push(Line::from(vec![
                    Span::styled("  [!] WARN: ", Style::new().fg(YELLOW).bold()),
                    Span::styled(
                        "Unencrypted transport without TLS / encapsulation poses interception risk",
                        Style::new().fg(YELLOW),
                    ),
                ]));
            }
            let id = sel.map(|p| p.id.as_str()).unwrap_or("");
            lines.push(match app.pings.get(id) {
                Some(Ping::Ms(ms)) => kv(
                    "probe rtt",
                    format!("{ms} ms [TELEMETRY OPTIMAL]"),
                    ms_color(*ms),
                ),
                Some(Ping::Timeout) => kv("probe rtt", "UNREACHABLE / TIMEOUT [✕]", RED),
                None => kv("probe rtt", "NO TELEMETRY [PRESS T TO PROBE]", FG_DIM),
            });
            lines.push(kv("proxy", "127.0.0.1:1080 [READY ON TUNNEL UP]", DIM));
            lines.push(kv(
                "shield",
                if app.shield_armed {
                    "ARMED // WILL ENGAGE ON CONNECT"
                } else {
                    "OFF // DISARMED"
                },
                if app.shield_armed { GREEN } else { RED },
            ));
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled("  [⏎] ENGAGE NODE  ", Style::new().fg(CYAN).bold()),
                Span::styled(" [T] PROBE LATENCY  ", Style::new().fg(YELLOW).bold()),
                Span::styled(" [I] DEEP RECON", Style::new().fg(GREEN).bold()),
            ]));
        }
    }
    f.render_widget(Paragraph::new(lines), inner);

    // ── traffic (connected) / details (idle) / flows (when show_flows)
    if app.show_flows {
        flows_table(f, parts[1], app);
    } else if is_connected {
        let blk = block("0x03 // [3] PACKET FLOW", app.focused_panel == 3);
        let inner = blk.inner(parts[1]).inner(Margin::new(1, 0));
        f.render_widget(blk, parts[1]);
        let mut tcp_bytes: u64 = 0;
        let mut udp_bytes: u64 = 0;
        for flow in &app.flows {
            let b = flow.upload.saturating_add(flow.download);
            if flow.network.eq_ignore_ascii_case("tcp") {
                tcp_bytes = tcp_bytes.saturating_add(b);
            } else if flow.network.eq_ignore_ascii_case("udp") {
                udp_bytes = udp_bytes.saturating_add(b);
            }
        }
        let total_flow_bytes = tcp_bytes.saturating_add(udp_bytes);
        let split_opt = if total_flow_bytes > 0 {
            let tcp_pct = (tcp_bytes as f64 / total_flow_bytes as f64 * 100.0).round() as u64;
            let udp_pct = 100u64.saturating_sub(tcp_pct);
            Some((tcp_pct, udp_pct))
        } else {
            None
        };

        let mut constraints = vec![Constraint::Length(1), Constraint::Length(1)];
        if split_opt.is_some() {
            constraints.push(Constraint::Length(1));
        }
        constraints.extend_from_slice(&[
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Length(2),
            Constraint::Min(0),
        ]);
        let rows = Layout::vertical(constraints).split(inner);
        let dn = app.down.last().copied().unwrap_or(0);
        let upn = app.up.last().copied().unwrap_or(0);
        let tot = app
            .last
            .map(|(r, t)| (r.saturating_sub(app.base.0), t.saturating_sub(app.base.1)))
            .unwrap_or((0, 0));
        let line = if inner.width >= 62 {
            Line::from(vec![
                Span::styled("RX (DOWN) ▼ ", Style::new().fg(CYAN).bold()),
                Span::styled(format!("{}/s", fmt_bytes(dn)), Style::new().fg(FG).bold()),
                Span::styled(
                    format!(" [PEAK: {}/s]", fmt_bytes(app.down_peak)),
                    Style::new().fg(FG_DIM),
                ),
                Span::raw("   "),
                Span::styled("TX (UP) ▲ ", Style::new().fg(PURPLE).bold()),
                Span::styled(format!("{}/s", fmt_bytes(upn)), Style::new().fg(FG).bold()),
                Span::styled(
                    format!(" [PEAK: {}/s]", fmt_bytes(app.up_peak)),
                    Style::new().fg(FG_DIM),
                ),
            ])
        } else {
            Line::from(vec![
                Span::styled("RX ▼ ", Style::new().fg(CYAN).bold()),
                Span::styled(format!("{}/s ", fmt_bytes(dn)), Style::new().fg(FG).bold()),
                Span::styled("  TX ▲ ", Style::new().fg(PURPLE).bold()),
                Span::styled(format!("{}/s", fmt_bytes(upn)), Style::new().fg(FG).bold()),
            ])
        };
        let sub = if inner.width >= 62 {
            let mtu_val = app.rules_cfg.presets.tun_mtu;
            let v6_str = if app.rules_cfg.presets.ipv6 {
                "DUAL"
            } else {
                "V4"
            };
            Line::from(vec![
                Span::styled("CUMULATIVE: ", Style::new().fg(DIM).bold()),
                Span::styled(
                    format!(
                        "RX (DOWN) {} · TX (UP) {}",
                        fmt_bytes(tot.0),
                        fmt_bytes(tot.1)
                    ),
                    Style::new().fg(FG_DIM),
                ),
                Span::styled(
                    format!("  │  MTU: {mtu_val}  │  STACK: {v6_str}"),
                    Style::new().fg(GREEN),
                ),
            ])
        } else {
            Line::from(vec![
                Span::styled("TOTAL: ", Style::new().fg(DIM)),
                Span::styled(
                    format!("RX {} · TX {}", fmt_bytes(tot.0), fmt_bytes(tot.1)),
                    Style::new().fg(FG_DIM),
                ),
            ])
        };
        let mut r = 0;
        f.render_widget(Paragraph::new(line), rows[r]);
        r += 1;
        f.render_widget(Paragraph::new(sub), rows[r]);
        r += 1;
        if let Some((tcp_pct, udp_pct)) = split_opt {
            let split_line = Line::from(vec![
                Span::styled(format!("TCP {tcp_pct}%"), Style::new().fg(CYAN).bold()),
                Span::styled(" · ", Style::new().fg(FG_DIM)),
                Span::styled(format!("UDP {udp_pct}%"), Style::new().fg(PURPLE).bold()),
            ]);
            f.render_widget(Paragraph::new(split_line), rows[r]);
            r += 1;
        }
        spark(f, rows[r], &app.down, CYAN);
        r += 1;
        spark(f, rows[r], &app.up, PURPLE);
        r += 1;
        let (lo, hi) = (app.rtt_hist.iter().min(), app.rtt_hist.iter().max());
        let cur_rtt = app.rtt.unwrap_or(0);
        let rtt_txt = match (lo, hi) {
            (Some(l), Some(h)) => format!(
                "⌁ RTT JITTER SPECTRUM   MIN {l}ms · CUR {cur_rtt}ms · MAX {h}ms   [ICMP ECHO]"
            ),
            _ => "⌁ RTT JITTER SPECTRUM".to_string(),
        };
        f.render_widget(
            Paragraph::new(Span::styled(rtt_txt, Style::new().fg(FG_DIM).bold())),
            rows[r],
        );
        r += 1;
        spark(f, rows[r], &app.rtt_hist, YELLOW);
    } else {
        let blk = block("0x03 // [3] TARGET PARAMETERS", app.focused_panel == 3);
        let inner = blk.inner(parts[1]).inner(Margin::new(1, 0));
        f.render_widget(blk, parts[1]);
        let mut lines: Vec<Line> = sel
            .map(store::details)
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(i, (k, v))| {
                let prefix = format!("0x{:02X} {:<11} ", i + 1, k.to_ascii_uppercase());
                Line::from(vec![
                    Span::styled(prefix, Style::new().fg(FG_DIM).bold()),
                    Span::styled("► ", Style::new().fg(BORDER_ACTIVE)),
                    Span::styled(trunc(&v, nw).into_owned(), Style::new().fg(FG).bold()),
                ])
            })
            .collect();

        if inner.height >= 9 && inner.width >= 60 {
            let core_desc = match sel.map(|p| p.effective_engine()) {
                Some(vortex_core::model::CoreEngine::Xray) => "sing-box+xray     ",
                Some(vortex_core::model::CoreEngine::WireGuard) => "wireguard/kern    ",
                Some(vortex_core::model::CoreEngine::AmneziaWg) => "amneziawg/kern    ",
                Some(vortex_core::model::CoreEngine::OpenVpn) => "openvpn           ",
                _ => "sing-box/bpf      ",
            };
            let routing_desc = if app.op_mode.is_proxy() {
                "PROXY (:1080)      "
            } else {
                "STRICT-ROUTE (vx0) "
            };
            let armed = app.shield_armed;
            let shield_desc = if armed {
                "KILL-SWITCH ARMED  "
            } else {
                "STANDBY (OFF)      "
            };
            let dns_short = if app.rules_cfg.presets.fake_dns {
                format!("{}+FakeIP", app.rules_cfg.presets.dns_remote)
            } else {
                format!("{} (DoH)", app.rules_cfg.presets.dns_remote)
            };
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                " ┌─[ TARGET VECTOR INTELLIGENCE ]──────────────────────────┐",
                Style::new().fg(BORDER),
            )));
            lines.push(Line::from(vec![
                Span::styled(" │ CORE: ", Style::new().fg(BORDER)),
                Span::styled(core_desc, Style::new().fg(CYAN)),
                Span::styled(" ROUTING: ", Style::new().fg(BORDER)),
                Span::styled(routing_desc, Style::new().fg(FG)),
                Span::styled("│", Style::new().fg(BORDER)),
            ]));
            lines.push(Line::from(vec![
                Span::styled(" │ DNS : ", Style::new().fg(BORDER)),
                Span::styled(
                    format!("{:<19}", trunc(&dns_short, 19)),
                    Style::new().fg(GREEN),
                ),
                Span::styled(" SHIELD : ", Style::new().fg(BORDER)),
                Span::styled(
                    shield_desc,
                    Style::new().fg(if armed { PURPLE } else { FG_DIM }),
                ),
                Span::styled("│", Style::new().fg(BORDER)),
            ]));
            lines.push(Line::from(Span::styled(
                " └────────────────────────────────────────────────────────┘",
                Style::new().fg(BORDER),
            )));
        }
        f.render_widget(Paragraph::new(lines), inner);
    }
}
