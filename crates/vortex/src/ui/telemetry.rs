use super::*;
use crate::cli::status::detect_country_flag;
use ratatui::{prelude::*, widgets::*};
use vortex_core::model::{CoreEngine, OperationalMode};
use vortex_core::ping::Ping;
use vortex_core::probe::SelectionMode;
use vortex_core::store::{self, Kind};
use vortex_core::tunnel;

pub(crate) fn header(f: &mut Frame, a: Rect, app: &mut App) {
    if a.height == 0 {
        return;
    }
    let p = pal();
    let cur_mode = app.op_mode;

    // ── Row 0: Brand pill + Mode pill + Shield pill (left) | Live link status (right)
    let brand_spans = vec![
        Span::styled(" VORTEX ", Style::new().fg(p.accent_fg).bg(p.accent).bold()),
        Span::styled(
            format!(" v{} ", env!("CARGO_PKG_VERSION")),
            Style::new().fg(p.fg_dim),
        ),
        Span::raw(" "),
    ];
    let pill_start_w: usize = brand_spans.iter().map(|s| display_width(&s.content)).sum();

    let mode_spans = match cur_mode {
        OperationalMode::Tunnel => vec![
            Span::styled(" TUN ", Style::new().fg(p.accent_fg).bg(p.cyan).bold()),
            Span::styled(" vx0 ", Style::new().fg(p.cyan).bg(p.surface).bold()),
        ],
        OperationalMode::Proxy => vec![
            Span::styled(" PROXY ", Style::new().fg(p.accent_fg).bg(p.yellow).bold()),
            Span::styled(" :1080 ", Style::new().fg(p.yellow).bg(p.surface).bold()),
        ],
    };
    let pill_w: usize = mode_spans.iter().map(|s| display_width(&s.content)).sum();
    app.mode_pill_cols = (
        a.x.saturating_add(pill_start_w as u16),
        a.x.saturating_add((pill_start_w + pill_w) as u16),
    );

    let shield_spans = if app.shield_armed {
        vec![
            Span::raw(" "),
            Span::styled(
                " 🛡 Shield ON ",
                Style::new().fg(p.green).bg(p.surface).bold(),
            ),
        ]
    } else {
        vec![
            Span::raw(" "),
            Span::styled(" Shield OFF ", Style::new().fg(p.fg_dim).bg(p.surface)),
        ]
    };

    let mut left_spans = brand_spans;
    left_spans.extend(mode_spans);
    if a.width >= 78 {
        left_spans.extend(shield_spans);
    }
    let left_w: u16 = left_spans
        .iter()
        .map(|s| display_width(&s.content))
        .sum::<usize>() as u16;
    let left_line = Line::from(left_spans);

    let right_line = if let Some(b) = app.busy {
        let sp = SPIN[(app.busy_since.elapsed().as_millis() / 90) as usize % SPIN.len()];
        Line::from(vec![Span::styled(
            format!(" {sp} {b}… "),
            Style::new().fg(p.yellow).bold(),
        )])
    } else if let Some(s) = &app.session {
        let flag = detect_country_flag(&s.name);
        let mut v = vec![
            Span::styled(" ● Connected ", Style::new().fg(p.green).bold()),
            Span::styled(
                format!("{flag} {} ", trunc(&s.name, 20)),
                Style::new().fg(p.fg_bright).bold(),
            ),
        ];
        if let Some(ms) = app.rtt {
            v.push(Span::styled(
                format!("{ms}ms "),
                Style::new().fg(ms_color(ms)).bold(),
            ));
        }
        v.push(Span::styled(
            format!("{} ", fmt_dur(tunnel::now().saturating_sub(s.since))),
            Style::new().fg(p.fg_dim),
        ));
        Line::from(v)
    } else {
        Line::from(vec![Span::styled(
            " ○ Disconnected ",
            Style::new().fg(p.fg_dim),
        )])
    };

    let render_row0 = |f: &mut Frame, r0: Rect| {
        if r0.width > left_w.saturating_add(4) {
            let cols =
                Layout::horizontal([Constraint::Length(left_w), Constraint::Min(0)]).split(r0);
            f.render_widget(Paragraph::new(left_line), cols[0]);
            f.render_widget(
                Paragraph::new(right_line).alignment(Alignment::Right),
                cols[1],
            );
        } else {
            f.render_widget(Paragraph::new(left_line), r0);
        }
    };

    if a.height == 1 {
        render_row0(f, a);
        return;
    }

    // ── Row 1: Engineering telemetry strip (core versions, proxy, DNS, failover, view hints)
    let xray_ver = app.xray_ver.as_deref().unwrap_or("");
    let sb_ver = app.singbox_ver.as_deref().unwrap_or("");
    let core_val = if let Some(s) = &app.session {
        match s.backend.as_deref() {
            Some("sing-box+xray") => {
                if xray_ver.is_empty() {
                    "sing-box + Xray".to_string()
                } else {
                    format!("sing-box + Xray {xray_ver}")
                }
            }
            Some("xray") | Some("xray-bridge") => {
                if xray_ver.is_empty() {
                    "Xray-core".to_string()
                } else {
                    format!("Xray {xray_ver}")
                }
            }
            Some("sing-box") => {
                if sb_ver.is_empty() {
                    "sing-box".to_string()
                } else {
                    format!("sing-box {sb_ver}")
                }
            }
            _ if s.kind == Kind::Xray || s.conf.contains("xray") => "Xray-core".to_string(),
            _ => "sing-box".to_string(),
        }
    } else if !sb_ver.is_empty() && !xray_ver.is_empty() {
        format!("sing-box {sb_ver} + Xray {xray_ver}")
    } else if !sb_ver.is_empty() {
        format!("sing-box {sb_ver}")
    } else if !xray_ver.is_empty() {
        format!("Xray {xray_ver}")
    } else {
        "No core installed".to_string()
    };

    let dns_lbl = if app.rules_cfg.presets.fake_dns {
        format!("{}+FakeIP", app.rules_cfg.presets.dns_remote)
    } else {
        format!("{} DoH", app.rules_cfg.presets.dns_remote)
    };
    let failover_lbl = match app.selection_mode {
        SelectionMode::Manual => "Manual",
        SelectionMode::AutoBest => "AutoBest",
        SelectionMode::FallbackGroup => "Fallback",
        SelectionMode::LoadBalanceGroup => "LoadBal",
    };

    let sub_left = if a.width >= 98 {
        Line::from(vec![
            Span::styled(" Engine ", Style::new().fg(p.dim)),
            Span::styled(trunc(&core_val, 26).into_owned(), Style::new().fg(p.cyan)),
            Span::styled("  ·  Proxy ", Style::new().fg(p.dim)),
            Span::styled("127.0.0.1:1080", Style::new().fg(p.fg)),
            Span::styled("  ·  DNS ", Style::new().fg(p.dim)),
            Span::styled(trunc(&dns_lbl, 18).into_owned(), Style::new().fg(p.green)),
        ])
    } else {
        Line::from(vec![
            Span::styled(" Engine ", Style::new().fg(p.dim)),
            Span::styled(trunc(&core_val, 22).into_owned(), Style::new().fg(p.cyan)),
            Span::styled("  ·  :1080", Style::new().fg(p.fg_dim)),
        ])
    };

    let mut sub_right_spans = vec![
        Span::styled("Failover ", Style::new().fg(p.dim)),
        Span::styled(failover_lbl, Style::new().fg(p.fg_bright)),
    ];
    if !app.ip.is_empty() && a.width >= 96 {
        sub_right_spans.push(Span::styled("  ·  Exit ", Style::new().fg(p.dim)));
        sub_right_spans.push(Span::styled(
            format!("{} ", app.ip),
            Style::new().fg(p.green).bold(),
        ));
    } else {
        sub_right_spans.push(Span::raw(" "));
    }
    let sub_right = Line::from(sub_right_spans);

    let rows = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(a);
    render_row0(f, rows[0]);
    let right_len = if a.width >= 96 { 42 } else { 22 };
    let sub_cols =
        Layout::horizontal([Constraint::Min(18), Constraint::Length(right_len)]).split(rows[1]);
    f.render_widget(
        Paragraph::new(sub_left).style(Style::new().bg(p.surface_dark)),
        sub_cols[0],
    );
    f.render_widget(
        Paragraph::new(sub_right)
            .alignment(Alignment::Right)
            .style(Style::new().bg(p.surface_dark)),
        sub_cols[1],
    );
}

fn route_pipeline(
    iface: &str,
    node: &str,
    cipher: &str,
    exit_ip: &str,
    width: usize,
) -> Line<'static> {
    let p = pal();
    let exit = if exit_ip.is_empty() {
        "resolving…"
    } else {
        exit_ip
    };
    if width >= 58 {
        let fixed = 12 + display_width(iface) + display_width(cipher) + display_width(exit) + 12;
        let max_node = width.saturating_sub(fixed).max(8);
        Line::from(vec![
            Span::styled(
                format!(" {iface} "),
                Style::new().fg(p.accent_fg).bg(p.cyan).bold(),
            ),
            Span::styled(" ── ", Style::new().fg(p.border)),
            Span::styled(cipher.to_string(), Style::new().fg(p.purple).bold()),
            Span::styled(" ──▶ ", Style::new().fg(p.border)),
            Span::styled(
                trunc(node, max_node).into_owned(),
                Style::new().fg(p.fg_bright).bold(),
            ),
            Span::styled(" ──▶ ", Style::new().fg(p.border)),
            Span::styled(exit.to_string(), Style::new().fg(p.green).bold()),
        ])
    } else {
        Line::from(vec![
            Span::styled(
                format!(" {iface} "),
                Style::new().fg(p.accent_fg).bg(p.cyan).bold(),
            ),
            Span::styled(" ─▶ ", Style::new().fg(p.border)),
            Span::styled(exit.to_string(), Style::new().fg(p.green).bold()),
        ])
    }
}

pub(crate) fn info(f: &mut Frame, area: Rect, app: &mut App) {
    let p = pal();

    // ── Core Logs view
    if app.show_log {
        let meta = if app.log_paused {
            "PAUSED · z resume · PgUp/Dn scroll"
        } else {
            "LIVE · z pause · PgUp/Dn scroll"
        };
        let blk = panel("Core Logs", meta, app.focused_panel == 2);
        let inner = blk.inner(area);
        f.render_widget(blk, area);
        let inner = inner.inner(Margin::new(1, 0));
        let max_lines = inner.height.max(1) as usize;
        let wrap_w = inner.width.max(1) as usize;
        let lines: Vec<Line> = app
            .logs
            .iter()
            .map(|l| {
                let lower = l.to_lowercase();
                let (tag, col) = if lower.contains("error")
                    || lower.contains("fatal")
                    || lower.contains("panic")
                {
                    (" ERR ", p.red)
                } else if lower.contains("warn") {
                    (" WRN ", p.yellow)
                } else if lower.contains("connected")
                    || lower.contains("ready")
                    || lower.contains("success")
                    || lower.contains("started")
                {
                    (" OK  ", p.green)
                } else if lower.contains("dns")
                    || lower.contains("route")
                    || lower.contains("tun")
                    || lower.contains("inbound")
                {
                    (" NET ", p.cyan)
                } else {
                    (" LOG ", p.fg_dim)
                };
                Line::from(vec![
                    Span::styled(tag, Style::new().fg(col).bg(p.surface).bold()),
                    Span::raw(" "),
                    Span::styled(
                        l.clone(),
                        Style::new().fg(if col == p.red { p.red } else { p.fg }),
                    ),
                ])
            })
            .collect();
        let total_visual: usize = lines
            .iter()
            .map(|line| line.width().max(1).div_ceil(wrap_w))
            .sum();
        let max_scroll = total_visual.saturating_sub(max_lines);
        app.log_scroll = app.log_scroll.min(max_scroll);
        let scroll_top = max_scroll.saturating_sub(app.log_scroll);
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .scroll((scroll_top.min(u16::MAX as usize) as u16, 0)),
            inner,
        );
        if total_visual > max_lines {
            let mut sb_state = ScrollbarState::new(total_visual).position(scroll_top);
            f.render_stateful_widget(
                Scrollbar::new(ScrollbarOrientation::VerticalRight)
                    .thumb_style(Style::new().fg(p.fg_dim))
                    .track_style(Style::new().fg(p.border)),
                inner,
                &mut sb_state,
            );
        }
        return;
    }

    let sel = app.cur();
    let shown = match (&app.session, sel) {
        (Some(s), _) => Some((s.name.clone(), s.kind, s.server.clone())),
        (None, Some(pr)) => Some((pr.name.clone(), pr.kind, pr.server.clone())),
        _ => None,
    };
    let Some((name, kind, server)) = shown else {
        if app.show_flows {
            flows_table(f, area, app);
            return;
        }
        let blk = panel("Telemetry", "No selection", app.focused_panel == 2);
        let inner = blk.inner(area);
        f.render_widget(blk, area);
        f.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(
                    "Select or import a node to inspect telemetry",
                    Style::new().fg(p.fg_dim),
                )),
            ])
            .alignment(Alignment::Center),
            inner,
        );
        return;
    };

    let is_connected = app.session.is_some();
    let cur_p = match &app.session {
        Some(s) => app.profiles.iter().find(|pr| pr.id == s.id).or(sel),
        None => sel,
    };
    let transport_str = cur_p
        .map(|pr| pr.display_transport())
        .unwrap_or_else(|| "—".to_string());
    let (sec_str, is_warn_sec) = if let Some(pr) = cur_p {
        let s_disp = pr.display_security();
        let is_warn = pr.security == vortex_core::model::Security::None;
        (s_disp, is_warn)
    } else {
        ("—".to_string(), false)
    };
    let ep_str = if let Some(port) = cur_p.and_then(|pr| pr.port) {
        if server.ends_with(&format!(":{port}")) {
            server.clone()
        } else {
            format!("{server}:{port}")
        }
    } else {
        server.clone()
    };

    // Compact 2-column telemetry hero card: fits cleanly in 9-10 rows so graphs get generous space!
    let top_h: u16 = if is_warn_sec { 11 } else { 10 }.min(area.height.saturating_sub(8).max(7));
    let parts = Layout::vertical([Constraint::Length(top_h), Constraint::Min(6)]).split(area);

    let card_title = if is_connected {
        "Active Tunnel"
    } else {
        "Node Overview"
    };
    let card_meta = if is_connected {
        if app.op_mode.is_proxy() {
            "PROXY :1080"
        } else {
            "TUN vx0"
        }
    } else {
        "Standby"
    };
    let blk = panel(card_title, card_meta, app.focused_panel == 2);
    let inner = blk.inner(parts[0]).inner(Margin::new(1, 0));
    f.render_widget(blk, parts[0]);

    let top_rows = Layout::vertical([
        Constraint::Length(1), // Pipeline / status banner
        Constraint::Length(1), // Hairline separator
        Constraint::Min(4),    // 2-column KV grid
        Constraint::Length(1), // Action hints / warning
    ])
    .split(inner);

    match &app.session {
        Some(s) => {
            let sec = cur_p
                .map(|pr| pr.display_security())
                .unwrap_or_else(|| "TLS 1.3".into());
            let cipher_tag = if sec.to_ascii_lowercase().contains("reality") {
                "REALITY · TLS 1.3"
            } else if s.kind == Kind::Hy2 || s.kind == Kind::Tuic {
                "QUIC · TLS 1.3"
            } else if sec.to_ascii_lowercase().contains("tls") {
                "TLS 1.3"
            } else {
                "AEAD"
            };
            f.render_widget(
                Paragraph::new(route_pipeline(
                    &s.iface,
                    &s.name,
                    cipher_tag,
                    &app.ip,
                    top_rows[0].width as usize,
                )),
                top_rows[0],
            );
            f.render_widget(
                Paragraph::new(Span::styled(
                    hrule(top_rows[1].width as usize),
                    Style::new().fg(p.border),
                )),
                top_rows[1],
            );

            let cols = Layout::horizontal([Constraint::Percentage(52), Constraint::Percentage(48)])
                .split(top_rows[2]);
            let lw = (cols[0].width as usize).saturating_sub(12).max(8);
            let rw = (cols[1].width as usize).saturating_sub(12).max(8);

            let left_kv = vec![
                kv_row("Target", trunc(&name, lw).into_owned(), p.fg_bright, 9),
                kv_row(
                    "Protocol",
                    format!("{} · {transport_str}", s.kind.tag()),
                    kind_color(s.kind),
                    9,
                ),
                kv_row(
                    "Security",
                    if is_warn_sec {
                        format!("⚠ {sec_str}")
                    } else {
                        sec_str.clone()
                    },
                    if is_warn_sec { p.yellow } else { p.cyan },
                    9,
                ),
                kv_row("Endpoint", trunc(&ep_str, lw).into_owned(), p.fg, 9),
            ];
            let right_kv = vec![
                kv_row(
                    "Exit IP",
                    if app.ip.is_empty() {
                        "resolving…".to_string()
                    } else {
                        trunc(&app.ip, rw).into_owned()
                    },
                    p.green,
                    8,
                ),
                kv_row(
                    "Latency",
                    match app.rtt {
                        Some(ms) => format!("{ms} ms"),
                        None => "probing…".to_string(),
                    },
                    app.rtt.map(ms_color).unwrap_or(p.fg_dim),
                    8,
                ),
                kv_row(
                    "Uptime",
                    fmt_dur(tunnel::now().saturating_sub(s.since)),
                    p.fg,
                    8,
                ),
                kv_row(
                    "Shield",
                    if app.shield_armed {
                        "Armed (kill-switch)"
                    } else {
                        "Off"
                    },
                    if app.shield_armed { p.green } else { p.fg_dim },
                    8,
                ),
            ];
            f.render_widget(Paragraph::new(left_kv), cols[0]);
            f.render_widget(Paragraph::new(right_kv), cols[1]);

            let foot_line = if is_warn_sec {
                Line::from(vec![
                    Span::styled(" ⚠ ", Style::new().fg(p.yellow).bold()),
                    Span::styled(
                        "Unencrypted transport — TLS or Reality recommended",
                        Style::new().fg(p.yellow),
                    ),
                ])
            } else {
                Line::from(vec![
                    Span::styled(" Space ", Style::new().fg(p.accent).bg(p.surface).bold()),
                    Span::styled(" Disconnect  ", Style::new().fg(p.fg_dim)),
                    Span::styled(" f ", Style::new().fg(p.accent).bg(p.surface).bold()),
                    Span::styled(" Flows  ", Style::new().fg(p.fg_dim)),
                    Span::styled(" w ", Style::new().fg(p.accent).bg(p.surface).bold()),
                    Span::styled(" Speed  ", Style::new().fg(p.fg_dim)),
                    Span::styled(" L ", Style::new().fg(p.accent).bg(p.surface).bold()),
                    Span::styled(" Leaks", Style::new().fg(p.fg_dim)),
                ])
            };
            f.render_widget(Paragraph::new(foot_line), top_rows[3]);
        }
        None => {
            let banner = Line::from(vec![
                Span::styled(" DIRECT ", Style::new().fg(p.yellow).bg(p.surface).bold()),
                Span::styled(
                    " Traffic is not tunneled · press ",
                    Style::new().fg(p.fg_dim),
                ),
                Span::styled("Enter", Style::new().fg(p.accent).bold()),
                Span::styled(" to connect", Style::new().fg(p.fg_dim)),
            ]);
            f.render_widget(Paragraph::new(banner), top_rows[0]);
            f.render_widget(
                Paragraph::new(Span::styled(
                    hrule(top_rows[1].width as usize),
                    Style::new().fg(p.border),
                )),
                top_rows[1],
            );

            let cols = Layout::horizontal([Constraint::Percentage(52), Constraint::Percentage(48)])
                .split(top_rows[2]);
            let lw = (cols[0].width as usize).saturating_sub(12).max(8);
            let id = sel.map(|pr| pr.id.as_str()).unwrap_or("");
            let engine_desc = match cur_p.map(|pr| pr.effective_engine()) {
                Some(CoreEngine::Xray) => "sing-box + Xray",
                _ => "sing-box",
            };
            let left_kv = vec![
                kv_row("Target", trunc(&name, lw).into_owned(), p.fg_bright, 9),
                kv_row(
                    "Protocol",
                    format!("{} · {transport_str}", kind.tag()),
                    kind_color(kind),
                    9,
                ),
                kv_row(
                    "Security",
                    if is_warn_sec {
                        format!("⚠ {sec_str}")
                    } else {
                        sec_str.clone()
                    },
                    if is_warn_sec { p.yellow } else { p.cyan },
                    9,
                ),
                kv_row("Endpoint", trunc(&ep_str, lw).into_owned(), p.fg, 9),
            ];
            let right_kv = vec![
                kv_row(
                    "Probe RTT",
                    match app.pings.get(id) {
                        Some(Ping::Ms(ms)) => format!("{ms} ms"),
                        Some(Ping::Timeout) => "timeout".to_string(),
                        None => "not tested".to_string(),
                    },
                    match app.pings.get(id) {
                        Some(Ping::Ms(ms)) => ms_color(*ms),
                        Some(Ping::Timeout) => p.red,
                        None => p.fg_dim,
                    },
                    9,
                ),
                kv_row("Engine", engine_desc, p.cyan, 9),
                kv_row(
                    "Mode",
                    if app.op_mode.is_proxy() {
                        "Proxy (:1080)"
                    } else {
                        "Tunnel (vx0)"
                    },
                    if app.op_mode.is_proxy() {
                        p.yellow
                    } else {
                        p.cyan
                    },
                    9,
                ),
                kv_row(
                    "Shield",
                    if app.shield_armed { "Auto-arm" } else { "Off" },
                    if app.shield_armed { p.green } else { p.fg_dim },
                    9,
                ),
            ];
            f.render_widget(Paragraph::new(left_kv), cols[0]);
            f.render_widget(Paragraph::new(right_kv), cols[1]);

            let action_bar = if is_warn_sec {
                Line::from(vec![
                    Span::styled(" ⚠ ", Style::new().fg(p.yellow).bold()),
                    Span::styled(
                        "No TLS/Reality encryption on this node",
                        Style::new().fg(p.yellow),
                    ),
                ])
            } else {
                Line::from(vec![
                    Span::styled(" Enter ", Style::new().fg(p.accent_fg).bg(p.accent).bold()),
                    Span::styled(" Connect  ", Style::new().fg(p.fg_dim)),
                    Span::styled(" t ", Style::new().fg(p.accent).bg(p.surface).bold()),
                    Span::styled(" Ping  ", Style::new().fg(p.fg_dim)),
                    Span::styled(" i ", Style::new().fg(p.accent).bg(p.surface).bold()),
                    Span::styled(" Recon  ", Style::new().fg(p.fg_dim)),
                    Span::styled(" s ", Style::new().fg(p.accent).bg(p.surface).bold()),
                    Span::styled(" QR", Style::new().fg(p.fg_dim)),
                ])
            };
            f.render_widget(Paragraph::new(action_bar), top_rows[3]);
        }
    }

    // ── Bottom-right pane: Flows / Live Braille Traffic+RTT Graphs / Selected Node Parameters
    if app.show_flows {
        flows_table(f, parts[1], app);
    } else if is_connected {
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

        let mtu_val = app.rules_cfg.presets.tun_mtu;
        let v6_str = if app.rules_cfg.presets.ipv6 {
            "Dual-Stack"
        } else {
            "IPv4"
        };
        let blk = panel(
            "Traffic & Latency",
            &format!("MTU {mtu_val} · {v6_str}"),
            app.focused_panel == 3,
        );
        let inner = blk.inner(parts[1]).inner(Margin::new(1, 0));
        f.render_widget(blk, parts[1]);

        let dn = app.down.last().copied().unwrap_or(0);
        let upn = app.up.last().copied().unwrap_or(0);
        let tot = app
            .last
            .map(|(r, t)| (r.saturating_sub(app.base.0), t.saturating_sub(app.base.1)))
            .unwrap_or((0, 0));

        let mut constraints = vec![Constraint::Length(1), Constraint::Length(1)];
        if split_opt.is_some() {
            constraints.push(Constraint::Length(1));
        }
        // Main Braille RX/TX chart takes priority, followed by RTT header + Braille RTT chart
        constraints.push(Constraint::Min(4));
        if inner.height >= 10 {
            constraints.push(Constraint::Length(1));
            constraints.push(Constraint::Length(3));
        }
        let rows = Layout::vertical(constraints).split(inner);

        let rate_line = if inner.width >= 58 {
            Line::from(vec![
                Span::styled("↓ RX ", Style::new().fg(p.cyan).bold()),
                Span::styled(fmt_rate(dn), Style::new().fg(p.fg_bright).bold()),
                Span::styled(
                    format!("  peak {}", fmt_rate(app.down_peak)),
                    Style::new().fg(p.fg_dim),
                ),
                Span::raw("    "),
                Span::styled("↑ TX ", Style::new().fg(p.purple).bold()),
                Span::styled(fmt_rate(upn), Style::new().fg(p.fg_bright).bold()),
                Span::styled(
                    format!("  peak {}", fmt_rate(app.up_peak)),
                    Style::new().fg(p.fg_dim),
                ),
            ])
        } else {
            Line::from(vec![
                Span::styled("↓ ", Style::new().fg(p.cyan).bold()),
                Span::styled(
                    format!("{}  ", fmt_rate(dn)),
                    Style::new().fg(p.fg_bright).bold(),
                ),
                Span::styled("↑ ", Style::new().fg(p.purple).bold()),
                Span::styled(fmt_rate(upn), Style::new().fg(p.fg_bright).bold()),
            ])
        };

        let tot_line = Line::from(vec![
            Span::styled("Session  ", Style::new().fg(p.dim)),
            Span::styled(format!("↓ {}", fmt_bytes(tot.0)), Style::new().fg(p.cyan)),
            Span::styled("  ·  ", Style::new().fg(p.dim)),
            Span::styled(format!("↑ {}", fmt_bytes(tot.1)), Style::new().fg(p.purple)),
        ]);

        let mut r = 0;
        f.render_widget(Paragraph::new(rate_line), rows[r]);
        r += 1;
        f.render_widget(Paragraph::new(tot_line), rows[r]);
        r += 1;

        if let Some((tcp_pct, udp_pct)) = split_opt {
            let bar_w = (inner.width as usize).saturating_sub(26).clamp(8, 28);
            let mut spans = vec![Span::styled(
                format!("TCP {tcp_pct}% "),
                Style::new().fg(p.cyan).bold(),
            )];
            spans.extend(meter_bar(tcp_pct as f64 / 100.0, bar_w, p.cyan, p.purple));
            spans.push(Span::styled(
                format!(" UDP {udp_pct}%"),
                Style::new().fg(p.purple).bold(),
            ));
            f.render_widget(Paragraph::new(Line::from(spans)), rows[r]);
            r += 1;
        }

        draw_traffic_braille(f, rows[r], &app.down, &app.up, p.cyan, p.purple);
        r += 1;

        if r + 1 < rows.len() {
            let (lo, hi) = (app.rtt_hist.iter().min(), app.rtt_hist.iter().max());
            let cur_rtt = app.rtt.unwrap_or(0);
            let jitter = match (lo, hi) {
                (Some(l), Some(h)) => h.saturating_sub(*l) / 2,
                _ => 0,
            };
            let rtt_line = match (lo, hi) {
                (Some(l), Some(h)) => Line::from(vec![
                    Span::styled("RTT ", Style::new().fg(p.yellow).bold()),
                    Span::styled(
                        format!("{cur_rtt}ms "),
                        Style::new().fg(ms_color(cur_rtt)).bold(),
                    ),
                    Span::styled(
                        format!("· min {l}ms · max {h}ms · jitter ±{jitter}ms"),
                        Style::new().fg(p.fg_dim),
                    ),
                ]),
                _ => Line::from(Span::styled("RTT · probing…", Style::new().fg(p.fg_dim))),
            };
            f.render_widget(Paragraph::new(rtt_line), rows[r]);
            r += 1;
            draw_rtt_braille(f, rows[r], &app.rtt_hist, p.yellow);
        }
    } else {
        let blk = panel(
            "Node Parameters",
            "Parsed Configuration",
            app.focused_panel == 3,
        );
        let inner = blk.inner(parts[1]).inner(Margin::new(1, 0));
        f.render_widget(blk, parts[1]);

        let details = sel.map(store::details).unwrap_or_default();
        let val_w = (inner.width as usize).saturating_sub(16).max(10);
        let mut lines: Vec<Line> = details
            .into_iter()
            .map(|(k, v)| kv_row(k, trunc(&v, val_w).into_owned(), p.fg_bright, 12))
            .collect();

        if inner.height >= 8 {
            let dns_short = if app.rules_cfg.presets.fake_dns {
                format!("{} + FakeIP", app.rules_cfg.presets.dns_remote)
            } else {
                format!("{} (DoH)", app.rules_cfg.presets.dns_remote)
            };
            let active_presets: Vec<&str> = [
                (app.rules_cfg.presets.bypass_lan, "LAN"),
                (app.rules_cfg.presets.block_ads, "Ads"),
                (app.rules_cfg.presets.direct_domestic, "Geo"),
                (app.rules_cfg.presets.tls_fragment, "Frag"),
                (app.rules_cfg.presets.fake_dns, "FakeIP"),
            ]
            .into_iter()
            .filter_map(|(on, lbl)| on.then_some(lbl))
            .collect();

            lines.push(Line::from(Span::styled(
                hrule(inner.width as usize),
                Style::new().fg(p.border),
            )));
            lines.push(kv_row("DNS Policy", dns_short, p.green, 12));
            lines.push(kv_row(
                "Presets",
                if active_presets.is_empty() {
                    "None".to_string()
                } else {
                    active_presets.join(" · ")
                },
                p.accent,
                12,
            ));
        }
        f.render_widget(Paragraph::new(lines), inner);
    }
}
