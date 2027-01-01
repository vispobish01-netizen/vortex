use super::{
    App, fmt_bytes, hrule, kind_color, kv_row, meter_bar, modal_block, ms_color, pad_right, pal,
    panel, trunc,
};
use crate::keymap::{self, ConfirmKind};
use ratatui::{
    prelude::*,
    widgets::{Block, BorderType, Clear, List, ListItem, ListState, Paragraph},
};
use vortex_core::benchmark::SpeedResult;
use vortex_core::model::Profile;
use vortex_core::recon::ReconReport;

pub(crate) fn popup(f: &mut Frame, area: Rect, title: &str, hint: &str, input: &str) {
    let p = pal();
    let w = area.width.min(82);
    let h = 6.min(area.height);
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + area.height.saturating_sub(h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block(title, p.accent);
    let inner = blk.inner(r).inner(Margin::new(1, 0));
    f.render_widget(blk, r);

    let max = (inner.width as usize).saturating_sub(6).max(4);
    let chars: Vec<char> = input.chars().collect();
    let shown: String = chars.iter().skip(chars.len().saturating_sub(max)).collect();
    let lines = vec![
        Line::from(Span::styled(
            trunc(hint, inner.width as usize).into_owned(),
            Style::new().fg(p.fg_dim),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(" › ", Style::new().fg(p.accent).bold()),
            Span::styled(shown, Style::new().fg(p.fg_bright).bold()),
            Span::styled("█", Style::new().fg(p.accent)),
        ]),
        Line::from(vec![
            Span::styled("Enter", Style::new().fg(p.fg_dim).bold()),
            Span::styled(" submit  ·  ", Style::new().fg(p.dim)),
            Span::styled("Ctrl+W", Style::new().fg(p.fg_dim).bold()),
            Span::styled(" del word  ·  ", Style::new().fg(p.dim)),
            Span::styled("Esc", Style::new().fg(p.fg_dim).bold()),
            Span::styled(" cancel", Style::new().fg(p.dim)),
        ]),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

pub(crate) fn confirm_popup(f: &mut Frame, area: Rect, app: &App, kind: ConfirmKind) {
    let p = pal();
    let w = 64.min(area.width);
    let h = match kind {
        ConfirmKind::QuitWhileConnected => 10.min(area.height),
        ConfirmKind::DeleteNode | ConfirmKind::DeleteSub | ConfirmKind::DeleteRule => {
            8.min(area.height)
        }
    };
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + area.height.saturating_sub(h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);

    match kind {
        ConfirmKind::DeleteNode => {
            let Some(prof) = app.cur() else { return };
            let blk = modal_block("Delete Profile", p.red);
            let inner = blk.inner(r).inner(Margin::new(2, 1));
            f.render_widget(blk, r);
            let lines = vec![
                Line::from(Span::styled(
                    "Permanently delete this profile?",
                    Style::new().fg(p.fg_bright).bold(),
                )),
                Line::from(vec![
                    Span::styled("Profile: ", Style::new().fg(p.fg_dim)),
                    Span::styled(
                        trunc(&prof.name, (inner.width as usize).saturating_sub(10)).into_owned(),
                        Style::new().fg(p.yellow).bold(),
                    ),
                ]),
                Line::from(""),
                Line::from(vec![
                    Span::styled(" y ", Style::new().fg(p.accent_fg).bg(p.red).bold()),
                    Span::styled(" Delete   ", Style::new().fg(p.fg)),
                    Span::styled(" n / Esc ", Style::new().fg(p.fg).bg(p.surface).bold()),
                    Span::styled(" Cancel", Style::new().fg(p.fg_dim)),
                ]),
            ];
            f.render_widget(Paragraph::new(lines), inner);
        }
        ConfirmKind::DeleteSub => {
            let sub_name = app
                .subs_list
                .selected()
                .and_then(|i| app.subs.get(i))
                .map_or("Subscription", |s| s.name.as_str());
            let blk = modal_block("Delete Subscription", p.red);
            let inner = blk.inner(r).inner(Margin::new(2, 1));
            f.render_widget(blk, r);
            let lines = vec![
                Line::from(Span::styled(
                    "Remove subscription and all its synced nodes?",
                    Style::new().fg(p.fg_bright).bold(),
                )),
                Line::from(vec![
                    Span::styled("Source: ", Style::new().fg(p.fg_dim)),
                    Span::styled(
                        trunc(sub_name, (inner.width as usize).saturating_sub(10)).into_owned(),
                        Style::new().fg(p.yellow).bold(),
                    ),
                ]),
                Line::from(""),
                Line::from(vec![
                    Span::styled(" y ", Style::new().fg(p.accent_fg).bg(p.red).bold()),
                    Span::styled(" Delete   ", Style::new().fg(p.fg)),
                    Span::styled(" n / Esc ", Style::new().fg(p.fg).bg(p.surface).bold()),
                    Span::styled(" Cancel", Style::new().fg(p.fg_dim)),
                ]),
            ];
            f.render_widget(Paragraph::new(lines), inner);
        }
        ConfirmKind::DeleteRule => {
            let rule_id = app
                .rules_list
                .selected()
                .and_then(|i| app.rules_cfg.custom_rules.get(i))
                .map_or("Rule", |r| r.id.as_str());
            let blk = modal_block("Remove Routing Rule", p.red);
            let inner = blk.inner(r).inner(Margin::new(2, 1));
            f.render_widget(blk, r);
            let lines = vec![
                Line::from(Span::styled(
                    "Remove this custom routing rule?",
                    Style::new().fg(p.fg_bright).bold(),
                )),
                Line::from(vec![
                    Span::styled("Rule: ", Style::new().fg(p.fg_dim)),
                    Span::styled(
                        trunc(rule_id, (inner.width as usize).saturating_sub(8)).into_owned(),
                        Style::new().fg(p.yellow).bold(),
                    ),
                ]),
                Line::from(""),
                Line::from(vec![
                    Span::styled(" y ", Style::new().fg(p.accent_fg).bg(p.red).bold()),
                    Span::styled(" Remove   ", Style::new().fg(p.fg)),
                    Span::styled(" n / Esc ", Style::new().fg(p.fg).bg(p.surface).bold()),
                    Span::styled(" Cancel", Style::new().fg(p.fg_dim)),
                ]),
            ];
            f.render_widget(Paragraph::new(lines), inner);
        }
        ConfirmKind::QuitWhileConnected => {
            let s_name = app
                .session
                .as_ref()
                .map_or("Active Tunnel", |s| s.name.as_str());
            let blk = modal_block("Active Tunnel Running", p.yellow);
            let inner = blk.inner(r).inner(Margin::new(2, 1));
            f.render_widget(blk, r);
            let lines = vec![
                Line::from(vec![
                    Span::styled("Connected to ", Style::new().fg(p.fg_dim)),
                    Span::styled(
                        trunc(s_name, (inner.width as usize).saturating_sub(14)).into_owned(),
                        Style::new().fg(p.fg_bright).bold(),
                    ),
                ]),
                Line::from(Span::styled(
                    "Choose what to do when closing Vortex:",
                    Style::new().fg(p.fg_dim),
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled(" y ", Style::new().fg(p.accent_fg).bg(p.green).bold()),
                    Span::styled(" Disconnect tunnel & quit", Style::new().fg(p.fg_bright)),
                ]),
                Line::from(vec![
                    Span::styled(" b ", Style::new().fg(p.accent_fg).bg(p.purple).bold()),
                    Span::styled(
                        " Quit & keep running in background",
                        Style::new().fg(p.fg_bright),
                    ),
                ]),
                Line::from(vec![
                    Span::styled(" n / Esc ", Style::new().fg(p.fg).bg(p.surface).bold()),
                    Span::styled(" Cancel & stay in Vortex", Style::new().fg(p.fg_dim)),
                ]),
            ];
            f.render_widget(Paragraph::new(lines), inner);
        }
    }
}

pub(crate) fn time_ago(ts: Option<u64>) -> String {
    let Some(ts) = ts else {
        return "never".to_string();
    };
    let diff = vortex_core::tunnel::now().saturating_sub(ts);
    if diff < 60 {
        format!("{diff}s ago")
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86400 {
        format!("{}h ago", diff / 3600)
    } else {
        format!("{}d ago", diff / 86400)
    }
}

pub(crate) fn qr_popup(
    f: &mut Frame,
    area: Rect,
    prof: &Profile,
    qr: &Result<String, String>,
    exported: Option<&str>,
) {
    let p = pal();
    let w = (area.width.saturating_sub(2)).min(94);
    let h = (area.height.saturating_sub(2)).min(32);
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block("Share & QR Export", p.accent);
    let inner = blk.inner(r);
    f.render_widget(blk, r);

    let qr_req_w = 54;
    let chunks = if inner.width >= 75 {
        Layout::horizontal([
            Constraint::Length(qr_req_w.min(inner.width * 55 / 100)),
            Constraint::Min(20),
        ])
        .split(inner)
    } else {
        Layout::vertical([Constraint::Percentage(55), Constraint::Percentage(45)]).split(inner)
    };

    let qr_blk = panel("QR Code", "Scan on mobile", false);
    let qr_inner = qr_blk.inner(chunks[0]);
    f.render_widget(qr_blk, chunks[0]);

    match qr {
        Ok(code) => {
            let lines: Vec<Line> = code
                .lines()
                .map(|l| Line::from(Span::styled(l, Style::new().fg(p.fg_bright).bold())))
                .collect();
            f.render_widget(Paragraph::new(lines), qr_inner);
        }
        Err(e) => {
            let warn = vec![
                Line::from(""),
                Line::from(Span::styled(
                    "Payload exceeds QR size limit",
                    Style::new().fg(p.yellow).bold(),
                )),
                Line::from(""),
                Line::from(Span::styled(e.clone(), Style::new().fg(p.fg_dim))),
                Line::from(""),
                Line::from(Span::styled(
                    "Press [c] to copy raw config or [s] to export to disk.",
                    Style::new().fg(p.fg),
                )),
            ];
            f.render_widget(Paragraph::new(warn), qr_inner);
        }
    }

    let det_blk = panel("Profile Details", prof.kind.tag(), false);
    let det_inner = det_blk.inner(chunks[1]);
    f.render_widget(det_blk, chunks[1]);

    let max_v = (det_inner.width as usize).saturating_sub(14).max(8);
    let mut lines = vec![
        kv_row(
            "Name",
            trunc(&prof.name, max_v).into_owned(),
            p.fg_bright,
            10,
        ),
        kv_row(
            "Protocol",
            format!("{} ({})", prof.kind.tag(), prof.id),
            kind_color(prof.kind),
            10,
        ),
        kv_row(
            "Endpoint",
            trunc(&prof.server, max_v).into_owned(),
            p.fg,
            10,
        ),
    ];

    for (k, v) in crate::share::details(prof) {
        lines.push(kv_row(k, trunc(&v, max_v).into_owned(), p.fg, 10));
    }

    lines.push(Line::from(""));
    if let Some(path) = exported {
        lines.push(kv_row(
            "Exported",
            trunc(path, max_v).into_owned(),
            p.green,
            10,
        ));
    } else {
        lines.push(kv_row("Exported", "Not saved to disk", p.fg_dim, 10));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        hrule(det_inner.width as usize),
        Style::new().fg(p.border),
    )));
    lines.push(Line::from(vec![
        Span::styled(" c ", Style::new().fg(p.accent).bg(p.surface).bold()),
        Span::styled(" Copy to clipboard", Style::new().fg(p.fg)),
    ]));
    lines.push(Line::from(vec![
        Span::styled(" s ", Style::new().fg(p.green).bg(p.surface).bold()),
        Span::styled(" Export file (~/vortex-*.conf)", Style::new().fg(p.fg)),
    ]));
    lines.push(Line::from(vec![
        Span::styled(" Esc ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
        Span::styled(" Close", Style::new().fg(p.fg_dim)),
    ]));

    f.render_widget(Paragraph::new(lines), det_inner);
}

pub(crate) fn subs_popup(
    f: &mut Frame,
    area: Rect,
    list: &mut ListState,
    subs: &[vortex_core::model::Subscription],
) {
    let p = pal();
    let w = (area.width.saturating_sub(4)).min(92);
    let h = (area.height.saturating_sub(4)).min(22);
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block("Subscriptions", p.accent);
    let inner = blk.inner(r).inner(Margin::new(1, 0));
    f.render_widget(blk, r);

    let rows = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(3),
        Constraint::Length(2),
    ])
    .split(inner);

    let header_line = Line::from(vec![
        Span::styled("  #  ", Style::new().fg(p.fg_dim).bold()),
        Span::styled("NAME                    ", Style::new().fg(p.fg_dim).bold()),
        Span::styled("NODES   ", Style::new().fg(p.fg_dim).bold()),
        Span::styled("UPDATED      ", Style::new().fg(p.fg_dim).bold()),
        Span::styled("QUOTA / STATUS", Style::new().fg(p.fg_dim).bold()),
    ]);
    let sep = Line::from(Span::styled(
        hrule(inner.width as usize),
        Style::new().fg(p.border),
    ));
    f.render_widget(Paragraph::new(vec![header_line, sep]), rows[0]);

    if subs.is_empty() {
        let empty_msg = vec![
            Line::from(""),
            Line::from(Span::styled(
                "No subscriptions configured",
                Style::new().fg(p.fg_bright).bold(),
            )),
            Line::from(Span::styled(
                "Press [a] to add a subscription URL (https://...)",
                Style::new().fg(p.fg_dim),
            )),
        ];
        f.render_widget(
            Paragraph::new(empty_msg).alignment(Alignment::Center),
            rows[1],
        );
    } else {
        let items: Vec<ListItem> = subs
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let up = time_ago(s.updated);
                let mut spans = vec![
                    Span::styled(format!(" {:>2}  ", i + 1), Style::new().fg(p.dim)),
                    Span::styled(
                        format!("{} ", pad_right(&s.name, 23)),
                        Style::new().fg(p.fg_bright).bold(),
                    ),
                    Span::styled(format!("{:>4} nodes ", s.count), Style::new().fg(p.green)),
                    Span::styled(format!("{up:<12} "), Style::new().fg(p.fg_dim)),
                ];
                if let Some(ref err) = s.error {
                    spans.push(Span::styled(
                        format!("ERR: {}", trunc(err, 26)),
                        Style::new().fg(p.red),
                    ));
                } else if let Some(tot) = s.total_bytes.filter(|&t| t > 0) {
                    let used = s
                        .upload_bytes
                        .unwrap_or(0)
                        .saturating_add(s.download_bytes.unwrap_or(0));
                    let ratio = (used as f64 / tot as f64).clamp(0.0, 1.0);
                    let bar_col = if ratio > 0.9 {
                        p.red
                    } else if ratio > 0.7 {
                        p.yellow
                    } else {
                        p.cyan
                    };
                    spans.extend(meter_bar(ratio, 8, bar_col, p.border));
                    spans.push(Span::styled(
                        format!(" {}/{}", fmt_bytes(used), fmt_bytes(tot)),
                        Style::new().fg(p.fg),
                    ));
                } else {
                    spans.push(Span::styled(
                        trunc(&s.url, 28).into_owned(),
                        Style::new().fg(p.blue),
                    ));
                }
                ListItem::new(Line::from(spans))
            })
            .collect();

        let list_widget = List::new(items)
            .highlight_style(Style::new().bg(p.selection).fg(p.fg_bright).bold())
            .highlight_symbol("▎ ");
        f.render_stateful_widget(list_widget, rows[1], list);
    }

    let controls = Line::from(vec![
        Span::styled(" Enter/u ", Style::new().fg(p.green).bg(p.surface).bold()),
        Span::styled(" Sync   ", Style::new().fg(p.fg_dim)),
        Span::styled(" s ", Style::new().fg(p.cyan).bg(p.surface).bold()),
        Span::styled(" Sync All   ", Style::new().fg(p.fg_dim)),
        Span::styled(" a ", Style::new().fg(p.yellow).bg(p.surface).bold()),
        Span::styled(" Add   ", Style::new().fg(p.fg_dim)),
        Span::styled(" d ", Style::new().fg(p.red).bg(p.surface).bold()),
        Span::styled(" Delete   ", Style::new().fg(p.fg_dim)),
        Span::styled(" Esc ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
        Span::styled(" Close", Style::new().fg(p.fg_dim)),
    ]);
    f.render_widget(Paragraph::new(vec![Line::from(""), controls]), rows[2]);
}

pub(crate) fn rules_popup(
    f: &mut Frame,
    area: Rect,
    cfg: &vortex_core::routing::RulesConfig,
    state: &mut ListState,
) {
    let p = pal();
    let w = (area.width.saturating_sub(4)).min(94);
    let h = (area.height.saturating_sub(4)).min(24);
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block("Routing & Split Tunneling", p.accent);
    let inner = blk.inner(r).inner(Margin::new(1, 0));
    f.render_widget(blk, r);

    let rows = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(2),
        Constraint::Min(4),
        Constraint::Length(2),
    ])
    .split(inner);

    let chip = |on: bool, label: &str, col: Color| {
        if on {
            Span::styled(
                format!(" ● {label} "),
                Style::new().fg(p.accent_fg).bg(col).bold(),
            )
        } else {
            Span::styled(
                format!(" ○ {label} "),
                Style::new().fg(p.fg_dim).bg(p.surface),
            )
        }
    };
    let preset_line = Line::from(vec![
        Span::styled(" Presets ", Style::new().fg(p.fg_dim)),
        chip(cfg.presets.bypass_lan, "1 LAN", p.green),
        Span::raw(" "),
        chip(cfg.presets.block_ads, "2 Ads", p.red),
        Span::raw(" "),
        chip(cfg.presets.direct_domestic, "3 Geo", p.cyan),
        Span::raw(" "),
        chip(cfg.presets.proxy_all, "4 Global", p.purple),
        Span::raw(" "),
        chip(cfg.presets.tls_fragment, "5 Frag", p.yellow),
        Span::raw(" "),
        chip(cfg.presets.ipv6, "6 IPv6", p.blue),
        Span::raw(" "),
        chip(cfg.presets.fake_dns, "7 FakeIP", p.cyan),
        Span::raw(" "),
        chip(cfg.presets.stealth, "8 Stealth", p.orange),
    ]);
    let preset_sep = Line::from(Span::styled(
        hrule(inner.width as usize),
        Style::new().fg(p.border),
    ));
    f.render_widget(Paragraph::new(vec![preset_line, preset_sep]), rows[0]);

    let header_line = Line::from(vec![
        Span::styled("  ON  #  ", Style::new().fg(p.fg_dim).bold()),
        Span::styled("RULE ID             ", Style::new().fg(p.fg_dim).bold()),
        Span::styled("ACTION     ", Style::new().fg(p.fg_dim).bold()),
        Span::styled("DESCRIPTION / MATCHERS", Style::new().fg(p.fg_dim).bold()),
    ]);
    let col_sep = Line::from(Span::styled(
        hrule(inner.width as usize),
        Style::new().fg(p.border),
    ));
    f.render_widget(Paragraph::new(vec![header_line, col_sep]), rows[1]);

    if cfg.custom_rules.is_empty() {
        let empty_msg = vec![
            Line::from(""),
            Line::from(Span::styled(
                "No custom routing rules configured",
                Style::new().fg(p.fg_bright).bold(),
            )),
            Line::from(Span::styled(
                "Press [a] to add a rule or edit ~/.config/vortex/rules.toml",
                Style::new().fg(p.fg_dim),
            )),
        ];
        f.render_widget(
            Paragraph::new(empty_msg).alignment(Alignment::Center),
            rows[2],
        );
    } else {
        let items: Vec<ListItem> = cfg
            .custom_rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let st_marker = if r.enabled { "●" } else { "○" };
                let st_col = if r.enabled { p.green } else { p.dim };
                let num = format!("{:02} ", i + 1);

                let (act_name, act_col) = match r.action {
                    vortex_core::routing::RuleAction::Proxy => ("PROXY ", p.cyan),
                    vortex_core::routing::RuleAction::Direct => ("DIRECT", p.green),
                    vortex_core::routing::RuleAction::Block => ("BLOCK ", p.red),
                    vortex_core::routing::RuleAction::ProxyGroup => ("GROUP ", p.purple),
                };

                let desc = r
                    .description
                    .as_deref()
                    .unwrap_or(if !r.domains.is_empty() {
                        "Domain matcher"
                    } else if !r.ip_cidrs.is_empty() {
                        "IP/CIDR matcher"
                    } else if !r.process_names.is_empty() {
                        "Process matcher"
                    } else {
                        "Custom policy"
                    });

                let line = Line::from(vec![
                    Span::styled(format!("  {st_marker}  "), Style::new().fg(st_col).bold()),
                    Span::styled(num, Style::new().fg(p.fg_dim)),
                    Span::styled(
                        format!("{} ", pad_right(&r.id, 19)),
                        Style::new().fg(p.fg_bright).bold(),
                    ),
                    Span::styled(
                        format!(" {act_name} "),
                        Style::new().fg(act_col).bg(p.surface).bold(),
                    ),
                    Span::raw("  "),
                    Span::styled(desc.to_string(), Style::new().fg(p.fg_dim)),
                ]);
                ListItem::new(line)
            })
            .collect();

        let list_widget = List::new(items)
            .highlight_style(Style::new().bg(p.selection).fg(p.fg_bright).bold())
            .highlight_symbol("▎ ");
        f.render_stateful_widget(list_widget, rows[2], state);
    }

    let hints = Line::from(vec![
        Span::styled(" 1-8 ", Style::new().fg(p.yellow).bg(p.surface).bold()),
        Span::styled(" Preset  ", Style::new().fg(p.fg_dim)),
        Span::styled(" Space ", Style::new().fg(p.cyan).bg(p.surface).bold()),
        Span::styled(" Toggle  ", Style::new().fg(p.fg_dim)),
        Span::styled(" a ", Style::new().fg(p.green).bg(p.surface).bold()),
        Span::styled(" Add  ", Style::new().fg(p.fg_dim)),
        Span::styled(" d ", Style::new().fg(p.red).bg(p.surface).bold()),
        Span::styled(" Delete  ", Style::new().fg(p.fg_dim)),
        Span::styled(" e ", Style::new().fg(p.purple).bg(p.surface).bold()),
        Span::styled(" Explain  ", Style::new().fg(p.fg_dim)),
        Span::styled(" Esc ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
        Span::styled(" Close", Style::new().fg(p.fg_dim)),
    ]);
    f.render_widget(Paragraph::new(vec![Line::from(""), hints]), rows[3]);
}

/// Shared layout geometry for `ModeSelect` popup so rendering and mouse hit-testing stay pixel-exact.
pub(crate) fn mode_select_layout(area: Rect) -> (Rect, Rect, Rect) {
    let w = (area.width.saturating_sub(4)).min(78);
    let h = (area.height.saturating_sub(4)).min(18);
    let popup_rect = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    let inner = popup_rect.inner(Margin::new(1, 1));
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(5),
        Constraint::Length(5),
        Constraint::Min(1),
        Constraint::Length(2),
    ])
    .split(inner);
    (popup_rect, rows[1], rows[2])
}

pub(crate) fn add_proxy_popup(f: &mut Frame, area: Rect, form: &super::state::ProxyFormState) {
    let p = pal();
    let w = (area.width.saturating_sub(4)).min(66);
    let h = (area.height.saturating_sub(4)).min(17);
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block("Add Proxy (Host & Port)", p.blue);
    let inner = blk.inner(r).inner(Margin::new(2, 1));
    f.render_widget(blk, r);

    let mut scheme_spans = vec![Span::styled(
        format!("{}Type      ", if form.field == 0 { "▸ " } else { "  " }),
        Style::new()
            .fg(if form.field == 0 { p.accent } else { p.fg_dim })
            .bold(),
    )];
    for (idx, sch) in super::state::PROXY_SCHEMES.iter().enumerate() {
        let active = idx == form.scheme_idx;
        let lbl = sch.to_ascii_uppercase();
        scheme_spans.push(Span::styled(
            format!(" {lbl} "),
            if active {
                Style::new().fg(p.accent_fg).bg(p.cyan).bold()
            } else {
                Style::new().fg(p.fg_dim).bg(p.surface)
            },
        ));
        scheme_spans.push(Span::raw(" "));
    }

    let field_row = |idx: usize, label: &str, val: &str, placeholder: &str, masked: bool| {
        let focused = form.field == idx;
        let shown = if val.is_empty() {
            Span::styled(placeholder.to_string(), Style::new().fg(p.dim))
        } else if masked {
            Span::styled(
                "•".repeat(val.chars().count()),
                Style::new().fg(p.fg_bright).bold(),
            )
        } else {
            Span::styled(val.to_string(), Style::new().fg(p.fg_bright).bold())
        };
        let cursor = if focused {
            Span::styled("█", Style::new().fg(p.accent))
        } else {
            Span::raw("")
        };
        Line::from(vec![
            Span::styled(
                format!("{}{label:<10}", if focused { "▸ " } else { "  " }),
                Style::new()
                    .fg(if focused { p.accent } else { p.fg_dim })
                    .bold(),
            ),
            Span::raw(" "),
            shown,
            cursor,
        ])
    };

    let lines = vec![
        Line::from(scheme_spans),
        Line::from(""),
        field_row(
            1,
            "Host / IP",
            &form.host,
            "e.g. 1.2.3.4 or proxy.example.com",
            false,
        ),
        Line::from(""),
        field_row(2, "Port", &form.port, "1080 / 8080 / 443", false),
        Line::from(""),
        field_row(3, "Username", &form.user, "(optional)", false),
        Line::from(""),
        field_row(4, "Password", &form.pass, "(optional)", true),
        Line::from(""),
        field_row(5, "Name", &form.name, "(optional label)", false),
        Line::from(""),
        Line::from(vec![
            Span::styled(" Tab/↑↓ ", Style::new().fg(p.cyan).bg(p.surface).bold()),
            Span::styled(" Field  ", Style::new().fg(p.fg_dim)),
            Span::styled(" ←/→ ", Style::new().fg(p.yellow).bg(p.surface).bold()),
            Span::styled(" Type  ", Style::new().fg(p.fg_dim)),
            Span::styled(" Enter ", Style::new().fg(p.green).bg(p.surface).bold()),
            Span::styled(" Save  ", Style::new().fg(p.fg_dim)),
            Span::styled(" Esc ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
            Span::styled(" Cancel", Style::new().fg(p.fg_dim)),
        ]),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

pub(crate) fn custom_config_menu_popup(f: &mut Frame, area: Rect) {
    let p = pal();
    let w = (area.width.saturating_sub(4)).min(68);
    let h = (area.height.saturating_sub(4)).min(13);
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block("New Custom JSON Config", p.purple);
    let inner = blk.inner(r).inner(Margin::new(2, 1));
    f.render_widget(blk, r);

    let lines = vec![
        Line::from(Span::styled(
            "Create a validated custom config with anti-DPI defaults:",
            Style::new().fg(p.fg_dim),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(" 1 / x ", Style::new().fg(p.accent_fg).bg(p.green).bold()),
            Span::styled("  Xray-core JSON  ", Style::new().fg(p.fg_bright).bold()),
            Span::styled(
                "(REALITY + Fragment + Noise + XHTTP)",
                Style::new().fg(p.fg_dim),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(" 2 / s ", Style::new().fg(p.accent_fg).bg(p.cyan).bold()),
            Span::styled("  sing-box JSON   ", Style::new().fg(p.fg_bright).bold()),
            Span::styled(
                "(uTLS Chrome + Fragment + Record Frag)",
                Style::new().fg(p.fg_dim),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(" v / p ", Style::new().fg(p.accent_fg).bg(p.yellow).bold()),
            Span::styled(
                "  Paste JSON from clipboard",
                Style::new().fg(p.fg_bright).bold(),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(" Esc ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
            Span::styled(" Cancel", Style::new().fg(p.fg_dim)),
        ]),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

pub(crate) fn mode_select_popup(
    f: &mut Frame,
    area: Rect,
    cur_mode: vortex_core::model::OperationalMode,
) {
    let p = pal();
    let (r, tun_rect, proxy_rect) = mode_select_layout(area);
    f.render_widget(Clear, r);
    let blk = modal_block("Operational Mode", p.accent);
    let inner = blk.inner(r);
    f.render_widget(blk, r);

    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(5),
        Constraint::Length(5),
        Constraint::Min(1),
        Constraint::Length(2),
    ])
    .split(inner);

    let sub = Line::from(vec![
        Span::styled(" Choose routing mode: ", Style::new().fg(p.fg_dim)),
        Span::styled("[1/t]", Style::new().fg(p.cyan).bold()),
        Span::styled(" Tunnel   ", Style::new().fg(p.fg)),
        Span::styled("[2/p]", Style::new().fg(p.yellow).bold()),
        Span::styled(" Proxy   ", Style::new().fg(p.fg)),
        Span::styled("[m]", Style::new().fg(p.green).bold()),
        Span::styled(" Toggle", Style::new().fg(p.fg)),
    ]);
    f.render_widget(Paragraph::new(sub), rows[0]);

    let is_tun = cur_mode.is_tunnel();
    let tun_title = if is_tun {
        Line::from(vec![
            Span::styled(" ACTIVE ", Style::new().fg(p.accent_fg).bg(p.cyan).bold()),
            Span::styled(
                "  [1] Tunnel Mode (Full-System VPN)",
                Style::new().fg(p.cyan).bold(),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(" INACTIVE ", Style::new().fg(p.fg_dim).bg(p.surface)),
            Span::styled(
                "  [1] Tunnel Mode (Full-System VPN)",
                Style::new().fg(p.fg_bright).bold(),
            ),
        ])
    };
    let tun_desc = vec![
        tun_title,
        Line::from(Span::styled(
            "   • Whole-system kernel routing via virtual interface (vx0)",
            Style::new().fg(if is_tun { p.fg } else { p.fg_dim }),
        )),
        Line::from(Span::styled(
            "   • Atomic nftables kill-switch, IPv6 isolation & split-horizon DNS",
            Style::new().fg(if is_tun { p.fg } else { p.fg_dim }),
        )),
        Line::from(Span::styled(
            "   • Uses CAP_NET_ADMIN (`vortex setup`) or sudo",
            Style::new().fg(p.fg_dim),
        )),
    ];
    let tun_blk = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(if is_tun { p.cyan } else { p.border }));
    f.render_widget(Paragraph::new(tun_desc).block(tun_blk), tun_rect);

    let is_proxy = cur_mode.is_proxy();
    let proxy_title = if is_proxy {
        Line::from(vec![
            Span::styled(" ACTIVE ", Style::new().fg(p.accent_fg).bg(p.yellow).bold()),
            Span::styled(
                "  [2] Proxy Mode (Local SOCKS5 / HTTP)",
                Style::new().fg(p.yellow).bold(),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(" INACTIVE ", Style::new().fg(p.fg_dim).bg(p.surface)),
            Span::styled(
                "  [2] Proxy Mode (Local SOCKS5 / HTTP)",
                Style::new().fg(p.fg_bright).bold(),
            ),
        ])
    };
    let proxy_desc = vec![
        proxy_title,
        Line::from(Span::styled(
            "   • Mixed SOCKS5 & HTTP listener on 127.0.0.1:1080",
            Style::new().fg(if is_proxy { p.fg } else { p.fg_dim }),
        )),
        Line::from(Span::styled(
            "   • Zero root privileges required — fully unprivileged",
            Style::new().fg(if is_proxy { p.fg } else { p.fg_dim }),
        )),
        Line::from(Span::styled(
            "   • Use with apps, browser extensions, or `eval $(vortex proxy env)`",
            Style::new().fg(p.fg_dim),
        )),
    ];
    let proxy_blk = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(if is_proxy { p.yellow } else { p.border }));
    f.render_widget(Paragraph::new(proxy_desc).block(proxy_blk), proxy_rect);

    let controls = Line::from(vec![
        Span::styled(" 1/t ", Style::new().fg(p.cyan).bg(p.surface).bold()),
        Span::styled(" Tunnel   ", Style::new().fg(p.fg)),
        Span::styled(" 2/p ", Style::new().fg(p.yellow).bg(p.surface).bold()),
        Span::styled(" Proxy   ", Style::new().fg(p.fg)),
        Span::styled(" m/Space ", Style::new().fg(p.green).bg(p.surface).bold()),
        Span::styled(" Toggle   ", Style::new().fg(p.fg)),
        Span::styled(" Esc ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
        Span::styled(" Close", Style::new().fg(p.fg_dim)),
    ]);
    f.render_widget(Paragraph::new(vec![Line::from(""), controls]), rows[4]);
}

pub(crate) fn recon_popup(f: &mut Frame, area: Rect, report_res: &Result<ReconReport, String>) {
    let p = pal();
    let w = (area.width.saturating_sub(2)).min(92);
    let h = (area.height.saturating_sub(2)).min(30);
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block("Deep Node Reconnaissance", p.accent);
    let inner = blk.inner(r).inner(Margin::new(1, 0));
    f.render_widget(blk, r);

    match report_res {
        Err(e) => {
            let lines = vec![
                Line::from(""),
                Line::from(Span::styled(
                    "Reconnaissance probe failed",
                    Style::new().fg(p.red).bold(),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    format!("Error: {e}"),
                    Style::new().fg(p.fg_dim),
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled(" r ", Style::new().fg(p.cyan).bg(p.surface).bold()),
                    Span::styled(" Retry   ", Style::new().fg(p.fg_dim)),
                    Span::styled(" Esc ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
                    Span::styled(" Close", Style::new().fg(p.fg_dim)),
                ]),
            ];
            f.render_widget(Paragraph::new(lines), inner);
        }
        Ok(rep) => {
            let nw = (inner.width as usize).saturating_sub(22).max(10);
            let sep = hrule(inner.width as usize);
            let lines = vec![
                Line::from(vec![
                    Span::styled(" Node      ", Style::new().fg(p.fg_dim)),
                    Span::styled(
                        trunc(&rep.node_name, nw).into_owned(),
                        Style::new().fg(p.fg_bright).bold(),
                    ),
                    Span::styled(
                        format!("  [{}]", rep.kind),
                        Style::new().fg(p.yellow).bold(),
                    ),
                ]),
                Line::from(vec![
                    Span::styled(" Endpoint  ", Style::new().fg(p.fg_dim)),
                    Span::styled(
                        format!("{}:{}", rep.host, rep.port),
                        Style::new().fg(p.fg_bright),
                    ),
                    Span::styled(
                        format!("  ({})", rep.target_endpoint),
                        Style::new().fg(p.fg_dim),
                    ),
                ]),
                Line::from(Span::styled(sep.clone(), Style::new().fg(p.border))),
                kv_row(
                    "Resolved IP",
                    if rep.resolved_ips.is_empty() {
                        "none".into()
                    } else {
                        rep.resolved_ips.join(", ")
                    },
                    p.green,
                    12,
                ),
                kv_row(
                    "Reverse PTR",
                    rep.reverse_dns.as_deref().unwrap_or("none"),
                    p.fg,
                    12,
                ),
                Line::from(Span::styled(sep.clone(), Style::new().fg(p.border))),
                kv_row(
                    "ASN / Org",
                    format!(
                        "{} — {}",
                        rep.asn.as_deref().unwrap_or("N/A"),
                        rep.org.as_deref().unwrap_or("Unknown")
                    ),
                    p.purple,
                    12,
                ),
                kv_row(
                    "Location",
                    format!(
                        "{}, {} ({})",
                        rep.city.as_deref().unwrap_or("?"),
                        rep.country.as_deref().unwrap_or("?"),
                        rep.loc.as_deref().unwrap_or("?")
                    ),
                    p.cyan,
                    12,
                ),
                Line::from(Span::styled(sep.clone(), Style::new().fg(p.border))),
                Line::from(vec![
                    Span::styled(" Latency      ", Style::new().fg(p.fg_dim)),
                    Span::styled(
                        format!(
                            "min {}ms · avg {}ms · max {}ms",
                            rep.rtt_min, rep.rtt_avg, rep.rtt_max
                        ),
                        Style::new().fg(ms_color(rep.rtt_avg)).bold(),
                    ),
                    Span::styled(
                        format!("   jitter ±{}ms", rep.jitter),
                        Style::new().fg(p.yellow).bold(),
                    ),
                ]),
                Line::from(Span::styled(sep.clone(), Style::new().fg(p.border))),
                Line::from(vec![
                    Span::styled(" TLS          ", Style::new().fg(p.fg_dim)),
                    Span::styled(
                        rep.tls_version.as_deref().unwrap_or("none"),
                        Style::new().fg(p.green).bold(),
                    ),
                    Span::styled("  cipher ", Style::new().fg(p.fg_dim)),
                    Span::styled(
                        rep.tls_cipher.as_deref().unwrap_or("N/A"),
                        Style::new().fg(p.cyan).bold(),
                    ),
                ]),
                kv_row(
                    "Cert Subject",
                    trunc(rep.tls_cert_subject.as_deref().unwrap_or("none"), nw).into_owned(),
                    p.fg,
                    12,
                ),
                kv_row(
                    "Cert Issuer",
                    trunc(rep.tls_cert_issuer.as_deref().unwrap_or("none"), nw).into_owned(),
                    p.fg_dim,
                    12,
                ),
                Line::from(Span::styled(sep.clone(), Style::new().fg(p.border))),
                Line::from(vec![
                    Span::styled(" Exit IP      ", Style::new().fg(p.fg_dim)),
                    Span::styled(
                        rep.exit_ip.as_deref().unwrap_or("unavailable"),
                        Style::new().fg(p.green).bold(),
                    ),
                    Span::styled("   CF Colo ", Style::new().fg(p.fg_dim)),
                    Span::styled(
                        rep.exit_colo.as_deref().unwrap_or("N/A"),
                        Style::new().fg(p.purple).bold(),
                    ),
                ]),
                Line::from(Span::styled(sep, Style::new().fg(p.border))),
                Line::from(vec![
                    Span::styled(" r ", Style::new().fg(p.cyan).bg(p.surface).bold()),
                    Span::styled(" Re-probe   ", Style::new().fg(p.fg_dim)),
                    Span::styled(" Esc / q ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
                    Span::styled(" Close", Style::new().fg(p.fg_dim)),
                ]),
            ];
            f.render_widget(Paragraph::new(lines), inner);
        }
    }
}

pub(crate) fn speed_popup(f: &mut Frame, area: Rect, result: Option<&SpeedResult>, running: bool) {
    let p = pal();
    let w = (area.width.saturating_sub(2)).min(80);
    let h = (area.height.saturating_sub(2)).min(18);
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block("Bandwidth Benchmark", p.accent);
    let inner = blk.inner(r).inner(Margin::new(1, 0));
    f.render_widget(blk, r);

    if running {
        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "Running multi-stream throughput benchmark…",
                Style::new().fg(p.yellow).bold(),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "Measuring download, upload, and loaded latency across edge servers (2–5s).",
                Style::new().fg(p.fg_dim),
            )),
        ];
        f.render_widget(Paragraph::new(lines), inner);
        return;
    }

    match result {
        None => {
            let lines = vec![
                Line::from(""),
                Line::from(Span::styled(
                    "Benchmark failed or timed out",
                    Style::new().fg(p.red).bold(),
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled(" r ", Style::new().fg(p.cyan).bg(p.surface).bold()),
                    Span::styled(" Retry   ", Style::new().fg(p.fg_dim)),
                    Span::styled(" Esc ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
                    Span::styled(" Close", Style::new().fg(p.fg_dim)),
                ]),
            ];
            f.render_widget(Paragraph::new(lines), inner);
        }
        Some(res) => {
            let (tier, tier_col) = if res.mbps >= 100.0 {
                ("High throughput", p.green)
            } else if res.mbps >= 50.0 {
                ("High Speed", p.cyan)
            } else if res.mbps >= 15.0 {
                ("Standard Broadband", p.yellow)
            } else {
                ("Congested / Slow", p.red)
            };

            let bar_w = (inner.width as usize).saturating_sub(42).clamp(10, 24);
            let mut dl_spans = vec![Span::styled("  Download   ", Style::new().fg(p.fg_dim))];
            dl_spans.extend(meter_bar(res.mbps / 200.0, bar_w, p.green, p.border));
            dl_spans.push(Span::styled(
                format!("  {:.2} Mbps", res.mbps),
                Style::new().fg(p.green).bold(),
            ));
            dl_spans.push(Span::styled(
                format!(" ({:.2} MB/s)", res.mbs),
                Style::new().fg(p.fg_dim),
            ));

            let mut ul_spans = vec![Span::styled("  Upload     ", Style::new().fg(p.fg_dim))];
            match (res.upload_mbps, res.upload_mbs) {
                (Some(u_mbps), Some(u_mbs)) => {
                    ul_spans.extend(meter_bar(u_mbps / 100.0, bar_w, p.purple, p.border));
                    ul_spans.push(Span::styled(
                        format!("  {u_mbps:.2} Mbps"),
                        Style::new().fg(p.purple).bold(),
                    ));
                    ul_spans.push(Span::styled(
                        format!(" ({u_mbs:.2} MB/s)"),
                        Style::new().fg(p.fg_dim),
                    ));
                }
                _ => {
                    ul_spans.push(Span::styled("—", Style::new().fg(p.fg_dim)));
                }
            }

            let lines = vec![
                Line::from(""),
                Line::from(dl_spans),
                Line::from(ul_spans),
                Line::from(""),
                kv_row(
                    "Loaded RTT",
                    match res.loaded_latency_ms {
                        Some(ms) => format!("{ms} ms (under load)"),
                        None => "—".to_string(),
                    },
                    res.loaded_latency_ms.map_or(p.fg_dim, ms_color),
                    12,
                ),
                kv_row(
                    "Transferred",
                    format!("{} in {:.2}s", fmt_bytes(res.bytes), res.duration_secs),
                    p.fg_bright,
                    12,
                ),
                kv_row("Evaluation", tier, tier_col, 12),
                Line::from(""),
                Line::from(Span::styled(
                    hrule(inner.width as usize),
                    Style::new().fg(p.border),
                )),
                Line::from(vec![
                    Span::styled(" r / Enter ", Style::new().fg(p.cyan).bg(p.surface).bold()),
                    Span::styled(" Re-run   ", Style::new().fg(p.fg_dim)),
                    Span::styled(" Esc / q ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
                    Span::styled(" Close", Style::new().fg(p.fg_dim)),
                ]),
            ];
            f.render_widget(Paragraph::new(lines), inner);
        }
    }
}

pub(crate) fn help(f: &mut Frame, area: Rect, scroll: &mut usize) {
    let p = pal();
    let entries = keymap::HELP_ENTRIES;
    let h = ((entries.len() + 12) as u16).min(area.height.saturating_sub(2));
    let w = 78.min(area.width.saturating_sub(4));
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block("Keyboard Shortcuts  (j/k scroll · Esc close)", p.accent);
    let inner = blk.inner(r).inner(Margin::new(1, 1));
    f.render_widget(blk, r);

    let mut lines = vec![];
    let mut last_cat = "";
    for entry in entries {
        if entry.category != last_cat && inner.height >= 16 {
            if !last_cat.is_empty() {
                lines.push(Line::from(""));
            }
            lines.push(Line::from(Span::styled(
                format!(" {}", entry.category),
                Style::new().fg(p.accent).bold(),
            )));
            last_cat = entry.category;
        }
        let is_primary = entry.key.contains("Enter") || entry.key.contains("Space");
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {:<14} ", entry.key),
                Style::new()
                    .fg(if is_primary { p.green } else { p.cyan })
                    .bold(),
            ),
            Span::styled(entry.description, Style::new().fg(p.fg)),
        ]));
    }
    let max_offset = lines.len().saturating_sub(inner.height as usize);
    *scroll = (*scroll).min(max_offset);
    f.render_widget(Paragraph::new(lines).scroll((*scroll as u16, 0)), inner);
}

pub(crate) fn command_palette_popup(f: &mut Frame, area: Rect, input: &str) {
    let p = pal();
    let w = area.width.saturating_sub(4).min(84);
    let h = 20.min(area.height);
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + area.height.saturating_sub(h) / 3,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block("Command Palette", p.accent);
    let inner = blk.inner(r).inner(Margin::new(1, 1));
    f.render_widget(blk, r);

    let cmds = [
        ("connect <node>", "Switch to matching node"),
        ("mode tunnel | proxy", "Switch operational mode"),
        ("shield on | off", "Arm or disarm kill-switch"),
        (
            "failover manual|auto|fallback|lb",
            "Set auto-failover strategy",
        ),
        (
            "rule add <domain>|app:<name>",
            "Add direct bypass routing rule",
        ),
        ("explain <host>", "Simulate routing decision"),
        (
            "custom [xray|sing-box]",
            "Create custom anti-DPI JSON in $EDITOR",
        ),
        (
            "proxy add <host:port> [type]",
            "Add SOCKS5/HTTP proxy directly",
        ),
        ("edit [--json]", "Edit selected node/JSON in $EDITOR"),
        (
            "stealth on | off",
            "Toggle heavy-censorship anti-DPI preset",
        ),
        (
            "theme [auto|tokyo|catppuccin|ansi]",
            "Switch or reload TUI theme",
        ),
        ("leaks / analytics", "Leak audit or traffic stats"),
        (
            "core [version|update|doctor]",
            "Inspect or update Xray/sing-box core",
        ),
        ("quit", "Exit TUI"),
    ];
    let q = input.trim().to_ascii_lowercase();
    let mut lines = vec![
        Line::from(vec![
            Span::styled(" :", Style::new().fg(p.accent).bold()),
            Span::styled(input.to_string(), Style::new().fg(p.fg_bright).bold()),
            Span::styled("█", Style::new().fg(p.accent)),
        ]),
        Line::from(Span::styled(
            hrule(inner.width as usize),
            Style::new().fg(p.border),
        )),
    ];
    for (cmd, desc) in cmds {
        if q.is_empty() || cmd.contains(&q) || desc.to_ascii_lowercase().contains(&q) {
            lines.push(Line::from(vec![
                Span::styled(format!("  {cmd:<34}"), Style::new().fg(p.cyan).bold()),
                Span::styled(desc, Style::new().fg(p.fg_dim)),
            ]));
        }
    }
    f.render_widget(Paragraph::new(lines), inner);
}

pub(crate) fn leaks_popup(
    f: &mut Frame,
    area: Rect,
    report: Option<&vortex_core::model::LeakReport>,
    running: bool,
) {
    let p = pal();
    let w = area.width.saturating_sub(2).min(90);
    let h = area.height.saturating_sub(2).min(24);
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block("Leak Audit (IP · DNS · IPv6 · WebRTC)", p.accent);
    let inner = blk.inner(r).inner(Margin::new(1, 1));
    f.render_widget(blk, r);

    if running {
        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "Running DNS, IPv6, STUN/WebRTC & exit IP audit…",
                Style::new().fg(p.yellow).bold(),
            )),
        ];
        f.render_widget(Paragraph::new(lines), inner);
        return;
    }

    let Some(rep) = report else {
        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "Press [r] to run leak audit or [b] to capture ISP baseline IP.",
                Style::new().fg(p.fg_dim),
            )),
        ];
        f.render_widget(Paragraph::new(lines), inner);
        return;
    };

    let status_col = if rep.is_secure { p.green } else { p.yellow };
    let mut lines = vec![
        kv_row("Summary", &rep.details, status_col, 10),
        Line::from(vec![
            Span::styled(" ISP Base  ", Style::new().fg(p.fg_dim)),
            Span::styled(&rep.real_ip, Style::new().fg(p.fg)),
            Span::styled("    Exit IP  ", Style::new().fg(p.fg_dim)),
            Span::styled(&rep.exit_ip, Style::new().fg(p.green).bold()),
        ]),
        Line::from(Span::styled(
            hrule(inner.width as usize),
            Style::new().fg(p.border),
        )),
    ];
    for c in &rep.checks {
        let (mark, col) = if c.passed {
            (" PASS ", p.green)
        } else {
            (" FAIL ", p.red)
        };
        lines.push(Line::from(vec![
            Span::styled(mark, Style::new().fg(p.accent_fg).bg(col).bold()),
            Span::raw(" "),
            Span::styled(
                format!("{} ", pad_right(&c.name, 22)),
                Style::new().fg(p.fg_bright).bold(),
            ),
            Span::styled(
                trunc(&c.details, (inner.width as usize).saturating_sub(34)).into_owned(),
                Style::new().fg(p.fg_dim),
            ),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(" r ", Style::new().fg(p.cyan).bg(p.surface).bold()),
        Span::styled(" Re-run   ", Style::new().fg(p.fg_dim)),
        Span::styled(" b ", Style::new().fg(p.yellow).bg(p.surface).bold()),
        Span::styled(" Refresh Baseline   ", Style::new().fg(p.fg_dim)),
        Span::styled(" Esc / q ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
        Span::styled(" Close", Style::new().fg(p.fg_dim)),
    ]));
    f.render_widget(Paragraph::new(lines), inner);
}

pub(crate) fn analytics_popup(
    f: &mut Frame,
    area: Rect,
    history: &vortex_core::history::TrafficHistory,
    subs: &[vortex_core::model::Subscription],
    selection_mode: vortex_core::probe::SelectionMode,
) {
    let p = pal();
    let w = area.width.saturating_sub(2).min(92);
    let h = area.height.saturating_sub(2).min(26);
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let blk = modal_block("Bandwidth Analytics & Quotas", p.accent);
    let inner = blk.inner(r).inner(Margin::new(1, 1));
    f.render_widget(blk, r);

    let mut lines = vec![
        Line::from(vec![
            Span::styled(" Total Traffic  ", Style::new().fg(p.fg_dim)),
            Span::styled(
                format!(
                    "↓ {}   ↑ {}",
                    fmt_bytes(history.total_rx),
                    fmt_bytes(history.total_tx)
                ),
                Style::new().fg(p.green).bold(),
            ),
            Span::styled(
                format!("   Failover: {selection_mode:?}"),
                Style::new().fg(p.purple).bold(),
            ),
        ]),
        Line::from(Span::styled(
            hrule(inner.width as usize),
            Style::new().fg(p.border),
        )),
        Line::from(Span::styled(
            " Top Nodes by Traffic",
            Style::new().fg(p.accent).bold(),
        )),
    ];

    let top_nodes = history.node_totals();
    if top_nodes.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No per-node traffic recorded yet.",
            Style::new().fg(p.fg_dim),
        )));
    } else {
        let max_tot = top_nodes
            .iter()
            .map(|(_, rx, tx)| rx.saturating_add(*tx))
            .max()
            .unwrap_or(1)
            .max(1);
        for (name, rx, tx) in top_nodes.iter().take(6) {
            let ratio = rx.saturating_add(*tx) as f64 / max_tot as f64;
            let mut row = vec![Span::styled(
                format!("  {} ", pad_right(name, 22)),
                Style::new().fg(p.fg_bright).bold(),
            )];
            row.extend(meter_bar(ratio, 12, p.cyan, p.border));
            row.push(Span::styled(
                format!("  ↓ {:<9}", fmt_bytes(*rx)),
                Style::new().fg(p.cyan),
            ));
            row.push(Span::styled(
                format!(" ↑ {:<9}", fmt_bytes(*tx)),
                Style::new().fg(p.purple),
            ));
            lines.push(Line::from(row));
        }
    }

    lines.push(Line::from(Span::styled(
        hrule(inner.width as usize),
        Style::new().fg(p.border),
    )));
    lines.push(Line::from(Span::styled(
        " Subscription Quotas",
        Style::new().fg(p.accent).bold(),
    )));

    if subs.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No subscriptions registered.",
            Style::new().fg(p.fg_dim),
        )));
    } else {
        for s in subs.iter().take(5) {
            let mut row = vec![Span::styled(
                format!("  {} ", pad_right(&s.name, 22)),
                Style::new().fg(p.fg_bright).bold(),
            )];
            match s.total_bytes {
                Some(tot) if tot > 0 => {
                    let used = s
                        .upload_bytes
                        .unwrap_or(0)
                        .saturating_add(s.download_bytes.unwrap_or(0));
                    let ratio = (used as f64 / tot as f64).clamp(0.0, 1.0);
                    let pct = (ratio * 100.0).round();
                    row.extend(meter_bar(ratio, 12, p.yellow, p.border));
                    row.push(Span::styled(
                        format!("  {} / {} ({pct:.0}%)", fmt_bytes(used), fmt_bytes(tot)),
                        Style::new().fg(p.yellow),
                    ));
                }
                _ => {
                    row.push(Span::styled(
                        format!("{} nodes (quota n/a)", s.count),
                        Style::new().fg(p.fg_dim),
                    ));
                }
            }
            lines.push(Line::from(row));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(" Esc / q ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
        Span::styled(" Close", Style::new().fg(p.fg_dim)),
    ]));
    f.render_widget(Paragraph::new(lines), inner);
}
