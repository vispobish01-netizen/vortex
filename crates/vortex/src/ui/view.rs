use super::matrix::profiles;
use super::modals::{
    add_proxy_popup, analytics_popup, command_palette_popup, confirm_popup,
    custom_config_menu_popup, help, leaks_popup, mode_select_popup, popup, qr_popup, recon_popup,
    rules_popup, speed_popup, subs_popup,
};
use super::state::App;
use super::telemetry::{header, info};
use super::theme::{pal, trunc};
use crate::keymap::{ConfirmKind, Mode};
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Style, Stylize},
    text::{Line, Span},
    widgets::Paragraph,
};
use vortex_core::model::OperationalMode;

pub(crate) fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    app.last_area = area;

    // Guard tiny terminals cleanly so widgets never overlap or panic.
    if area.width < 52 || area.height < 14 {
        let p = pal();
        let msg = vec![
            Line::from(Span::styled("VORTEX", Style::new().fg(p.cyan).bold())),
            Line::from(Span::styled(
                format!("Terminal too small ({}x{})", area.width, area.height),
                Style::new().fg(p.yellow),
            )),
            Line::from(Span::styled(
                "Minimum required: 52x14",
                Style::new().fg(p.fg_dim),
            )),
        ];
        f.render_widget(Paragraph::new(msg).alignment(Alignment::Center), area);
        return;
    }

    let header_h = if area.height >= 16 { 2 } else { 1 };
    let footer_h = 1;
    let rows = Layout::vertical([
        Constraint::Length(header_h),
        Constraint::Min(3),
        Constraint::Length(footer_h),
    ])
    .split(area);

    header(f, rows[0], app);
    if area.width >= 84 {
        let cols = Layout::horizontal([Constraint::Percentage(44), Constraint::Percentage(56)])
            .split(rows[1]);
        profiles(f, cols[0], app);
        info(f, cols[1], app);
    } else if app.show_log || app.show_flows || app.focused_panel != 1 {
        app.list_inner_area = Rect::default();
        info(f, rows[1], app);
    } else {
        profiles(f, rows[1], app);
    }
    footer(f, rows[2], app);

    let mode = app.mode.clone();
    match &mode {
        Mode::Add(s) => popup(
            f,
            area,
            "Import Profile, Proxy, or Subscription",
            "host:port · socks5:// · http:// · t.me/socks · VLESS/VMess/Trojan/SS/Hy2 · JSON · Sub URL",
            s,
        ),
        Mode::Edit(s) => popup(
            f,
            area,
            "Rename Profile",
            "Enter a new display name for this profile",
            s,
        ),
        Mode::CommandPalette(s) => command_palette_popup(f, area, s),
        Mode::RuleAdd(s) => popup(
            f,
            area,
            "Add Routing Rule",
            "domain (example.com) · direct:domain · block:domain · app:firefox",
            s,
        ),
        Mode::RuleExplain(s) => popup(
            f,
            area,
            "Explain Route",
            "Enter a domain, IPv4/IPv6 address, or process name (e.g. youtube.com)",
            s,
        ),
        Mode::Confirm(kind) => confirm_popup(f, area, app, *kind),
        Mode::Help => help(f, area, &mut app.help_scroll),
        Mode::Qr => {
            if let Some(p) = &app.qr_profile
                && let Some(qr) = &app.qr_code
            {
                qr_popup(f, area, p, qr, app.qr_exported.as_deref());
            }
        }
        Mode::Subs => subs_popup(f, area, &mut app.subs_list, &app.subs),
        Mode::Recon => {
            if let Some(res) = &app.recon_report {
                recon_popup(f, area, res);
            }
        }
        Mode::Speed => speed_popup(f, area, app.speed_result.as_ref(), app.speed_running),
        Mode::Rules => rules_popup(f, area, &app.rules_cfg, &mut app.rules_list),
        Mode::ModeSelect => mode_select_popup(f, area, app.op_mode),
        Mode::CustomConfigMenu => custom_config_menu_popup(f, area),
        Mode::AddProxy => add_proxy_popup(f, area, &app.proxy_form),
        Mode::Leaks => leaks_popup(f, area, app.leak_report.as_ref(), app.leak_running),
        Mode::Analytics => {
            analytics_popup(f, area, &app.history_cache, &app.subs, app.selection_mode);
        }
        _ => {}
    }
}

pub(crate) fn footer(f: &mut Frame, a: Rect, app: &App) {
    if a.height == 0 {
        return;
    }
    let p = pal();
    if let Some((m, ok, _)) = &app.toast {
        let (badge, col) = if *ok {
            (" ✓ ", p.green)
        } else {
            (" ✕ ", p.red)
        };
        let msg = trunc(m, (a.width as usize).saturating_sub(6)).into_owned();
        let line = Line::from(vec![
            Span::styled(badge, Style::new().fg(p.accent_fg).bg(col).bold()),
            Span::raw(" "),
            Span::styled(msg, Style::new().fg(col).bold()),
        ]);
        f.render_widget(Paragraph::new(line), a);
        return;
    }
    match &app.mode {
        Mode::Search(q) => {
            let line = Line::from(vec![
                Span::styled(" SEARCH ", Style::new().fg(p.accent_fg).bg(p.accent).bold()),
                Span::styled(format!(" \"{q}\"█  "), Style::new().fg(p.fg_bright).bold()),
                Span::styled(" Enter ", Style::new().fg(p.accent).bg(p.surface).bold()),
                Span::styled(" keep  ", Style::new().fg(p.fg_dim)),
                Span::styled(" Esc ", Style::new().fg(p.fg_dim).bg(p.surface).bold()),
                Span::styled(" clear", Style::new().fg(p.fg_dim)),
            ]);
            f.render_widget(Paragraph::new(line), a);
        }
        Mode::Confirm(
            ConfirmKind::DeleteNode | ConfirmKind::DeleteSub | ConfirmKind::DeleteRule,
        ) => {
            let label = match app.mode {
                Mode::Confirm(ConfirmKind::DeleteSub) => "delete subscription",
                Mode::Confirm(ConfirmKind::DeleteRule) => "remove rule",
                _ => "delete profile",
            };
            let line = Line::from(vec![
                Span::styled(" CONFIRM ", Style::new().fg(p.accent_fg).bg(p.red).bold()),
                Span::raw(" "),
                Span::styled(" y ", Style::new().fg(p.green).bg(p.surface).bold()),
                Span::styled(format!(" {label}  "), Style::new().fg(p.fg_dim)),
                Span::styled(" n/Esc ", Style::new().fg(p.red).bg(p.surface).bold()),
                Span::styled(" cancel", Style::new().fg(p.fg_dim)),
            ]);
            f.render_widget(Paragraph::new(line), a);
        }
        Mode::Confirm(ConfirmKind::QuitWhileConnected) => {
            let line = Line::from(vec![
                Span::styled(
                    " TUNNEL ACTIVE ",
                    Style::new().fg(p.accent_fg).bg(p.yellow).bold(),
                ),
                Span::raw(" "),
                Span::styled(" y ", Style::new().fg(p.green).bg(p.surface).bold()),
                Span::styled(" disconnect & quit  ", Style::new().fg(p.fg_dim)),
                Span::styled(" b ", Style::new().fg(p.purple).bg(p.surface).bold()),
                Span::styled(" keep in background  ", Style::new().fg(p.fg_dim)),
                Span::styled(" n/Esc ", Style::new().fg(p.red).bg(p.surface).bold()),
                Span::styled(" cancel", Style::new().fg(p.fg_dim)),
            ]);
            f.render_widget(Paragraph::new(line), a);
        }
        _ => {
            let is_connected = app.session.is_some();
            let space_desc = if is_connected {
                "Disconnect"
            } else {
                "Connect"
            };
            let mode_desc = match app.op_mode {
                OperationalMode::Tunnel => "Mode:TUN",
                OperationalMode::Proxy => "Mode:PROXY",
            };
            let hints: Vec<(&str, &str)> = if a.width >= 116 {
                vec![
                    ("Enter", "Connect"),
                    ("Space", space_desc),
                    ("m", mode_desc),
                    ("K", "Shield"),
                    ("f", "Flows"),
                    ("R", "Rules"),
                    ("S", "Subs"),
                    ("l", "Logs"),
                    (":", "Cmd"),
                    ("?", "Help"),
                    ("q", "Quit"),
                ]
            } else {
                vec![
                    ("Enter", "Connect"),
                    ("m", mode_desc),
                    ("K", "Shield"),
                    ("f", "Flows"),
                    (":", "Cmd"),
                    ("?", "Help"),
                    ("q", "Quit"),
                ]
            };

            let mut spans = vec![Span::raw(" ")];
            for (k, d) in hints {
                spans.push(Span::styled(
                    format!(" {k} "),
                    Style::new().fg(p.accent).bg(p.surface).bold(),
                ));
                spans.push(Span::styled(format!(" {d}  "), Style::new().fg(p.fg_dim)));
            }
            f.render_widget(Paragraph::new(Line::from(spans)), a);
        }
    }
}
