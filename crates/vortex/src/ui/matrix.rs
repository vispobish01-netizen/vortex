use super::{
    App, SPIN, SortMode, TransportFilter, display_width, kind_badge, kind_color, pad_right, pal,
    panel, spaces, trunc,
};
use crate::fmt::detect_country_flag;
use crate::keymap::Mode;
use ratatui::{
    prelude::*,
    widgets::{List, ListItem, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState},
};
use vortex_core::ping::Ping;

fn starts_with_flag_emoji(name: &str) -> bool {
    let mut chars = name.trim().chars();
    matches!(
        (chars.next(), chars.next()),
        (Some(c1), Some(c2))
            if ('\u{1F1E6}'..='\u{1F1FF}').contains(&c1)
                && ('\u{1F1E6}'..='\u{1F1FF}').contains(&c2)
    )
}

pub(crate) fn ping_cell(app: &App, id: &str) -> Span<'static> {
    let p = pal();
    if app.pending.contains(id) {
        let sp = SPIN[(app.busy_since.elapsed().as_millis() / 90) as usize % SPIN.len()];
        return Span::styled(format!("  {sp} probe "), Style::new().fg(p.accent).bold());
    }
    match app.pings.get(id) {
        Some(Ping::Ms(ms)) => {
            let (bars, col) = if *ms < 80 {
                ("▂▄▆█", p.green)
            } else if *ms < 160 {
                ("▂▄▆ ", p.cyan)
            } else if *ms < 280 {
                ("▂▄  ", p.yellow)
            } else if *ms < 450 {
                ("▂   ", p.orange)
            } else {
                ("▁   ", p.red)
            };
            Span::styled(format!("{bars} {ms:>3}ms"), Style::new().fg(col).bold())
        }
        Some(Ping::Timeout) => Span::styled("  ✕ timeout", Style::new().fg(p.red).bold()),
        None => Span::styled("    — ms   ", Style::new().fg(p.dim)),
    }
}

pub(crate) fn profiles(f: &mut Frame, area: Rect, app: &mut App) {
    let p = pal();
    let is_focused = app.focused_panel == 1;

    let mut meta_parts: Vec<String> = vec![format!("{} nodes", app.view.len())];
    match app.sort_mode {
        SortMode::Name => {}
        SortMode::Latency => meta_parts.push("↑RTT".into()),
        SortMode::Transport => meta_parts.push("Transport".into()),
    }
    if app.transport_filter != TransportFilter::All {
        meta_parts.push(app.transport_filter.label().into());
    }
    let meta = meta_parts.join(" · ");

    let blk = panel("Nodes", &meta, is_focused);
    let inner = blk.inner(area);
    f.render_widget(blk, area);

    let search_active = matches!(app.mode, Mode::Search(_)) || !app.filter.is_empty();
    let (search_area, list_area) = if search_active && inner.height >= 4 {
        let split = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).split(inner);
        (Some(split[0]), split[1])
    } else {
        (None, inner)
    };

    if let Some(sa) = search_area {
        let query = match &app.mode {
            Mode::Search(q) => q.as_str(),
            _ => app.filter.as_str(),
        };
        let cursor = if matches!(app.mode, Mode::Search(_)) {
            "█"
        } else {
            ""
        };
        let bar = Line::from(vec![
            Span::styled(" / ", Style::new().fg(p.accent).bold()),
            Span::styled(
                format!("{query}{cursor}"),
                Style::new().fg(p.fg_bright).bold(),
            ),
            Span::styled(
                format!("  ({}/{})", app.view.len(), app.profiles.len()),
                Style::new().fg(p.fg_dim),
            ),
        ]);
        f.render_widget(Paragraph::new(bar).style(Style::new().bg(p.surface)), sa);
    }

    app.list_inner_area = list_area;

    if app.view.is_empty() {
        let msg = if app.profiles.is_empty() {
            vec![
                Line::from(""),
                Line::from(Span::styled(
                    "No profiles yet",
                    Style::new().fg(p.fg_bright).bold(),
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled("a", Style::new().fg(p.accent).bold()),
                    Span::styled(
                        "  Import link, JSON, YAML, or subscription",
                        Style::new().fg(p.fg_dim),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("v", Style::new().fg(p.accent).bold()),
                    Span::styled(
                        "  Paste link or QR from clipboard",
                        Style::new().fg(p.fg_dim),
                    ),
                ]),
            ]
        } else {
            vec![
                Line::from(""),
                Line::from(Span::styled(
                    "No nodes match current filter",
                    Style::new().fg(p.yellow).bold(),
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled("Esc", Style::new().fg(p.accent).bold()),
                    Span::styled("  Clear search  ·  ", Style::new().fg(p.fg_dim)),
                    Span::styled("p", Style::new().fg(p.accent).bold()),
                    Span::styled("  Reset transport filter", Style::new().fg(p.fg_dim)),
                ]),
            ]
        };
        f.render_widget(Paragraph::new(msg).alignment(Alignment::Center), list_area);
        return;
    }

    let w = (list_area.width as usize).saturating_sub(3); // highlight symbol + scrollbar margin
    let active = app.session.as_ref().map(|s| s.id.clone());
    let show_transport = f.area().width >= 106;
    let transport_col_w: usize = if show_transport { 12 } else { 0 };
    // dot(2) + flag(3) + space(1) + ping(11) + space(1) + badge(5) + [space(1) + transport(11)]
    let fixed_w: usize = 2 + 3 + 1 + 11 + 1 + 5 + transport_col_w;

    let items: Vec<ListItem> = app
        .view
        .iter()
        .map(|&i| {
            let prof = &app.profiles[i];
            let on = active.as_deref() == Some(prof.id.as_str());
            let has_leading_flag = starts_with_flag_emoji(&prof.name);
            let flag_str = if has_leading_flag {
                String::new()
            } else {
                format!("{} ", detect_country_flag(&prof.name))
            };
            let flag_w: usize = if has_leading_flag { 0 } else { 3 };
            let nw = w
                .saturating_sub(fixed_w.saturating_sub(3usize - flag_w))
                .max(6);
            let name = trunc(&prof.name, nw);
            let pad = nw.saturating_sub(display_width(&name));

            let mut spans = vec![Span::styled(
                if on { "● " } else { "○ " },
                Style::new().fg(if on { p.green } else { p.dim }).bold(),
            )];
            if !flag_str.is_empty() {
                spans.push(Span::raw(flag_str));
            }
            spans.push(Span::styled(
                name.into_owned(),
                Style::new()
                    .fg(if on { p.green } else { p.fg_bright })
                    .bold(),
            ));
            spans.push(Span::raw(spaces(pad + 1)));
            spans.push(ping_cell(app, &prof.id));
            spans.push(Span::raw(" "));
            spans.push(Span::styled(
                kind_badge(prof.kind),
                Style::new().fg(kind_color(prof.kind)).bold(),
            ));
            if show_transport {
                spans.push(Span::raw(" "));
                let tr_label = if matches!(
                    prof.payload_kind,
                    vortex_core::model::ProfilePayloadKind::CustomConfig
                        | vortex_core::model::ProfilePayloadKind::CustomOutbound
                ) {
                    format!("CFG·{}", prof.display_transport())
                } else {
                    prof.display_transport()
                };
                spans.push(Span::styled(
                    pad_right(&tr_label, 11),
                    Style::new().fg(
                        if prof.payload_kind == vortex_core::model::ProfilePayloadKind::CustomConfig
                        {
                            p.purple
                        } else {
                            p.fg_dim
                        },
                    ),
                ));
            }
            Line::from(spans).into()
        })
        .collect();

    let list = List::new(items)
        .highlight_style(Style::new().bg(p.selection).fg(p.fg_bright).bold())
        .highlight_symbol("▎ ");
    f.render_stateful_widget(list, list_area, &mut app.list);

    if app.view.len() > list_area.height as usize {
        let mut sb_state =
            ScrollbarState::new(app.view.len()).position(app.list.selected().unwrap_or(0));
        f.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .thumb_style(Style::new().fg(p.fg_dim))
                .track_style(Style::new().fg(p.border)),
            list_area,
            &mut sb_state,
        );
    }
}
