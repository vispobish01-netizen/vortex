use super::*;
use ratatui::{prelude::*, widgets::*};
use vortex_core::tunnel::ActiveFlow;

pub(crate) fn extract_dst_port(flow: &ActiveFlow) -> String {
    let parse_p = |s: &str| -> Option<String> {
        if let Some(pos) = s.rfind(':') {
            let part = &s[pos + 1..];
            if !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()) {
                return Some(part.to_string());
            }
        }
        None
    };
    parse_p(&flow.destination)
        .or_else(|| parse_p(&flow.host))
        .unwrap_or_else(|| "—".to_string())
}

pub(crate) fn flows_table(f: &mut Frame, area: Rect, app: &mut App) {
    let p = pal();
    let tcp_count = app
        .flows
        .iter()
        .filter(|fl| fl.network.eq_ignore_ascii_case("tcp"))
        .count();
    let udp_count = app
        .flows
        .iter()
        .filter(|fl| fl.network.eq_ignore_ascii_case("udp"))
        .count();
    let icmp_count = app
        .flows
        .iter()
        .filter(|fl| fl.network.eq_ignore_ascii_case("icmp"))
        .count();

    let meta = format!(
        "{} active · Filter: {}",
        app.flows.len(),
        app.flows_filter.label()
    );
    let blk = panel("Active Flows", &meta, app.focused_panel == 3);
    let inner = blk.inner(area).inner(Margin::new(1, 0));
    f.render_widget(blk, area);

    if app.flows.is_empty() {
        let msg = vec![
            Line::from(""),
            Line::from(Span::styled(
                "TCP 0 · UDP 0",
                Style::new().fg(p.fg_dim).bold(),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "No active socket flows captured",
                Style::new().fg(p.fg_bright).bold(),
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled("SOCKS5/HTTP ", Style::new().fg(p.fg_dim)),
                Span::styled("127.0.0.1:1080", Style::new().fg(p.cyan).bold()),
                Span::styled("  ·  Clash API ", Style::new().fg(p.fg_dim)),
                Span::styled("127.0.0.1:9090", Style::new().fg(p.purple).bold()),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled(" f ", Style::new().fg(p.accent).bg(p.surface).bold()),
                Span::styled(" Back to Graphs  ·  ", Style::new().fg(p.fg_dim)),
                Span::styled(" w ", Style::new().fg(p.accent).bg(p.surface).bold()),
                Span::styled(" Speed Test", Style::new().fg(p.fg_dim)),
            ]),
        ];
        f.render_widget(Paragraph::new(msg).alignment(Alignment::Center), inner);
        return;
    }

    let filtered_flows: Vec<_> = app
        .flows
        .iter()
        .filter(|flow| app.flows_filter.matches_flow(flow))
        .collect();

    if filtered_flows.is_empty() {
        app.flows_list.select(None);
    } else {
        let cur = app.flows_list.selected().unwrap_or(0);
        app.flows_list
            .select(Some(cur.min(filtered_flows.len() - 1)));
    }

    let rows = Layout::vertical([
        Constraint::Length(3), // Summary + column headers + rule
        Constraint::Min(1),    // Scrollable list
    ])
    .split(inner);

    let total_proto = (tcp_count + udp_count).max(1) as f64;
    let bar_w = if inner.width >= 72 { 14 } else { 0 };
    let mut summary_spans = vec![Span::styled(
        format!("TCP {tcp_count} · UDP {udp_count}"),
        Style::new().fg(p.fg_bright).bold(),
    )];
    if icmp_count > 0 {
        summary_spans.push(Span::styled(
            format!(" · ICMP {icmp_count}"),
            Style::new().fg(p.yellow).bold(),
        ));
    }
    if bar_w > 0 {
        summary_spans.push(Span::raw("  "));
        summary_spans.extend(meter_bar(
            tcp_count as f64 / total_proto,
            bar_w,
            p.cyan,
            p.purple,
        ));
    }
    summary_spans.push(Span::styled(
        "   [p] filter  [x] kill  [f] graphs",
        Style::new().fg(p.fg_dim),
    ));

    let header_line = if inner.width >= 75 {
        Line::from(vec![
            Span::styled(" PROTO ", Style::new().fg(p.fg_dim).bold()),
            Span::styled("PORT  ", Style::new().fg(p.fg_dim).bold()),
            Span::styled("SOURCE          ", Style::new().fg(p.fg_dim).bold()),
            Span::styled("DESTINATION             ", Style::new().fg(p.fg_dim).bold()),
            Span::styled("PROCESS   ", Style::new().fg(p.fg_dim).bold()),
            Span::styled("TRAFFIC", Style::new().fg(p.fg_dim).bold()),
        ])
    } else {
        Line::from(vec![
            Span::styled(" PROTO ", Style::new().fg(p.fg_dim).bold()),
            Span::styled("PORT  ", Style::new().fg(p.fg_dim).bold()),
            Span::styled("DESTINATION          ", Style::new().fg(p.fg_dim).bold()),
            Span::styled("PROCESS   ", Style::new().fg(p.fg_dim).bold()),
            Span::styled("TRAFFIC", Style::new().fg(p.fg_dim).bold()),
        ])
    };
    let sep = Line::from(Span::styled(
        hrule(inner.width as usize),
        Style::new().fg(p.border),
    ));
    f.render_widget(
        Paragraph::new(vec![Line::from(summary_spans), header_line, sep]),
        rows[0],
    );

    let items: Vec<ListItem> = filtered_flows
        .iter()
        .map(|flow| {
            let proto = flow.network.to_ascii_uppercase();
            let port = extract_dst_port(flow);
            let target = if !flow.host.is_empty() {
                &flow.host
            } else {
                &flow.destination
            };
            let stats = if flow.download > 0 || flow.upload > 0 {
                format!("↓{} ↑{}", fmt_bytes(flow.download), fmt_bytes(flow.upload))
            } else {
                "live".to_string()
            };
            let proto_color = match proto.as_str() {
                "TCP" => p.cyan,
                "UDP" => p.purple,
                "ICMP" => p.yellow,
                _ => p.fg_dim,
            };
            if inner.width >= 75 {
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!(" {:<5} ", proto),
                        Style::new().fg(proto_color).bold(),
                    ),
                    Span::styled(format!("{:<6}", port), Style::new().fg(p.fg_dim)),
                    Span::styled(
                        format!("{} ", pad_right(&flow.source, 15)),
                        Style::new().fg(p.fg_dim),
                    ),
                    Span::styled(
                        format!("{} ", pad_right(target, 23)),
                        Style::new().fg(p.fg_bright).bold(),
                    ),
                    Span::styled(
                        format!("{} ", pad_right(&flow.process, 9)),
                        Style::new().fg(p.yellow),
                    ),
                    Span::styled(stats, Style::new().fg(p.green)),
                ]))
            } else {
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!(" {:<5} ", proto),
                        Style::new().fg(proto_color).bold(),
                    ),
                    Span::styled(format!("{:<6}", port), Style::new().fg(p.fg_dim)),
                    Span::styled(
                        format!("{} ", pad_right(target, 20)),
                        Style::new().fg(p.fg_bright).bold(),
                    ),
                    Span::styled(
                        format!("{} ", pad_right(&flow.process, 9)),
                        Style::new().fg(p.yellow),
                    ),
                    Span::styled(stats, Style::new().fg(p.green)),
                ]))
            }
        })
        .collect();

    let list_widget = List::new(items)
        .highlight_style(Style::new().bg(p.selection).fg(p.fg_bright).bold())
        .highlight_symbol("▎ ");
    f.render_stateful_widget(list_widget, rows[1], &mut app.flows_list);

    if filtered_flows.len() > rows[1].height as usize {
        let mut sb_state = ScrollbarState::new(filtered_flows.len())
            .position(app.flows_list.selected().unwrap_or(0));
        f.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .thumb_style(Style::new().fg(p.fg_dim))
                .track_style(Style::new().fg(p.border)),
            rows[1],
            &mut sb_state,
        );
    }
}
