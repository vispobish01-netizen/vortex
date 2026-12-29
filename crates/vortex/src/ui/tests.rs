use super::*;
use crate::keymap::{ConfirmKind, Mode};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::backend::TestBackend;
use ratatui::prelude::*;
use ratatui::widgets::*;
use vortex_core::benchmark::SpeedResult;
use vortex_core::model::OperationalMode;
use vortex_core::model::{Kind, Profile, Security, Transport};
use vortex_core::ping::Ping;
use vortex_core::recon::ReconReport;
use vortex_core::tunnel::{self, ActiveFlow, Session};

fn prof(id: &str, name: &str, kind: Kind, data: &str) -> Profile {
    let mut p = Profile::new(id, name, kind, "203.0.113.7:443", data);
    p.port = Some(443);
    p
}

fn render(w: u16, h: u16, app: &mut App) -> String {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    t.draw(|f| draw(f, app)).unwrap();
    let b = t.backend().buffer().clone();
    (0..h)
        .map(|y| {
            (0..w)
                .map(|x| b[(x, y)].symbol().to_string())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn layouts_do_not_panic_and_show_latency() {
    let mut app = App::new();
    app.profiles = vec![
        prof(
            "a",
            "Frankfurt Reality",
            Kind::Vless,
            "vless://u@203.0.113.7:443?security=reality&sni=example.com&pbk=k&type=grpc&serviceName=x#Frankfurt",
        ),
        prof(
            "b",
            "Tokyo TUIC",
            Kind::Tuic,
            "tuic://u:pw@203.0.113.7:443?sni=example.com#Tokyo",
        ),
        prof("c", "Dead one", Kind::Hy2, "hy2://pw@203.0.113.7:443#Dead"),
    ];
    app.pings.insert("a".into(), Ping::Ms(42));
    app.pings.insert("b".into(), Ping::Ms(280));
    app.pings.insert("c".into(), Ping::Timeout);
    app.rebuild();

    for (w, h) in [(120, 32), (90, 24), (70, 20), (30, 8), (12, 4)] {
        let out = render(w, h, &mut app);
        if w < 52 || h < 14 {
            assert!(out.contains("Terminal too small") || out.contains("VORTEX"));
        }
    }

    // Sort by latency puts 42ms first, while keeping selection stable or selectable
    app.sort_mode = SortMode::Latency;
    app.rebuild();
    assert_eq!(app.profiles[app.view[0]].id, "a");

    // Sort by name orders alphabetically: Dead one, Frankfurt Reality, Tokyo TUIC
    app.sort_mode = SortMode::Name;
    app.rebuild();
    assert_eq!(app.profiles[app.view[0]].id, "c");

    app.filter = "tuic".into();
    app.rebuild();
    assert_eq!(app.view.len(), 1);
    assert_eq!(app.profiles[app.view[0]].id, "b");

    app.mode = Mode::Help;
    render(80, 24, &mut app);
    app.mode = Mode::Edit("x".into());
    render(80, 24, &mut app);
}

#[test]
fn test_ctrl_w_delete_word_and_ctrl_u_clear_in_inputs() {
    let mut app = App::new();
    app.mode = Mode::CommandPalette("connect frankfurt node".into());

    app.handle_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL));
    assert_eq!(app.mode, Mode::CommandPalette("connect frankfurt ".into()));

    app.handle_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL));
    assert_eq!(app.mode, Mode::CommandPalette("connect ".into()));

    app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    assert_eq!(app.mode, Mode::CommandPalette(String::new()));
}

#[test]
fn test_quit_while_connected_modal_does_not_clip_options() {
    let mut app = App::new();
    app.session = Some(Session {
        id: "a".into(),
        name: "Frankfurt Reality".into(),
        kind: Kind::Vless,
        server: "203.0.113.7:443".into(),
        iface: "vx0".into(),
        pid: Some(1337),
        sidecar_pid: None,
        backend: Some("sing-box".into()),
        since: tunnel::now().saturating_sub(30),
        conf: String::new(),
    });
    app.mode = Mode::Confirm(ConfirmKind::QuitWhileConnected);
    let out = render(100, 28, &mut app);
    assert!(out.contains("Disconnect tunnel & quit"));
    assert!(out.contains("keep running in background"));
    assert!(out.contains("Cancel & stay in Vortex"));
}

#[test]
fn test_confirm_delete_sub_and_rule_flow() {
    let mut app = App::new();
    app.subs = vec![vortex_core::model::Subscription {
        id: "sub-1".into(),
        name: "Provider A".into(),
        url: "https://example.com/sub".into(),
        count: 3,
        ..Default::default()
    }];
    app.subs_list.select(Some(0));
    app.mode = Mode::Subs;

    // Pressing 'd' enters DeleteSub confirmation instead of immediately deleting
    app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert_eq!(app.mode, Mode::Confirm(ConfirmKind::DeleteSub));
    let out = render(100, 28, &mut app);
    assert!(out.contains("Delete Subscription"));
    assert!(out.contains("Provider A"));

    // Pressing 'n' returns safely to Mode::Subs without removing it
    app.handle_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    assert_eq!(app.mode, Mode::Subs);
    assert_eq!(app.subs.len(), 1);

    // Same for rules
    app.rules_cfg.add_bypass_domain("example.ir");
    let expected_rules = app.rules_cfg.custom_rules.len();
    app.rules_list.select(Some(0));
    app.mode = Mode::Rules;
    app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert_eq!(app.mode, Mode::Confirm(ConfirmKind::DeleteRule));
    let out_rule = render(100, 28, &mut app);
    assert!(out_rule.contains("Remove Routing Rule"));
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(app.mode, Mode::Rules);
    assert_eq!(app.rules_cfg.custom_rules.len(), expected_rules);
}

#[test]
fn connected_layout_renders_properly() {
    let mut app = App::new();
    let p = prof(
        "a",
        "Frankfurt Reality",
        Kind::Vless,
        "vless://u@203.0.113.7:443?security=reality&sni=example.com&pbk=k&type=grpc&serviceName=x#Frankfurt",
    );
    app.profiles = vec![p.clone()];
    app.view = vec![0];
    app.session = Some(Session {
        id: "a".into(),
        name: "Frankfurt Reality".into(),
        kind: Kind::Vless,
        server: "203.0.113.7:443".into(),
        iface: "vx0".into(),
        pid: Some(1337),
        sidecar_pid: None,
        backend: Some("sing-box+xray".into()),
        since: tunnel::now().saturating_sub(120),
        conf: String::new(),
    });
    app.down = vec![1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072, 262144];
    app.up = vec![512, 1024, 2048, 4096, 8192, 16384, 32768];
    app.down_peak = 262144;
    app.up_peak = 32768;
    app.rtt_hist = vec![42, 41, 43, 42, 45, 42, 40, 42];
    app.rtt = Some(42);
    app.ip = "185.220.101.5".into();
    let out = render(120, 32, &mut app);
    assert!(out.contains("Connected"));
    assert!(out.contains("Active Tunnel"));
    assert!(out.contains("Traffic & Latency"));
    assert!(out.contains("Shield"));
}

#[test]
fn test_qr_modal_render() {
    let mut app = App::new();
    let p = prof(
        "test-qr",
        "Frankfurt QR",
        Kind::Vless,
        "vless://u@example.com:443?security=reality#Frankfurt",
    );
    let qr = crate::desktop::generate_qr(&p.data).map_err(|e| format!("{e}"));
    app.qr_profile = Some(p);
    app.qr_code = Some(qr);
    app.qr_exported = Some("~/vortex-test-qr.conf".into());
    app.mode = Mode::Qr;
    let out = render(100, 30, &mut app);
    assert!(out.contains("Share & QR Export"));
    assert!(out.contains("Profile Details"));
    assert!(out.contains("Frankfurt QR"));
    assert!(out.contains("Exported"));
}

#[test]
fn test_subs_modal_render() {
    let mut app = App::new();
    let mut list = ListState::default();
    list.select(Some(0));
    let subs = vec![vortex_core::model::Subscription {
        id: "vip-node".into(),
        name: "VIP Dedicated Nodes".into(),
        url: "https://example.com/sub/token".into(),
        count: 12,
        updated: Some(1720000000),
        error: None,
        ..Default::default()
    }];
    app.subs = subs;
    app.subs_list = list;
    app.mode = Mode::Subs;
    let out = render(100, 30, &mut app);
    assert!(out.contains("Subscriptions"));
    assert!(out.contains("VIP Dedicated Nodes"));
    assert!(out.contains("12 nodes"));
}

#[test]
fn test_ui_hotkeys_navigation() {
    let mut app = App::new();
    let p = prof(
        "test-hk",
        "HotKey Node",
        Kind::Vless,
        "vless://u@example.com:443#HotKey",
    );
    app.profiles = vec![p];
    app.rebuild();
    assert_eq!(app.view.len(), 1);

    app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
    assert!(matches!(app.mode, Mode::Qr));

    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(matches!(app.mode, Mode::Normal));

    app.handle_key(KeyEvent::new(KeyCode::Char('S'), KeyModifiers::SHIFT));
    assert!(matches!(app.mode, Mode::Subs));

    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(matches!(app.mode, Mode::Normal));

    app.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert!(app.show_flows);
    app.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert!(!app.show_flows);

    app.handle_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE));
    assert!(matches!(app.mode, Mode::Speed));
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(matches!(app.mode, Mode::Normal));

    assert_eq!(app.focused_panel, 1);
    app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    assert_eq!(app.focused_panel, 2);
    app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    assert_eq!(app.focused_panel, 3);
    app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    assert_eq!(app.focused_panel, 1);
    app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
    assert_eq!(app.focused_panel, 2);
    app.handle_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
    assert_eq!(app.focused_panel, 3);
    app.handle_key(KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE));
    assert_eq!(app.focused_panel, 1);
}

#[test]
fn test_recon_modal_render() {
    let mut app = App::new();
    let report = ReconReport {
        node_name: "Frankfurt Cyber-Node".into(),
        kind: "VLESS".into(),
        target_endpoint: "203.0.113.7:443".into(),
        host: "203.0.113.7".into(),
        port: 443,
        resolved_ips: vec!["203.0.113.7".into()],
        reverse_dns: Some("node-fra.example.net".into()),
        asn: Some("AS13335".into()),
        org: Some("Cloudflare, Inc.".into()),
        city: Some("Frankfurt am Main".into()),
        country: Some("DE".into()),
        loc: Some("50.1109,8.6821".into()),
        rtt_min: 24,
        rtt_avg: 27,
        rtt_max: 31,
        jitter: 7,
        tls_version: Some("TLSv1.3".into()),
        tls_cipher: Some("TLS_AES_256_GCM_SHA384".into()),
        tls_cert_subject: Some("CN=*.example.net".into()),
        tls_cert_issuer: Some("CN=Let's Encrypt Authority".into()),
        exit_ip: Some("185.220.101.5".into()),
        exit_colo: Some("FRA".into()),
    };
    app.recon_report = Some(Ok(report));
    app.mode = Mode::Recon;
    let out = render(100, 32, &mut app);
    assert!(out.contains("Deep Node Reconnaissance"));
    assert!(out.contains("Frankfurt Cyber-Node"));
    assert!(out.contains("AS13335"));
    assert!(out.contains("TLSv1.3"));
    assert!(out.contains("TLS_AES_256_GCM_SHA384"));
}

#[test]
fn test_speed_modal_render() {
    let mut app = App::new();
    let speed = SpeedResult {
        bytes: 52_428_800,
        duration_secs: 4.12,
        mbps: 101.8,
        mbs: 12.72,
        upload_mbps: Some(42.5),
        upload_mbs: Some(5.31),
        loaded_latency_ms: Some(38),
    };
    app.speed_result = Some(speed);
    app.speed_running = false;
    app.mode = Mode::Speed;
    let out = render(90, 20, &mut app);
    assert!(out.contains("Bandwidth Benchmark"));
    assert!(out.contains("101.80 Mbps"));
    assert!(out.contains("High throughput"));
}

#[test]
fn test_flows_table_render() {
    let mut app = App::new();
    app.show_flows = true;
    app.flows = vec![ActiveFlow {
        id: "flow-1".into(),
        network: "tcp".into(),
        host: "api.github.com:443".into(),
        destination: "140.82.121.6:443".into(),
        source: "127.0.0.1:48292".into(),
        process: "curl".into(),
        upload: 1024,
        download: 65536,
        duration_secs: None,
        rule: None,
    }];
    let p = prof("a", "Frankfurt", Kind::Vless, "vless://u@203.0.113.7:443");
    app.profiles = vec![p];
    app.view = vec![0];
    app.list.select(Some(0));
    let out = render(110, 30, &mut app);
    assert!(out.contains("Active Flows"));
    assert!(out.contains("api.github.com:443"));
    assert!(out.contains("curl"));
}

#[test]
fn test_snapshot_transports_and_narrow_terminal() {
    let mut app = App::new();
    let mut p = prof("node-1", "US-1", Kind::Hy2, "hy2://pass@1.2.3.4:443#Hy2");
    p.transport = Transport::Quic;
    p.security = Security::Tls;
    app.profiles = vec![p];
    app.rebuild();

    let wide_out = render(120, 30, &mut app);
    let wide_line = wide_out
        .lines()
        .find(|l| l.contains("US-1"))
        .expect("node line in wide");
    let wide_left_col = wide_line.split('│').nth(1).unwrap_or("");
    assert!(wide_left_col.contains("UDP/QUIC"));

    let narrow_out = render(90, 30, &mut app);
    let narrow_line = narrow_out
        .lines()
        .find(|l| l.contains("US-1"))
        .expect("node line in narrow");
    let narrow_left_col = narrow_line.split('│').nth(1).unwrap_or("");
    assert!(!narrow_left_col.contains("UDP/QUIC"));
    assert!(narrow_left_col.contains("US-1"));

    // On < 84 cols, Tab switches from Nodes to Node Overview cleanly
    app.focused_panel = 2;
    let tab_narrow = render(70, 22, &mut app);
    assert!(tab_narrow.contains("Node Overview"));
}

#[test]
fn test_flows_table_columns_and_summary() {
    let mut app = App::new();
    app.show_flows = true;
    let mut flows = vec![];
    for i in 0..42 {
        flows.push(ActiveFlow {
            id: format!("tcp-{i}"),
            network: "tcp".into(),
            host: format!("host{i}.com:443"),
            destination: format!("1.2.3.4:{i}"),
            source: "127.0.0.1:1234".into(),
            process: "curl".into(),
            upload: 100,
            download: 200,
            duration_secs: None,
            rule: None,
        });
    }
    for i in 0..7 {
        flows.push(ActiveFlow {
            id: format!("udp-{i}"),
            network: "udp".into(),
            host: format!("dns{i}.com:53"),
            destination: format!("8.8.8.8:{i}"),
            source: "127.0.0.1:4321".into(),
            process: "c-ares".into(),
            upload: 50,
            download: 50,
            duration_secs: None,
            rule: None,
        });
    }
    app.flows = flows;
    let out = render(110, 30, &mut app);
    assert!(out.contains("TCP 42 · UDP 7"));
    assert!(out.contains("PORT"));
}

#[test]
fn test_traffic_panel_split() {
    let mut app = App::new();
    let p = prof(
        "conn-p",
        "Connected Node",
        Kind::Vless,
        "vless://u@1.2.3.4:443#Conn",
    );
    app.profiles = vec![p];
    app.rebuild();
    app.session = Some(Session {
        id: "conn-p".into(),
        name: "Connected Node".into(),
        kind: Kind::Vless,
        server: "1.2.3.4:443".into(),
        iface: "vx0".into(),
        pid: Some(1337),
        sidecar_pid: None,
        backend: Some("sing-box+xray".into()),
        since: tunnel::now().saturating_sub(60),
        conf: String::new(),
    });
    app.flows = vec![
        ActiveFlow {
            id: "f1".into(),
            network: "tcp".into(),
            host: "example.com:443".into(),
            destination: "1.2.3.4:443".into(),
            source: "127.0.0.1:1000".into(),
            process: "curl".into(),
            upload: 3900,
            download: 3900,
            duration_secs: None,
            rule: None,
        },
        ActiveFlow {
            id: "f2".into(),
            network: "udp".into(),
            host: "dns.com:53".into(),
            destination: "8.8.8.8:53".into(),
            source: "127.0.0.1:2000".into(),
            process: "dig".into(),
            upload: 1100,
            download: 1100,
            duration_secs: None,
            rule: None,
        },
    ];
    let out = render(110, 30, &mut app);
    assert!(out.contains("TCP 78%"));
    assert!(out.contains("UDP 22%"));
}

#[test]
fn test_sort_and_filter_by_transport() {
    let mut app = App::new();
    let mut p1 = prof("p1", "Alpha Node", Kind::Trojan, "trojan://u@1.2.3.4:443");
    p1.transport = Transport::Tcp;
    let mut p2 = prof("p2", "Beta Node", Kind::Hy2, "hy2://u@1.2.3.4:443");
    p2.transport = Transport::Quic;
    let mut p3 = prof("p3", "Gamma Node", Kind::Tuic, "tuic://u:p@1.2.3.4:443");
    p3.transport = Transport::Quic;
    app.profiles = vec![p1, p2, p3];
    app.rebuild();
    assert_eq!(app.view.len(), 3);

    app.handle_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE));
    assert_eq!(app.transport_filter, TransportFilter::Tcp);
    assert_eq!(app.view.len(), 1);
    assert_eq!(app.profiles[app.view[0]].id, "p1");

    app.handle_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE));
    assert_eq!(app.transport_filter, TransportFilter::Udp);
    assert_eq!(app.view.len(), 2);

    app.handle_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE));
    assert_eq!(app.transport_filter, TransportFilter::All);
    assert_eq!(app.view.len(), 3);
}

#[test]
fn test_mouse_click_selects_node_and_mode_select_hit_testing() {
    let mut app = App::new();
    app.profiles = vec![
        prof("n1", "Node One", Kind::Vless, "vless://u@1.2.3.4:443#N1"),
        prof("n2", "Node Two", Kind::Trojan, "trojan://u@2.3.4.5:443#N2"),
    ];
    app.rebuild();
    let initial_mode = app.op_mode;
    let _ = render(100, 32, &mut app);

    // Clicking lower empty area must NOT toggle Tunnel/Proxy mode
    app.handle_mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: 10,
        row: 25,
        modifiers: KeyModifiers::NONE,
    });
    assert_eq!(app.op_mode, initial_mode);

    // Clicking second node row selects node index 1
    let row_y = app.list_inner_area.y + 1;
    let col_x = app.list_inner_area.x + 2;
    app.handle_mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: col_x,
        row: row_y,
        modifiers: KeyModifiers::NONE,
    });
    assert_eq!(app.list.selected(), Some(1));

    // ModeSelect exact hit-testing on Proxy card switches to Proxy mode
    app.mode = Mode::ModeSelect;
    let _ = render(100, 32, &mut app);
    let (_popup, _tun, proxy_rect) = mode_select_layout(app.last_area);
    app.handle_mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: proxy_rect.x + 2,
        row: proxy_rect.y + 1,
        modifiers: KeyModifiers::NONE,
    });
    assert_eq!(app.op_mode, OperationalMode::Proxy);
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn test_command_palette_leaks_and_analytics_modals_render() {
    let mut app = App::new();
    app.handle_key(KeyEvent::new(KeyCode::Char(':'), KeyModifiers::NONE));
    assert!(matches!(app.mode, Mode::CommandPalette(_)));
    let out_cmd = render(100, 28, &mut app);
    assert!(out_cmd.contains("Command Palette"));
    assert!(out_cmd.contains("core [version|update|doctor]"));
    assert!(out_cmd.contains("Exit TUI"));
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));

    app.leak_report = Some(vortex_core::model::LeakReport {
        real_ip: "203.0.113.10".into(),
        exit_ip: "198.51.100.77".into(),
        dns_resolvers: vec!["1.1.1.1".into()],
        ipv6_leak: false,
        is_secure: true,
        details: "All security perimeters verified".into(),
        checks: vec![vortex_core::model::LeakCheckItem {
            name: "Exit IP Routing".into(),
            passed: true,
            details: "Encrypted exit endpoint engaged".into(),
        }],
    });
    app.mode = Mode::Leaks;
    let out_leak = render(100, 28, &mut app);
    assert!(out_leak.contains("Leak Audit"));
    assert!(out_leak.contains("198.51.100.77"));

    app.history_cache.record_sample(
        4096,
        1024,
        Some("n1"),
        Some("Frankfurt-Node"),
        Some("VLESS"),
    );
    app.mode = Mode::Analytics;
    let out_hist = render(100, 28, &mut app);
    assert!(out_hist.contains("Bandwidth Analytics"));
    assert!(out_hist.contains("Frankfurt-Node"));
}
