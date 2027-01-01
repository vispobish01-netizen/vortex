use super::state::{
    App, Msg, PendingExternalOp, SortMode, delete_prev_word, disconnect_via_ipc_or_local,
};
use super::tty::active_ipc;
use super::{mode_select_layout, theme};
use crate::keymap::{self, Action, ConfirmKind, Mode};
use crossterm::event::{KeyEvent, MouseButton, MouseEvent, MouseEventKind};
use ratatui::prelude::Position;
use ratatui::widgets::ListState;
use std::thread;
use std::time::{Duration, Instant};
use vortex_core::ipc::{IpcRequest, IpcResponse};
use vortex_core::model::{OperationalMode, Profile, ReconReport, SpeedResult};
use vortex_core::{benchmark, recon, storage, tunnel};

impl App {
    pub fn handle_mouse(&mut self, m: MouseEvent) -> bool {
        match m.kind {
            MouseEventKind::ScrollUp => match self.mode {
                Mode::Help => {
                    self.help_scroll = self.help_scroll.saturating_sub(2);
                }
                Mode::Rules => {
                    let _ = self.apply(Action::PrevNode);
                }
                Mode::Subs => {
                    let _ = self.apply(Action::PrevSub);
                }
                Mode::Normal => {
                    if self.show_log && self.focused_panel == 2 {
                        self.log_scroll = self.log_scroll.saturating_add(3);
                    } else {
                        let _ = self.apply(Action::PrevNode);
                    }
                }
                _ => {}
            },
            MouseEventKind::ScrollDown => match self.mode {
                Mode::Help => {
                    self.help_scroll = self.help_scroll.saturating_add(2);
                }
                Mode::Rules => {
                    let _ = self.apply(Action::NextNode);
                }
                Mode::Subs => {
                    let _ = self.apply(Action::NextSub);
                }
                Mode::Normal => {
                    if self.show_log && self.focused_panel == 2 {
                        self.log_scroll = self.log_scroll.saturating_sub(3);
                    } else {
                        let _ = self.apply(Action::NextNode);
                    }
                }
                _ => {}
            },
            MouseEventKind::Down(MouseButton::Left) => match &self.mode {
                Mode::ModeSelect => {
                    let (_popup_rect, tun_rect, proxy_rect) = mode_select_layout(self.last_area);
                    let pos = Position::new(m.column, m.row);
                    if tun_rect.contains(pos) {
                        self.set_operational_mode(OperationalMode::Tunnel);
                        self.mode = Mode::Normal;
                    } else if proxy_rect.contains(pos) {
                        self.set_operational_mode(OperationalMode::Proxy);
                        self.mode = Mode::Normal;
                    } else {
                        self.mode = Mode::Normal;
                    }
                }
                Mode::Normal => {
                    let (pill_x0, pill_x1) = self.mode_pill_cols;
                    if m.row == 0 && pill_x1 > pill_x0 && m.column >= pill_x0 && m.column < pill_x1
                    {
                        self.toggle_mode();
                        return false;
                    }
                    let pos = Position::new(m.column, m.row);
                    if self.list_inner_area.contains(pos) && !self.view.is_empty() {
                        let clicked_row =
                            self.list.offset() + (m.row - self.list_inner_area.y) as usize;
                        if clicked_row < self.view.len() {
                            self.focused_panel = 1;
                            self.list.select(Some(clicked_row));
                            let double_click = self.last_click.is_some_and(|(c, r, t)| {
                                c == m.column
                                    && r == m.row
                                    && t.elapsed() < Duration::from_millis(450)
                            });
                            self.last_click = Some((m.column, m.row, Instant::now()));
                            if double_click {
                                self.connect();
                            }
                        }
                    } else {
                        let footer_row = self.last_area.height.saturating_sub(1);
                        let list_right = self
                            .list_inner_area
                            .x
                            .saturating_add(self.list_inner_area.width);
                        if m.row >= self.list_inner_area.y
                            && m.row < footer_row
                            && m.column > list_right
                        {
                            self.focused_panel = if self.show_flows { 3 } else { 2 };
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
        false
    }

    /// Primary key event handler: delegates purely to `keymap::map_key` and apply.
    pub fn handle_key(&mut self, k: KeyEvent) -> bool {
        if let Some(action) = keymap::map_key(&self.mode, k) {
            self.apply(action)
        } else {
            false
        }
    }

    pub fn apply(&mut self, action: Action) -> bool {
        match action {
            Action::ForceQuit => {
                if active_ipc().is_none() {
                    let _ = tunnel::disconnect();
                }
                return true;
            }
            Action::Quit => {
                if self.session.is_some() {
                    self.mode = Mode::Confirm(ConfirmKind::QuitWhileConnected);
                    return false;
                }
                return true;
            }
            Action::ConfirmYes => match self.mode {
                Mode::Confirm(ConfirmKind::DeleteNode) => {
                    self.mode = Mode::Normal;
                    self.delete();
                }
                Mode::Confirm(ConfirmKind::DeleteSub) => {
                    self.mode = Mode::Subs;
                    self.delete_selected_sub();
                }
                Mode::Confirm(ConfirmKind::DeleteRule) => {
                    self.mode = Mode::Rules;
                    self.delete_selected_rule();
                }
                Mode::Confirm(ConfirmKind::QuitWhileConnected) => {
                    let _ = disconnect_via_ipc_or_local();
                    return true;
                }
                _ => {}
            },
            Action::ConfirmBackground => {
                if matches!(self.mode, Mode::Confirm(ConfirmKind::QuitWhileConnected)) {
                    return true;
                }
            }
            Action::ConfirmNo => {
                self.mode = match self.mode {
                    Mode::Confirm(ConfirmKind::DeleteSub) => Mode::Subs,
                    Mode::Confirm(ConfirmKind::DeleteRule) => Mode::Rules,
                    _ => Mode::Normal,
                };
                self.toast = None;
            }
            Action::Cancel => match &self.mode {
                Mode::Normal => {
                    if self.show_log {
                        self.show_log = false;
                    } else if !self.filter.is_empty() {
                        self.filter.clear();
                        self.rebuild();
                    }
                }
                Mode::Search(_) => {
                    self.filter.clear();
                    self.rebuild();
                    self.mode = Mode::Normal;
                }
                _ => {
                    self.mode = Mode::Normal;
                    self.toast = None;
                }
            },
            Action::NextNode => {
                if self.mode == Mode::Rules {
                    let len = self.rules_cfg.custom_rules.len();
                    if len > 0 {
                        let next = self.rules_list.selected().map_or(0, |i| (i + 1) % len);
                        self.rules_list.select(Some(next));
                    }
                } else if self.show_flows && self.focused_panel == 3 {
                    let len = self
                        .flows
                        .iter()
                        .filter(|fl| self.flows_filter.matches_flow(fl))
                        .count();
                    if len > 0 {
                        let next = self.flows_list.selected().map_or(0, |i| (i + 1) % len);
                        self.flows_list.select(Some(next));
                    }
                } else if self.show_log && self.focused_panel == 2 {
                    self.log_scroll = self.log_scroll.saturating_sub(1);
                } else {
                    self.mv(1);
                }
            }
            Action::PrevNode => {
                if self.mode == Mode::Rules {
                    let len = self.rules_cfg.custom_rules.len();
                    if len > 0 {
                        let prev = self
                            .rules_list
                            .selected()
                            .map_or(0, |i| if i == 0 { len - 1 } else { i - 1 });
                        self.rules_list.select(Some(prev));
                    }
                } else if self.show_flows && self.focused_panel == 3 {
                    let len = self
                        .flows
                        .iter()
                        .filter(|fl| self.flows_filter.matches_flow(fl))
                        .count();
                    if len > 0 {
                        let prev = self
                            .flows_list
                            .selected()
                            .map_or(0, |i| if i == 0 { len - 1 } else { i - 1 });
                        self.flows_list.select(Some(prev));
                    }
                } else if self.show_log && self.focused_panel == 2 {
                    self.log_scroll = self.log_scroll.saturating_add(1);
                } else {
                    self.mv(-1);
                }
            }
            Action::FirstNode => {
                if !self.view.is_empty() {
                    self.list.select(Some(0));
                }
            }
            Action::LastNode => {
                if !self.view.is_empty() {
                    self.list.select(Some(self.view.len() - 1));
                }
            }
            Action::FocusNextPanel => {
                self.focused_panel = (self.focused_panel % 3) + 1;
            }
            Action::FocusPanel(p) => {
                if (1..=3).contains(&p) {
                    self.focused_panel = p;
                }
            }
            Action::EnterSearch => {
                self.mode = Mode::Search(self.filter.clone());
            }
            Action::ConnectSelected => {
                let active = self.session.as_ref().map(|s| s.id.as_str());
                if active.is_some() && active == self.cur().map(|p| p.id.as_str()) {
                    self.toast("already connected — space to disconnect", false);
                } else {
                    self.connect();
                }
            }
            Action::ToggleConnection => {
                if self.session.is_some() {
                    self.disconnect();
                } else {
                    self.connect();
                }
            }
            Action::Reconnect => self.reconnect(),
            Action::ToggleShield => self.toggle_shield(),
            Action::ToggleMode => self.toggle_mode(),
            Action::OpenModeSelect => {
                self.mode = Mode::ModeSelect;
            }
            Action::SetModeTunnel => {
                self.set_operational_mode(OperationalMode::Tunnel);
                self.mode = Mode::Normal;
            }
            Action::SetModeProxy => {
                self.set_operational_mode(OperationalMode::Proxy);
                self.mode = Mode::Normal;
            }
            Action::AddNode => {
                self.mode = Mode::Add(String::new());
            }
            Action::EditNode => {
                if let Some(p) = self.cur() {
                    self.mode = Mode::Edit(p.name.clone());
                }
            }
            Action::DeleteNode => {
                if let Some(p) = self.cur() {
                    let m = format!("PURGE TARGET [{}]?  PRESS [Y] TO CONFIRM", p.name);
                    self.mode = Mode::Confirm(ConfirmKind::DeleteNode);
                    self.toast = Some((m, false, Instant::now() + Duration::from_secs(600)));
                }
            }
            Action::CopyConfig => {
                let target_id = if self.mode == Mode::Qr {
                    self.qr_profile.as_ref().map(|p| p.id.clone())
                } else {
                    self.cur().map(|p| p.id.clone())
                };
                if let Some(id) = target_id {
                    let tx = self.tx.clone();
                    thread::spawn(move || {
                        let res = crate::cli::profiles::load_local_profile(&id)
                            .and_then(|p| crate::share::copy_to_clipboard(&p.data));
                        let msg = match res {
                            Ok(()) => Msg::Toast("Link copied to clipboard".into(), true),
                            Err(e) => Msg::Toast(format!("Copy failed: {e}"), false),
                        };
                        let _ = tx.send(msg);
                    });
                }
            }
            Action::ShowQr => {
                if let Some(p_meta) = self.cur().cloned() {
                    let qr = crate::cli::profiles::load_local_profile(&p_meta.id)
                        .and_then(|p| crate::share::generate_qr(&p.data))
                        .map_err(|e| format!("{e}"));
                    self.qr_profile = Some(p_meta);
                    self.qr_code = Some(qr);
                    self.qr_exported = None;
                    self.mode = Mode::Qr;
                }
            }
            Action::CycleSort => {
                self.sort_mode = match self.sort_mode {
                    SortMode::Name => SortMode::Latency,
                    SortMode::Latency => SortMode::Transport,
                    SortMode::Transport => SortMode::Name,
                };
                self.rebuild();
                self.toast(
                    match self.sort_mode {
                        SortMode::Latency => "sorted by latency",
                        SortMode::Transport => "sorted by transport",
                        SortMode::Name => "sorted by name",
                    },
                    true,
                );
            }
            Action::CycleTransportFilter => {
                if self.show_flows {
                    self.flows_filter = self.flows_filter.cycle();
                    self.toast(format!("flows filter: {}", self.flows_filter.label()), true);
                } else {
                    self.transport_filter = self.transport_filter.cycle();
                    self.rebuild();
                    self.toast(
                        format!("transport filter: {}", self.transport_filter.label()),
                        true,
                    );
                }
            }
            Action::TestSelected => self.test(true),
            Action::TestAll => self.test(false),
            Action::SpeedTest => {
                self.start("speed benchmark");
                self.toast("LAUNCHING BANDWIDTH BENCHMARK (MULTI-STREAM)...", true);
                self.speed_result = None;
                self.speed_running = true;
                self.mode = Mode::Speed;
                let tx = self.tx.clone();
                thread::spawn(move || {
                    let res = run_speed_ipc_or_local();
                    let _ = tx.send(Msg::SpeedDone(res));
                });
            }
            Action::UpdateSubs => self.sync_subs(),
            Action::ManageSubs => {
                if active_ipc().is_some() {
                    self.refresh_subs_async();
                } else if !cfg!(test) {
                    self.subs = storage::load_subs();
                }
                self.subs_list = ListState::default();
                if !self.subs.is_empty() {
                    self.subs_list.select(Some(0));
                }
                self.mode = Mode::Subs;
            }
            Action::ManageRules => {
                if active_ipc().is_some() {
                    self.refresh_rules_async();
                } else if !cfg!(test) {
                    self.rules_cfg = vortex_core::routing::RulesConfig::load();
                }
                self.rules_list = ListState::default();
                if !self.rules_cfg.custom_rules.is_empty() {
                    self.rules_list.select(Some(0));
                }
                self.mode = Mode::Rules;
            }
            Action::ToggleRule => {
                if let Some(idx) = self.rules_list.selected()
                    && idx < self.rules_cfg.custom_rules.len()
                {
                    self.rules_cfg.custom_rules[idx].enabled =
                        !self.rules_cfg.custom_rules[idx].enabled;
                    self.persist_rules_cfg();
                    self.toast("ROUTING RULE STATUS TOGGLED", true);
                }
            }
            Action::ToggleFlows => {
                self.show_flows = !self.show_flows;
                if self.show_flows {
                    if !self.flows_busy {
                        self.flows_busy = true;
                        self.last_flows_tick = Instant::now();
                        let tx = self.tx.clone();
                        thread::spawn(move || {
                            let flows = if let Some(client) = active_ipc() {
                                match client.request_sync(&IpcRequest::GetFlows) {
                                    Ok(IpcResponse::Flows(f)) => f,
                                    _ => tunnel::active_flows(),
                                }
                            } else {
                                tunnel::active_flows()
                            };
                            let _ = tx.send(Msg::Flows(flows));
                        });
                    }
                    self.toast("FLOW SNIFFER ENGAGED", true);
                } else {
                    self.toast("FLOW SNIFFER DISENGAGED", true);
                }
            }
            Action::ToggleLog => self.show_log = !self.show_log,
            Action::ShowIpInfo => {
                if let Some(p) = self.cur().cloned() {
                    self.start("reconnaissance probe");
                    self.toast(format!("LAUNCHING DEEP RECON // TARGET: {}", p.name), true);
                    let tx = self.tx.clone();
                    thread::spawn(move || {
                        let r = run_recon_ipc_or_local(&p);
                        let _ = tx.send(Msg::ReconDone(r));
                    });
                } else {
                    self.toast("SELECT A TARGET NODE FIRST", false);
                }
            }
            Action::Help => {
                self.help_scroll = 0;
                self.mode = Mode::Help;
            }
            Action::ScrollHelpUp => {
                self.help_scroll = self.help_scroll.saturating_sub(2);
            }
            Action::ScrollHelpDown => {
                self.help_scroll = self.help_scroll.saturating_add(2);
            }
            Action::PasteClipboard => self.paste_clip(),
            Action::OpenAddProxy => {
                self.proxy_form.reset();
                self.mode = Mode::AddProxy;
            }
            Action::NextField => {
                if self.mode == Mode::AddProxy {
                    self.proxy_form.field = (self.proxy_form.field + 1) % 6;
                }
            }
            Action::PrevField => {
                if self.mode == Mode::AddProxy {
                    self.proxy_form.field = (self.proxy_form.field + 5) % 6;
                }
            }
            Action::CycleProxyScheme => {
                if self.mode == Mode::AddProxy {
                    self.proxy_form.cycle_scheme();
                }
            }
            Action::InputChar(c) => match &mut self.mode {
                Mode::Search(s) => {
                    s.push(c);
                    self.filter = s.clone();
                    self.rebuild();
                }
                Mode::Add(s)
                | Mode::Edit(s)
                | Mode::CommandPalette(s)
                | Mode::RuleAdd(s)
                | Mode::RuleExplain(s) => {
                    s.push(c);
                }
                Mode::AddProxy => {
                    if self.proxy_form.field == 0 {
                        if c == ' ' {
                            self.proxy_form.cycle_scheme();
                        }
                    } else {
                        let is_port = self.proxy_form.field == 2;
                        if let Some(buf) = self.proxy_form.active_mut()
                            && (!is_port || c.is_ascii_digit())
                        {
                            buf.push(c);
                        }
                    }
                }
                _ => {}
            },
            Action::Backspace => match &mut self.mode {
                Mode::Search(s) => {
                    s.pop();
                    self.filter = s.clone();
                    self.rebuild();
                }
                Mode::Add(s)
                | Mode::Edit(s)
                | Mode::CommandPalette(s)
                | Mode::RuleAdd(s)
                | Mode::RuleExplain(s) => {
                    s.pop();
                }
                Mode::AddProxy => {
                    if let Some(buf) = self.proxy_form.active_mut() {
                        buf.pop();
                    }
                }
                _ => {}
            },
            Action::DeleteWord => match &mut self.mode {
                Mode::Search(s) => {
                    delete_prev_word(s);
                    self.filter = s.clone();
                    self.rebuild();
                }
                Mode::Add(s)
                | Mode::Edit(s)
                | Mode::CommandPalette(s)
                | Mode::RuleAdd(s)
                | Mode::RuleExplain(s) => {
                    delete_prev_word(s);
                }
                Mode::AddProxy => {
                    if let Some(buf) = self.proxy_form.active_mut() {
                        delete_prev_word(buf);
                    }
                }
                _ => {}
            },
            Action::ClearInput => match &mut self.mode {
                Mode::Search(s) => {
                    s.clear();
                    self.filter.clear();
                    self.rebuild();
                }
                Mode::Add(s)
                | Mode::Edit(s)
                | Mode::CommandPalette(s)
                | Mode::RuleAdd(s)
                | Mode::RuleExplain(s) => {
                    s.clear();
                }
                Mode::AddProxy => {
                    if let Some(buf) = self.proxy_form.active_mut() {
                        buf.clear();
                    }
                }
                _ => {}
            },
            Action::Submit => match std::mem::replace(&mut self.mode, Mode::Normal) {
                Mode::Search(_) => {}
                Mode::Add(s) => {
                    if !s.trim().is_empty() {
                        self.import(s);
                    }
                }
                Mode::AddProxy => {
                    let form = self.proxy_form.clone();
                    let (mut host, mut port_str) =
                        (form.host.trim().to_string(), form.port.trim().to_string());
                    // Convenience: if user pasted `1.2.3.4:1080` into Host, split it automatically.
                    if host.contains(':')
                        && !host.starts_with('[')
                        && let (h, Some(p)) = vortex_core::model::parse_host_port(&host)
                        && !h.contains(':')
                    {
                        host = h;
                        port_str = p.to_string();
                    } else if host.starts_with('[')
                        && host.contains("]:")
                        && let (h, Some(p)) = vortex_core::model::parse_host_port(&host)
                    {
                        host = h;
                        port_str = p.to_string();
                    }
                    let port_opt = if port_str.is_empty() {
                        Some(match form.scheme() {
                            "http" => 8080,
                            "https" => 443,
                            _ => 1080,
                        })
                    } else {
                        port_str.parse::<u16>().ok().filter(|&p| p > 0)
                    };
                    let Some(port) = port_opt else {
                        self.mode = Mode::AddProxy;
                        self.toast("INVALID PORT (1–65535)", false);
                        return false;
                    };
                    match vortex_core::parser::build_proxy_uri(
                        form.scheme(),
                        &host,
                        port,
                        Some(&form.user),
                        Some(&form.pass),
                        Some(&form.name),
                    ) {
                        Ok(uri) => self.import(uri),
                        Err(e) => {
                            self.mode = Mode::AddProxy;
                            self.toast(format!("PROXY ERROR: {e}"), false);
                        }
                    }
                }
                Mode::Edit(s) => {
                    self.rename(s);
                }
                Mode::CommandPalette(cmd) => {
                    if self.execute_palette_cmd(&cmd) {
                        return true;
                    }
                }
                Mode::RuleAdd(spec) => {
                    let trimmed = spec.trim();
                    if !trimmed.is_empty() {
                        let changed = if let Some(app_name) = trimmed.strip_prefix("app:") {
                            self.rules_cfg.add_process_rule(
                                app_name.trim(),
                                vortex_core::routing::RuleAction::Direct,
                            )
                        } else if let Some(block_dom) = trimmed.strip_prefix("block:") {
                            self.rules_cfg.add_block_domain(block_dom.trim())
                        } else {
                            let dom = trimmed.strip_prefix("direct:").unwrap_or(trimmed).trim();
                            self.rules_cfg.add_bypass_domain(dom)
                        };
                        if changed {
                            self.persist_rules_cfg();
                            self.toast(format!("ADDED RULE: {trimmed}"), true);
                        } else {
                            self.toast("RULE ALREADY PRESENT", false);
                        }
                    }
                    self.mode = Mode::Rules;
                }
                Mode::RuleExplain(target) => {
                    let t = target.trim();
                    if !t.is_empty() {
                        let res = self.rules_cfg.explain(t, None, None, Some(t));
                        self.toast(format!("{} -> {:?} ({})", t, res.action, res.reason), true);
                    }
                    self.mode = Mode::Rules;
                }
                _ => {}
            },
            Action::OpenCommandPalette => {
                self.mode = Mode::CommandPalette(String::new());
            }
            Action::KillFlow => {
                if self.show_flows {
                    let filtered: Vec<_> = self
                        .flows
                        .iter()
                        .filter(|fl| self.flows_filter.matches_flow(fl))
                        .collect();
                    if let Some(sel) = self.flows_list.selected().and_then(|i| filtered.get(i)) {
                        let id = sel.id.clone();
                        let tx = self.tx.clone();
                        thread::spawn(move || {
                            let res = if let Some(client) = active_ipc() {
                                match client.request_sync(&IpcRequest::KillFlow { id: id.clone() })
                                {
                                    Ok(IpcResponse::Ok) => Ok(id),
                                    Ok(IpcResponse::Error(e)) => Err(e),
                                    Err(e) => Err(format!("{e:#}")),
                                    _ => Err("unexpected daemon response".into()),
                                }
                            } else {
                                tunnel::kill_flow(&id)
                                    .map(|()| id)
                                    .map_err(|e| format!("{e:#}"))
                            };
                            let _ = tx.send(Msg::FlowKilled(res));
                        });
                    }
                }
            }
            Action::ToggleLogPause => {
                if self.show_log {
                    self.log_paused = !self.log_paused;
                    if !self.log_paused {
                        self.log_scroll = 0;
                    }
                    self.toast(
                        if self.log_paused {
                            "LOG STREAM PAUSED"
                        } else {
                            "LOG STREAM RESUMED"
                        },
                        true,
                    );
                }
            }
            Action::ScrollLogUp => {
                if self.show_log {
                    self.log_scroll = self.log_scroll.saturating_add(5);
                }
            }
            Action::ScrollLogDown => {
                if self.show_log {
                    self.log_scroll = self.log_scroll.saturating_sub(5);
                }
            }
            Action::NewCustomConfig => {
                self.mode = Mode::CustomConfigMenu;
            }
            Action::NewCustomXray => {
                self.mode = Mode::Normal;
                self.pending_external = Some(PendingExternalOp::NewCustom(
                    vortex_core::model::CoreEngine::Xray,
                ));
            }
            Action::NewCustomSingBox => {
                self.mode = Mode::Normal;
                self.pending_external = Some(PendingExternalOp::NewCustom(
                    vortex_core::model::CoreEngine::SingBox,
                ));
            }
            Action::EditConfig => {
                if let Some(p) = self.cur().cloned() {
                    self.mode = Mode::Normal;
                    self.pending_external = Some(PendingExternalOp::EditProfile {
                        id: p.id.clone(),
                        convert_json: false,
                    });
                }
            }
            Action::CycleTheme => {
                let next = theme::cycle_theme_preset();
                self.needs_full_redraw = true;
                self.toast(format!("THEME -> {next}"), true);
            }
            Action::TogglePreset(num) => {
                let key = match num {
                    1 => "bypass_lan",
                    2 => "block_ads",
                    3 => "direct_domestic",
                    4 => "proxy_all",
                    5 => "tls_fragment",
                    6 => "ipv6",
                    7 => "fake_dns",
                    8 => "stealth",
                    _ => return false,
                };
                if let Ok(state_on) = self.rules_cfg.toggle_preset(key) {
                    self.persist_rules_cfg();
                    self.toast(
                        format!(
                            "PRESET {} -> {}",
                            key.to_ascii_uppercase(),
                            if state_on { "ON" } else { "OFF" }
                        ),
                        true,
                    );
                }
            }
            Action::AddRulePrompt => {
                self.mode = Mode::RuleAdd(String::new());
            }
            Action::DeleteRule => {
                if self
                    .rules_list
                    .selected()
                    .is_some_and(|i| i < self.rules_cfg.custom_rules.len())
                {
                    self.mode = Mode::Confirm(ConfirmKind::DeleteRule);
                }
            }
            Action::ExplainRulePrompt => {
                self.mode = Mode::RuleExplain(String::new());
            }
            Action::RunLeakAudit => {
                self.launch_leak_audit();
            }
            Action::RefreshBaselineIp => {
                self.start("capturing baseline");
                let tx = self.tx.clone();
                thread::spawn(move || {
                    let ip = if let Some(client) = active_ipc() {
                        match client.request_sync(&IpcRequest::SetBaselineIp { ip: None }) {
                            Ok(IpcResponse::Status(st)) => st.baseline_ip,
                            _ => None,
                        }
                    } else {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .ok();
                        let res = rt.and_then(|r| {
                            r.block_on(vortex_core::leak::fetch_public_ip(Duration::from_secs(3)))
                        });
                        if let Some(ref ip_str) = res {
                            vortex_core::leak::save_baseline_ip(ip_str);
                        }
                        res
                    };
                    let _ = tx.send(Msg::BaselineRefreshed(ip));
                });
            }
            Action::ShowAnalytics => {
                if let Some(client) = active_ipc() {
                    let tx = self.tx.clone();
                    thread::spawn(move || {
                        let hist = match client.request_sync(&IpcRequest::GetHistory) {
                            Ok(IpcResponse::History(h)) => *h,
                            _ => vortex_core::history::TrafficHistory::load(),
                        };
                        let subs = match client.request_sync(&IpcRequest::GetSubs) {
                            Ok(IpcResponse::Subs(s)) => s,
                            _ => storage::load_subs(),
                        };
                        let _ = tx.send(Msg::AnalyticsLoaded(hist, subs));
                    });
                } else {
                    if !cfg!(test) {
                        self.history_cache = vortex_core::history::TrafficHistory::load();
                        self.subs = storage::load_subs();
                    }
                    self.mode = Mode::Analytics;
                }
            }
            Action::CycleFailoverMode => {
                use vortex_core::probe::SelectionMode;
                let next = match self.selection_mode {
                    SelectionMode::Manual => SelectionMode::AutoBest,
                    SelectionMode::AutoBest => SelectionMode::FallbackGroup,
                    SelectionMode::FallbackGroup => SelectionMode::LoadBalanceGroup,
                    SelectionMode::LoadBalanceGroup => SelectionMode::Manual,
                };
                self.selection_mode = next;
                if let Some(client) = active_ipc() {
                    let tx = self.tx.clone();
                    thread::spawn(move || {
                        if let Err(e) =
                            client.request_sync(&IpcRequest::SetSelectionMode { mode: next })
                        {
                            let _ = tx.send(Msg::Toast(format!("FAILOVER SYNC ERR: {e:#}"), false));
                        }
                    });
                }
                self.toast(format!("FAILOVER POLICY: {next:?}"), true);
            }
            Action::ExportConfig => {
                if let Some(p_meta) = &self.qr_profile {
                    match crate::cli::profiles::load_local_profile(&p_meta.id)
                        .and_then(|p| crate::share::export_to_file(&p))
                    {
                        Ok(path) => {
                            let p_str = path.display().to_string();
                            self.toast(format!("Exported to {p_str}"), true);
                            self.qr_exported = Some(p_str);
                        }
                        Err(e) => self.toast(format!("Export failed: {e}"), false),
                    }
                }
            }
            Action::NextSub => {
                let n = self.subs.len();
                if n > 0 {
                    let cur = self.subs_list.selected().unwrap_or(0);
                    self.subs_list.select(Some((cur + 1).rem_euclid(n)));
                }
            }
            Action::PrevSub => {
                let n = self.subs.len();
                if n > 0 {
                    let cur = self.subs_list.selected().unwrap_or(0) as i32;
                    self.subs_list
                        .select(Some((cur - 1).rem_euclid(n as i32) as usize));
                }
            }
            Action::SyncSelectedSub => {
                if let Some(i) = self.subs_list.selected().and_then(|i| self.subs.get(i)) {
                    let id = i.id.clone();
                    self.sync_single_sub(id);
                }
            }
            Action::DeleteSub => {
                if self
                    .subs_list
                    .selected()
                    .is_some_and(|i| i < self.subs.len())
                {
                    self.mode = Mode::Confirm(ConfirmKind::DeleteSub);
                }
            }
            Action::RetryProbe => {
                if let Some(p) = self.cur().cloned() {
                    self.start("reconnaissance probe");
                    self.toast(format!("RE-PROBING NODE // TARGET: {}", p.name), true);
                    let tx = self.tx.clone();
                    thread::spawn(move || {
                        let r = run_recon_ipc_or_local(&p);
                        let _ = tx.send(Msg::ReconDone(r));
                    });
                }
            }
            Action::RetrySpeedTest => {
                if !self.speed_running {
                    self.start("speed benchmark");
                    self.toast("INITIATING MULTI-STREAM SPEED BENCHMARK...", true);
                    self.speed_result = None;
                    self.speed_running = true;
                    let tx = self.tx.clone();
                    thread::spawn(move || {
                        let res = run_speed_ipc_or_local();
                        let _ = tx.send(Msg::SpeedDone(res));
                    });
                }
            }
        }
        false
    }

    fn execute_palette_cmd(&mut self, raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        let mut parts = trimmed.splitn(2, ' ');
        let verb = parts.next().unwrap_or("").to_ascii_lowercase();
        let arg = parts.next().unwrap_or("").trim();
        match verb.as_str() {
            "q" | "quit" | "exit" => return self.apply(Action::Quit),
            "mode" => match arg.to_ascii_lowercase().as_str() {
                "tunnel" | "tun" => self.set_operational_mode(OperationalMode::Tunnel),
                "proxy" | "socks" => self.set_operational_mode(OperationalMode::Proxy),
                _ => self.toggle_mode(),
            },
            "shield" => {
                if arg.is_empty()
                    || (arg.eq_ignore_ascii_case("on") && !self.shield_armed)
                    || (arg.eq_ignore_ascii_case("off") && self.shield_armed)
                {
                    self.toggle_shield();
                }
            }
            "connect" | "use" if !arg.is_empty() => {
                let q = arg.to_ascii_lowercase();
                if let Some(pos) = self
                    .view
                    .iter()
                    .position(|&idx| self.profiles[idx].name.to_ascii_lowercase().contains(&q))
                {
                    self.list.select(Some(pos));
                    self.connect();
                } else if let Some(p) = self
                    .profiles
                    .iter()
                    .find(|p| p.name.to_ascii_lowercase().contains(&q))
                    .cloned()
                {
                    self.connect_profile(p);
                } else {
                    self.toast(format!("NODE NOT FOUND: {arg}"), false);
                }
            }
            "disconnect" | "down" => self.disconnect(),
            "failover" => {
                use vortex_core::probe::SelectionMode;
                let chosen = match arg.to_ascii_lowercase().as_str() {
                    "manual" => Some((SelectionMode::Manual, "FAILOVER -> MANUAL")),
                    "auto" | "best" => Some((SelectionMode::AutoBest, "FAILOVER -> AUTO_BEST")),
                    "fallback" => Some((SelectionMode::FallbackGroup, "FAILOVER -> FALLBACK")),
                    "lb" | "load_balance" => {
                        Some((SelectionMode::LoadBalanceGroup, "FAILOVER -> LOAD_BALANCE"))
                    }
                    _ => None,
                };
                if let Some((mode, msg)) = chosen {
                    self.selection_mode = mode;
                    if let Some(c) = active_ipc() {
                        let tx = self.tx.clone();
                        thread::spawn(move || {
                            if let Err(e) = c.request_sync(&IpcRequest::SetSelectionMode { mode }) {
                                let _ =
                                    tx.send(Msg::Toast(format!("FAILOVER SYNC ERR: {e:#}"), false));
                            }
                        });
                    }
                    self.toast(msg, true);
                } else {
                    let _ = self.apply(Action::CycleFailoverMode);
                }
            }
            "rule" => {
                if let Some(rest) = arg.strip_prefix("add ") {
                    let item = rest.trim();
                    let changed = if let Some(app_name) = item.strip_prefix("app:") {
                        self.rules_cfg.add_process_rule(
                            app_name.trim(),
                            vortex_core::routing::RuleAction::Direct,
                        )
                    } else if let Some(blk) = item.strip_prefix("block:") {
                        self.rules_cfg.add_block_domain(blk.trim())
                    } else {
                        self.rules_cfg.add_bypass_domain(item)
                    };
                    if changed {
                        self.persist_rules_cfg();
                        self.toast(format!("RULE ADDED: {item}"), true);
                    }
                } else {
                    let _ = self.apply(Action::ManageRules);
                }
            }
            "explain" if !arg.is_empty() => {
                let res = self.rules_cfg.explain(arg, None, None, Some(arg));
                self.toast(format!("{arg} -> {:?} ({})", res.action, res.reason), true);
            }
            "leak" | "leaks" => self.launch_leak_audit(),
            "stats" | "analytics" | "history" => {
                let _ = self.apply(Action::ShowAnalytics);
            }
            "subs" => {
                let _ = self.apply(Action::ManageSubs);
            }
            "flows" => {
                let _ = self.apply(Action::ToggleFlows);
            }
            "logs" | "log" => {
                let _ = self.apply(Action::ToggleLog);
            }
            "core" | "xray" => {
                self.launch_core_op(arg);
            }
            "proxy" => {
                let rest = arg.strip_prefix("add").map(str::trim).unwrap_or(arg);
                if rest.is_empty() {
                    self.proxy_form.reset();
                    self.mode = Mode::AddProxy;
                } else {
                    let mut parts = rest.split_whitespace();
                    let addr = parts.next().unwrap_or("");
                    let scheme = parts.next().unwrap_or("socks5");
                    let (h, p_opt) = vortex_core::model::parse_host_port(addr);
                    if let Some(p) = p_opt {
                        match vortex_core::parser::build_proxy_uri(scheme, &h, p, None, None, None)
                        {
                            Ok(uri) => self.import(uri),
                            Err(e) => self.toast(format!("PROXY ERROR: {e}"), false),
                        }
                    } else {
                        self.import(rest.to_string());
                    }
                }
            }
            "theme" => {
                let next = if arg.is_empty() {
                    theme::cycle_theme_preset()
                } else {
                    theme::set_theme_preset(arg)
                };
                self.needs_full_redraw = true;
                self.toast(format!("THEME -> {next}"), true);
            }
            "custom" => {
                let eng = match arg.to_ascii_lowercase().as_str() {
                    "sing-box" | "singbox" | "sb" => Some(vortex_core::model::CoreEngine::SingBox),
                    "xray" | "v2ray" | "xr" => Some(vortex_core::model::CoreEngine::Xray),
                    _ => None,
                };
                if let Some(e) = eng {
                    self.pending_external = Some(PendingExternalOp::NewCustom(e));
                } else {
                    self.mode = Mode::CustomConfigMenu;
                }
            }
            "edit" => {
                if let Some(p) = self.cur().cloned() {
                    let convert_json = arg.contains("--json") || arg.contains("json");
                    self.pending_external = Some(PendingExternalOp::EditProfile {
                        id: p.id.clone(),
                        convert_json,
                    });
                } else {
                    self.toast("NO NODE SELECTED", false);
                }
            }
            "stealth" => {
                let enable = if arg.is_empty() {
                    !self.rules_cfg.presets.stealth
                } else {
                    matches!(
                        arg.to_ascii_lowercase().as_str(),
                        "on" | "1" | "true" | "yes"
                    )
                };
                self.rules_cfg.set_stealth(enable);
                self.persist_rules_cfg();
                self.toast(
                    format!(
                        "STEALTH ANTI-DPI -> {}",
                        if enable {
                            "ON (Fragment+Noise+FakeDNS)"
                        } else {
                            "OFF"
                        }
                    ),
                    true,
                );
            }
            _ => self.toast(format!("UNKNOWN PALETTE COMMAND: {trimmed}"), false),
        }
        false
    }
}

fn run_speed_ipc_or_local() -> std::result::Result<SpeedResult, String> {
    if let Some(client) = active_ipc() {
        return match client
            .request_sync(&IpcRequest::RunSpeedTest)
            .map_err(|e| format!("{e:#}"))?
        {
            IpcResponse::Speed(r) => Ok(r),
            IpcResponse::Error(e) => Err(e),
            _ => Err("unexpected daemon response".to_string()),
        };
    }
    benchmark::run_speed_test(benchmark::DEFAULT_TEST_DURATION_SECS).map_err(|e| format!("{e:#}"))
}

fn run_recon_ipc_or_local(p: &Profile) -> std::result::Result<ReconReport, String> {
    if let Some(client) = active_ipc() {
        return match client
            .request_sync(&IpcRequest::RunRecon {
                profile_id: p.id.clone(),
            })
            .map_err(|e| format!("{e:#}"))?
        {
            IpcResponse::Recon(r) => Ok(r),
            IpcResponse::Error(e) => Err(e),
            _ => Err("unexpected daemon response".to_string()),
        };
    }
    recon::probe_recon(p).map_err(|e| format!("{e:#}"))
}
