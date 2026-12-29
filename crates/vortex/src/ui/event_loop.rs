#![expect(
    unsafe_code,
    reason = "POSIX signal registration and self-pipe wakeup write"
)]
use super::{HIST, mode_select_layout, theme};
use crate::keymap::{self, Action, ConfirmKind, Mode};
use anyhow::Result;
use crossterm::{
    event::{
        self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
        Event, KeyEvent, MouseButton, MouseEvent, MouseEventKind,
    },
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{prelude::*, widgets::ListState};
use std::{
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::stdout,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant},
};

use vortex_core::benchmark::{self, SpeedResult};
use vortex_core::ipc::{DaemonStatus, IpcRequest, IpcResponse};
use vortex_core::model::OperationalMode;
use vortex_core::model::{Profile, Security, Transport};
use vortex_core::ping::{self, Ping};
use vortex_core::recon::{self, ReconReport};
use vortex_core::shield;
use vortex_core::storage;
use vortex_core::tunnel::{self, ActiveFlow, Session};

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);
static RESIZE_FLAG: AtomicBool = AtomicBool::new(false);

use super::tty::{
    MsgSender, WAKE_WRITE_FD, WaitOutcome, WakePipe, active_ipc, next_wait_timeout,
    terminal_disconnected, wait_for_tui_wakeup,
};

fn session_from_status(st: &DaemonStatus, fallback: &Profile) -> Session {
    let ap = st.active_profile.as_ref().unwrap_or(fallback);
    Session {
        id: ap.id.clone(),
        name: ap.name.clone(),
        kind: ap.kind,
        server: st
            .server_endpoint
            .clone()
            .unwrap_or_else(|| ap.server.clone()),
        iface: st.iface.clone().unwrap_or_else(|| "vx0".into()),
        pid: st.pid,
        sidecar_pid: None,
        backend: st.backend.clone(),
        since: tunnel::now().saturating_sub(st.uptime_secs),
        conf: String::new(),
    }
}

fn disconnect_via_ipc_or_local() -> std::result::Result<(), String> {
    if let Some(client) = active_ipc() {
        return match client
            .request_sync(&IpcRequest::Disconnect)
            .map_err(|e| format!("{e:#}"))?
        {
            IpcResponse::Status(_) | IpcResponse::Ok => Ok(()),
            IpcResponse::Error(e) => Err(e),
            _ => Ok(()),
        };
    }
    tunnel::disconnect().map_err(|e| format!("{e:#}"))
}

fn delete_prev_word(s: &mut String) {
    let trimmed_len = s.trim_end().len();
    s.truncate(trimmed_len);
    while s.chars().last().is_some_and(|c| !c.is_whitespace()) {
        s.pop();
    }
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum Msg {
    Connected(Result<Session, String>),
    Disconnected(Result<(), String>),
    Imported(Result<usize, String>),
    SubsUpdated(Result<(usize, Vec<String>), String>),
    SubsLoaded(Vec<vortex_core::model::Subscription>),
    RulesLoaded(vortex_core::routing::RulesConfig),
    ProfilesLoaded(Vec<Profile>),
    ShieldToggled(Result<bool, String>),
    CoreOpDone(Result<String, String>),
    ClipboardPayload(Result<(String, bool), String>),
    Toast(String, bool),
    Ip(String),
    Ping(String, Ping),
    Rtt(Option<u32>),
    ReconDone(Result<ReconReport, String>),
    SpeedDone(Result<SpeedResult, String>),
    Flows(Vec<ActiveFlow>),
    LeakDone(vortex_core::model::LeakReport),
    BaselineRefreshed(Option<String>),
    FlowKilled(std::result::Result<String, String>),
    DaemonEvent(vortex_core::ipc::DaemonEvent),
    AnalyticsLoaded(
        vortex_core::history::TrafficHistory,
        Vec<vortex_core::model::Subscription>,
    ),
    LogsRefreshed(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortMode {
    #[default]
    Name,
    Latency,
    Transport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportFilter {
    #[default]
    All,
    Tcp,
    Udp,
}

impl TransportFilter {
    pub fn cycle(&self) -> Self {
        match self {
            TransportFilter::All => TransportFilter::Tcp,
            TransportFilter::Tcp => TransportFilter::Udp,
            TransportFilter::Udp => TransportFilter::All,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            TransportFilter::All => "ALL",
            TransportFilter::Tcp => "TCP",
            TransportFilter::Udp => "UDP",
        }
    }

    pub fn matches_profile(&self, p: &Profile) -> bool {
        match self {
            TransportFilter::All => true,
            TransportFilter::Tcp => p.transport.is_tcp(),
            TransportFilter::Udp => p.transport.is_udp(),
        }
    }

    pub fn matches_flow(&self, f: &ActiveFlow) -> bool {
        match self {
            TransportFilter::All => true,
            TransportFilter::Tcp => f.network.eq_ignore_ascii_case("tcp"),
            TransportFilter::Udp => f.network.eq_ignore_ascii_case("udp"),
        }
    }
}

pub struct App {
    pub(crate) profiles: Vec<Profile>,
    /// indices into `profiles` after filter + sort
    pub(crate) view: Vec<usize>,
    pub(crate) list: ListState,
    pub(crate) filter: String,
    pub(crate) sort_mode: SortMode,
    pub(crate) transport_filter: TransportFilter,
    pub(crate) flows_filter: TransportFilter,
    pub(crate) mode: Mode,
    pub(crate) focused_panel: usize,
    pub(crate) session: Option<Session>,
    pub(crate) busy: Option<&'static str>,
    pub(crate) busy_since: Instant,
    pub(crate) toast: Option<(String, bool, Instant)>,
    pub(crate) show_log: bool,
    pub(crate) show_flows: bool,
    pub(crate) flows: Vec<ActiveFlow>,
    pub(crate) flows_busy: bool,
    pub(crate) last_flows_tick: Instant,
    pub(crate) shield_armed: bool,
    pub(crate) down: Vec<u64>,
    pub(crate) up: Vec<u64>,
    pub(crate) down_peak: u64,
    pub(crate) up_peak: u64,
    pub(crate) rtt_hist: Vec<u64>,
    pub(crate) rtt: Option<u32>,
    pub(crate) rtt_busy: bool,
    pub(crate) last_rtt: Instant,
    pub(crate) last: Option<(u64, u64)>,
    pub(crate) base: (u64, u64),
    pub(crate) last_tick: Instant,
    pub(crate) ip: String,
    pub(crate) pings: HashMap<String, Ping>,
    pub(crate) pending: HashSet<String>,
    pub(crate) qr_profile: Option<Profile>,
    pub(crate) qr_code: Option<Result<String, String>>,
    pub(crate) qr_exported: Option<String>,
    pub(crate) subs: Vec<vortex_core::model::Subscription>,
    pub(crate) subs_list: ListState,
    pub(crate) rules_cfg: vortex_core::routing::RulesConfig,
    pub(crate) rules_list: ListState,
    pub(crate) recon_report: Option<Result<ReconReport, String>>,
    pub(crate) speed_result: Option<SpeedResult>,
    pub(crate) speed_running: bool,
    pub(crate) op_mode: OperationalMode,
    pub(crate) xray_ver: Option<String>,
    pub(crate) singbox_ver: Option<String>,
    pub(crate) selection_mode: vortex_core::probe::SelectionMode,
    pub(crate) logs: Vec<String>,
    pub(crate) logs_busy: bool,
    pub(crate) log_scroll: usize,
    pub(crate) log_paused: bool,
    pub(crate) flows_list: ListState,
    pub(crate) help_scroll: usize,
    pub(crate) leak_report: Option<vortex_core::model::LeakReport>,
    pub(crate) leak_running: bool,
    pub(crate) history_cache: vortex_core::history::TrafficHistory,
    pub(crate) last_area: Rect,
    pub(crate) list_inner_area: Rect,
    pub(crate) mode_pill_cols: (u16, u16),
    pub(crate) last_click: Option<(u16, u16, Instant)>,
    pub(crate) needs_full_redraw: bool,
    pub(crate) daemon_stream_active: Arc<AtomicBool>,
    pub(crate) stream_stop: Arc<AtomicBool>,
    pub(crate) tx: MsgSender,
    pub(crate) rx: Receiver<Msg>,
    wake: Option<Arc<WakePipe>>,
}

impl Drop for App {
    fn drop(&mut self) {
        self.stream_stop.store(true, Ordering::SeqCst);
    }
}

pub(crate) fn push(v: &mut Vec<u64>, x: u64) {
    v.push(x);
    if v.len() > HIST {
        v.remove(0);
    }
}

impl App {
    pub(crate) fn new() -> Self {
        let (raw_tx, rx) = mpsc::channel();
        let wake = WakePipe::new(!cfg!(test)).ok().map(Arc::new);
        let tx = MsgSender {
            tx: raw_tx,
            wake: wake.clone(),
        };
        let ipc_client = active_ipc();
        let ipc_status = ipc_client.as_ref().and_then(|c| {
            match c.request_sync(&IpcRequest::GetStatus).ok()? {
                IpcResponse::Status(s) => Some(s),
                _ => None,
            }
        });
        let profiles = if cfg!(test) {
            Vec::new()
        } else {
            ipc_client
                .as_ref()
                .and_then(|c| match c.request_sync(&IpcRequest::GetProfiles).ok()? {
                    IpcResponse::Profiles(p) if !p.is_empty() => Some(p),
                    _ => None,
                })
                .unwrap_or_else(storage::load_all)
        };
        let session = if cfg!(test) {
            None
        } else {
            tunnel::load_session().or_else(|| {
                ipc_status
                    .as_ref()
                    .filter(|st| st.connected)
                    .and_then(|st| {
                        st.active_profile
                            .as_ref()
                            .map(|p| session_from_status(st, p))
                    })
            })
        };
        let shield_armed = ipc_status.as_ref().map_or_else(
            || {
                if cfg!(test) {
                    false
                } else {
                    shield::is_armed()
                }
            },
            |st| st.shield_armed,
        );
        let op_mode = ipc_status.as_ref().map_or_else(
            || {
                if cfg!(test) {
                    OperationalMode::Tunnel
                } else {
                    vortex_core::storage::get_mode_preference()
                }
            },
            |st| st.mode,
        );
        let xray_ver = ipc_status
            .as_ref()
            .and_then(|st| st.xray_version.clone())
            .or_else(|| {
                if cfg!(test) {
                    None
                } else {
                    vortex_core::xray::active_xray_version()
                }
            });
        let singbox_ver = ipc_status
            .as_ref()
            .and_then(|st| st.singbox_version.clone())
            .or_else(|| {
                if cfg!(test) {
                    None
                } else {
                    vortex_core::privilege::resolve_singbox_binary()
                        .and_then(|p| vortex_core::privilege::get_singbox_version(&p))
                }
            });
        let selection_mode = ipc_status
            .as_ref()
            .map(|st| st.selection_mode)
            .unwrap_or_default();
        let initial_rules = if cfg!(test) {
            vortex_core::routing::RulesConfig::default()
        } else {
            ipc_client
                .as_ref()
                .and_then(
                    |c| match c.request_sync(&IpcRequest::GetRulesConfig).ok()? {
                        IpcResponse::RulesConfig(r) => Some(*r),
                        _ => None,
                    },
                )
                .unwrap_or_else(vortex_core::routing::RulesConfig::load)
        };
        let initial_logs = if cfg!(test) {
            Vec::new()
        } else {
            ipc_client
                .as_ref()
                .and_then(
                    |c| match c.request_sync(&IpcRequest::GetLogs { lines: 120 }).ok()? {
                        IpcResponse::Logs(l) => Some(l),
                        _ => None,
                    },
                )
                .unwrap_or_else(|| tunnel::tail_log(120))
        };

        let daemon_stream_active = Arc::new(AtomicBool::new(false));
        let stream_stop = Arc::new(AtomicBool::new(false));

        let mut a = App {
            profiles,
            view: vec![],
            list: ListState::default(),
            filter: String::new(),
            sort_mode: SortMode::Name,
            transport_filter: TransportFilter::All,
            flows_filter: TransportFilter::All,
            mode: Mode::Normal,
            focused_panel: 1,
            session,
            busy: None,
            busy_since: Instant::now(),
            toast: None,
            show_log: false,
            show_flows: false,
            flows: vec![],
            flows_busy: false,
            last_flows_tick: Instant::now(),
            shield_armed,
            down: vec![],
            up: vec![],
            down_peak: 0,
            up_peak: 0,
            rtt_hist: vec![],
            rtt: None,
            rtt_busy: false,
            last_rtt: Instant::now(),
            last: None,
            base: (0, 0),
            last_tick: Instant::now(),
            ip: String::new(),
            pings: HashMap::new(),
            pending: HashSet::new(),
            qr_profile: None,
            qr_code: None,
            qr_exported: None,
            subs: vec![],
            subs_list: ListState::default(),
            rules_cfg: initial_rules,
            rules_list: ListState::default(),
            recon_report: None,
            speed_result: None,
            speed_running: false,
            op_mode,
            xray_ver,
            singbox_ver,
            selection_mode,
            logs: initial_logs,
            logs_busy: false,
            log_scroll: 0,
            log_paused: false,
            flows_list: ListState::default(),
            help_scroll: 0,
            leak_report: None,
            leak_running: false,
            history_cache: vortex_core::history::TrafficHistory::default(),
            last_area: Rect::default(),
            list_inner_area: Rect::default(),
            mode_pill_cols: (0, 0),
            last_click: None,
            needs_full_redraw: false,
            daemon_stream_active: daemon_stream_active.clone(),
            stream_stop: stream_stop.clone(),
            tx,
            rx,
            wake,
        };

        // Auto-reconnecting daemon event stream (survives vortexd restarts cleanly)
        if !cfg!(test)
            && let Some(ref client) = ipc_client
        {
            let sock = client.sock_path.clone();
            let ev_tx = a.tx.clone();
            let active_flag = daemon_stream_active;
            let stop_flag = stream_stop;
            thread::spawn(move || {
                let mut backoff = Duration::from_secs(1);
                while !stop_flag.load(Ordering::Relaxed) {
                    match std::os::unix::net::UnixStream::connect(&sock) {
                        Ok(mut stream) => {
                            if vortex_core::ipc::write_frame_sync(
                                &mut stream,
                                &IpcRequest::SubscribeEvents,
                            )
                            .is_ok()
                            {
                                active_flag.store(true, Ordering::Relaxed);
                                backoff = Duration::from_secs(1);
                                while !stop_flag.load(Ordering::Relaxed) {
                                    match vortex_core::ipc::read_frame_sync::<
                                        _,
                                        vortex_core::ipc::DaemonEvent,
                                    >(&mut stream)
                                    {
                                        Ok(ev) => {
                                            if ev_tx.send(Msg::DaemonEvent(ev)).is_err() {
                                                active_flag.store(false, Ordering::Relaxed);
                                                return;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                active_flag.store(false, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            active_flag.store(false, Ordering::Relaxed);
                        }
                    }
                    if stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(15));
                }
            });
        }

        a.rebuild();
        if !cfg!(test) {
            let want = a
                .session
                .as_ref()
                .map(|s| s.id.clone())
                .or_else(storage::last);
            if let Some(id) = want
                && let Some(i) = a.view.iter().position(|&i| a.profiles[i].id == id)
            {
                a.list.select(Some(i));
            }
            if let Some(s) = &a.session {
                a.base = tunnel::bytes(&s.iface).unwrap_or((0, 0));
                a.spawn_ip();
            } else {
                a.test(false);
                if ipc_client.is_none() {
                    let preflight = vortex_core::privilege::run_preflight_check();
                    let has_tun_caps = preflight.singbox_has_caps
                        || (!preflight.singbox_found && preflight.xray_has_caps);
                    if !preflight.is_root && !has_tun_caps {
                        if !preflight.tun_device_exists {
                            a.toast = Some((
                                "PREFLIGHT: /dev/net/tun missing — run `sudo modprobe tun`".into(),
                                false,
                                Instant::now(),
                            ));
                        } else if !preflight.can_sudo_passwordless {
                            a.toast = Some((
                                "PREFLIGHT: sing-box lacks CAP_NET_ADMIN — run `vortex setup` for passwordless TUN".into(),
                                false,
                                Instant::now(),
                            ));
                        }
                    }
                }
            }
        }
        a
    }

    pub(crate) fn cur(&self) -> Option<&Profile> {
        let idx = *self.view.get(self.list.selected()?)?;
        self.profiles.get(idx)
    }

    pub(crate) fn toast(&mut self, m: impl Into<String>, ok: bool) {
        self.toast = Some((m.into(), ok, Instant::now()));
    }

    pub(crate) fn rebuild(&mut self) {
        let keep = self.cur().map(|p| p.id.clone());
        let f = self.filter.to_lowercase();
        let clean_f = f.trim_start_matches('/');
        let mut v: Vec<usize> = (0..self.profiles.len())
            .filter(|&i| {
                let p = &self.profiles[i];
                if !self.transport_filter.matches_profile(p) {
                    return false;
                }
                if f.is_empty() {
                    return true;
                }
                let t_disp = p.display_transport().to_lowercase();
                let matches_target = |s: &str| {
                    let sl = s.to_lowercase();
                    sl.contains(&f) || (!clean_f.is_empty() && sl.contains(clean_f))
                };
                matches_target(&p.name)
                    || matches_target(p.kind.tag())
                    || matches_target(&p.server)
                    || matches_target(&t_disp)
                    || (clean_f == "udp" && p.transport.is_udp())
                    || (clean_f == "tcp" && p.transport.is_tcp())
                    || (clean_f == "ws" && p.transport == Transport::Ws)
                    || (clean_f == "grpc" && p.transport == Transport::Grpc)
                    || (clean_f == "quic" && p.transport == Transport::Quic)
                    || (clean_f == "reality" && p.security == Security::Reality)
            })
            .collect();
        match self.sort_mode {
            SortMode::Latency => {
                v.sort_by(|&a, &b| {
                    let key = |idx: usize| match self.pings.get(&self.profiles[idx].id) {
                        Some(Ping::Ms(m)) => (0u8, *m),
                        None => (1u8, 0),
                        Some(Ping::Timeout) => (2u8, 0),
                    };
                    key(a).cmp(&key(b)).then_with(|| {
                        self.profiles[a]
                            .name
                            .to_lowercase()
                            .cmp(&self.profiles[b].name.to_lowercase())
                    })
                });
            }
            SortMode::Transport => {
                v.sort_by(|&a, &b| {
                    let pa = &self.profiles[a];
                    let pb = &self.profiles[b];
                    pa.display_transport()
                        .cmp(&pb.display_transport())
                        .then_with(|| pa.name.to_lowercase().cmp(&pb.name.to_lowercase()))
                });
            }
            SortMode::Name => {
                v.sort_by(|&a, &b| {
                    let pa = &self.profiles[a];
                    let pb = &self.profiles[b];
                    pa.name
                        .to_lowercase()
                        .cmp(&pb.name.to_lowercase())
                        .then_with(|| pa.id.cmp(&pb.id))
                });
            }
        }
        self.view = v;
        let idx = keep
            .and_then(|id| {
                self.view
                    .iter()
                    .position(|&i| self.profiles.get(i).map(|p| &p.id) == Some(&id))
            })
            .unwrap_or_else(|| self.list.selected().unwrap_or(0));
        self.list.select(if self.view.is_empty() {
            None
        } else {
            Some(idx.min(self.view.len() - 1))
        });
    }

    pub(crate) fn apply_profiles(&mut self, profiles: Vec<Profile>) {
        self.profiles = profiles;
        self.pings
            .retain(|id, _| self.profiles.iter().any(|p| &p.id == id));
        self.pending
            .retain(|id| self.profiles.iter().any(|p| &p.id == id));
        self.rebuild();
    }

    pub(crate) fn reload_async(&mut self) {
        if let Some(client) = active_ipc() {
            let tx = self.tx.clone();
            thread::spawn(move || {
                let profiles = match client.request_sync(&IpcRequest::GetProfiles) {
                    Ok(IpcResponse::Profiles(p)) => p,
                    _ => storage::load_all(),
                };
                let _ = tx.send(Msg::ProfilesLoaded(profiles));
            });
        } else {
            self.apply_profiles(storage::load_all());
        }
    }

    pub(crate) fn start(&mut self, what: &'static str) {
        self.busy = Some(what);
        self.busy_since = Instant::now();
    }

    pub(crate) fn spawn_ip(&self) {
        let tx = self.tx.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(1200));
            let _ = tx.send(Msg::Ip(tunnel::public_ip()));
        });
    }

    /// Latency-test the visible profiles (or just the selected one).
    pub(crate) fn test(&mut self, only_selected: bool) {
        if self.session.is_some() {
            return self.toast(
                "disconnect first — server latency can't be measured through the tunnel",
                false,
            );
        }
        let jobs: Vec<Profile> = if only_selected {
            self.cur().cloned().into_iter().collect()
        } else {
            self.view
                .iter()
                .map(|&i| self.profiles[i].clone())
                .collect()
        };
        if jobs.is_empty() {
            return;
        }
        for p in &jobs {
            self.pending.insert(p.id.clone());
        }
        let tx = Mutex::new(self.tx.clone());
        ping::run_pool(jobs, 12, move |id, r| {
            if let Ok(t) = tx.lock() {
                let _ = t.send(Msg::Ping(id, r));
            }
        });
    }

    pub(crate) fn connect(&mut self) {
        if let Some(p) = self.cur().cloned() {
            self.connect_profile(p);
        }
    }

    fn connect_profile(&mut self, p: Profile) {
        if self.busy.is_some() {
            return;
        }
        let ipc_opt = active_ipc();
        let is_proxy_only = self.op_mode.is_proxy()
            || std::env::var("VORTEX_MODE").is_ok_and(|m| m.eq_ignore_ascii_case("proxy"));

        if ipc_opt.is_none() && !is_proxy_only {
            let preflight = vortex_core::privilege::run_preflight_check();
            let standalone_xray = std::env::var("VORTEX_XRAY_STANDALONE")
                .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let has_backend_caps = if standalone_xray && p.needs_xray_core() {
                preflight.xray_has_caps
            } else {
                preflight.singbox_has_caps
            };
            if !preflight.is_root && !has_backend_caps && !preflight.can_sudo_passwordless {
                let _ = restore();
                println!(
                    "\r\n\x1b[1;36m◈ VORTEX // ELEVATION REQUIRED FOR SYSTEM TUN TUNNEL\x1b[0m"
                );
                println!(
                    "  sing-box/xray requires root privileges (or CAP_NET_ADMIN) to configure network interfaces."
                );
                println!(
                    "  (Tip: Run `vortex setup` to grant passwordless capabilities so you won't be prompted.)\r\n"
                );
                let status = Command::new("sudo").arg("-v").status();
                let _ = enable_raw_mode();
                let _ = execute!(
                    stdout(),
                    EnterAlternateScreen,
                    EnableBracketedPaste,
                    EnableMouseCapture
                );
                self.needs_full_redraw = true;
                match status {
                    Ok(s) if s.success() => {}
                    _ => {
                        self.toast(
                            "ELEVATION CANCELLED // ROOT PRIVILEGES REQUIRED FOR TUN",
                            false,
                        );
                        return;
                    }
                }
            }
        }

        self.start("connecting");
        self.ip.clear();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let r = if let Some(client) = ipc_opt {
                let req = IpcRequest::Connect {
                    profile_id: p.id.clone(),
                };
                match client.request_sync(&req).map_err(|e| format!("{e:#}")) {
                    Ok(IpcResponse::Status(st)) => {
                        Ok(tunnel::load_session().unwrap_or_else(|| session_from_status(&st, &p)))
                    }
                    Ok(IpcResponse::Ok) => tunnel::load_session()
                        .ok_or_else(|| "daemon connected but session missing".to_string()),
                    Ok(IpcResponse::Error(e)) => Err(e),
                    Ok(_) => Err("unexpected daemon response".to_string()),
                    Err(e) => Err(e),
                }
            } else {
                tunnel::connect(&p).map_err(|e| format!("{e:#}"))
            };
            let _ = tx.send(Msg::Connected(r));
        });
    }

    pub(crate) fn disconnect(&mut self) {
        if self.busy.is_some() || self.session.is_none() {
            return;
        }
        self.start("disconnecting");
        let tx = self.tx.clone();
        thread::spawn(move || {
            let r = disconnect_via_ipc_or_local();
            let _ = tx.send(Msg::Disconnected(r));
        });
    }

    pub(crate) fn import(&mut self, s: String) {
        if self.busy.is_some() {
            return;
        }
        self.start("importing");
        let tx = self.tx.clone();
        thread::spawn(move || {
            let r = if let Some(client) = active_ipc() {
                match crate::cli::profiles::resolve_client_import_payload(&s) {
                    Ok(payload) => {
                        match client.request_sync(&IpcRequest::AddProfile { raw: payload }) {
                            Ok(IpcResponse::ProfileAdded { count }) => Ok(count),
                            Ok(IpcResponse::Error(e)) => Err(e),
                            Err(e) => Err(format!("{e:#}")),
                            _ => Err("unexpected daemon response".to_string()),
                        }
                    }
                    Err(e) => Err(format!("{e:#}")),
                }
            } else {
                storage::import(&s).map_err(|e| format!("{e:#}"))
            };
            let _ = tx.send(Msg::Imported(r));
        });
    }

    pub(crate) fn delete(&mut self) {
        let Some(p) = self.cur().cloned() else { return };
        if self.session.as_ref().is_some_and(|s| s.id == p.id) {
            return self.toast("disconnect first", false);
        }
        if let Some(client) = active_ipc() {
            let tx = self.tx.clone();
            let pid = p.id.clone();
            let pname = p.name.clone();
            thread::spawn(move || {
                match client.request_sync(&IpcRequest::RemoveProfile { id: pid }) {
                    Ok(IpcResponse::Ok) => {
                        let profiles = match client.request_sync(&IpcRequest::GetProfiles) {
                            Ok(IpcResponse::Profiles(ps)) => ps,
                            _ => storage::load_all(),
                        };
                        let _ = tx.send(Msg::ProfilesLoaded(profiles));
                        let _ = tx.send(Msg::Toast(format!("deleted {pname}"), true));
                    }
                    Ok(IpcResponse::Error(e)) => {
                        let _ = tx.send(Msg::Toast(e, false));
                    }
                    Err(e) => {
                        let _ = tx.send(Msg::Toast(format!("{e:#}"), false));
                    }
                    _ => {
                        let _ = tx.send(Msg::Toast("unexpected daemon response".into(), false));
                    }
                }
            });
        } else {
            match storage::remove(&p.id) {
                Ok(()) => {
                    self.apply_profiles(storage::load_all());
                    self.toast(format!("deleted {}", p.name), true);
                }
                Err(e) => self.toast(format!("{e}"), false),
            }
        }
    }

    pub(crate) fn rename(&mut self, name: String) {
        let Some(id) = self.cur().map(|p| p.id.clone()) else {
            return;
        };
        let trimmed = name.trim().to_string();
        if trimmed.is_empty() {
            return self.toast("profile name cannot be empty", false);
        }
        if let Some(client) = active_ipc() {
            if let Some(s) = self.session.as_mut().filter(|s| s.id == id) {
                s.name = trimmed.clone();
            }
            let tx = self.tx.clone();
            thread::spawn(move || {
                match client.request_sync(&IpcRequest::RenameProfile {
                    id,
                    new_name: trimmed.clone(),
                }) {
                    Ok(IpcResponse::Ok) => {
                        let profiles = match client.request_sync(&IpcRequest::GetProfiles) {
                            Ok(IpcResponse::Profiles(ps)) => ps,
                            _ => storage::load_all(),
                        };
                        let _ = tx.send(Msg::ProfilesLoaded(profiles));
                        let _ = tx.send(Msg::Toast(format!("renamed -> {trimmed}"), true));
                    }
                    Ok(IpcResponse::Error(e)) => {
                        let _ = tx.send(Msg::Toast(e, false));
                    }
                    Err(e) => {
                        let _ = tx.send(Msg::Toast(format!("{e:#}"), false));
                    }
                    _ => {
                        let _ = tx.send(Msg::Toast("unexpected daemon response".into(), false));
                    }
                }
            });
        } else {
            match storage::rename(&id, &trimmed) {
                Ok(()) => {
                    if let Some(s) = self.session.as_mut().filter(|s| s.id == id) {
                        s.name = trimmed;
                    }
                    self.apply_profiles(storage::load_all());
                    self.toast("renamed", true);
                }
                Err(e) => self.toast(format!("{e:#}"), false),
            }
        }
    }

    pub(crate) fn sync_subs(&mut self) {
        if self.busy.is_some() {
            return;
        }
        self.start("syncing subscriptions");
        let tx = self.tx.clone();
        thread::spawn(move || {
            let r = if let Some(client) = active_ipc() {
                match client.request_sync(&IpcRequest::UpdateSubscriptions { target: None }) {
                    Ok(IpcResponse::SubUpdated {
                        synced_nodes,
                        errors,
                    }) => Ok((synced_nodes, errors)),
                    Ok(IpcResponse::ProfileAdded { count }) => Ok((count, Vec::new())),
                    Ok(IpcResponse::Error(e)) => Err(e),
                    Err(e) => Err(format!("{e:#}")),
                    _ => Err("unexpected daemon response".to_string()),
                }
            } else {
                storage::update_all_subs()
                    .map(|results| {
                        let mut total = 0usize;
                        let mut errs = Vec::new();
                        for (name, res) in results {
                            match res {
                                Ok(n) => total += n,
                                Err(e) => errs.push(format!("{name}: {e}")),
                            }
                        }
                        (total, errs)
                    })
                    .map_err(|e| format!("{e:#}"))
            };
            let _ = tx.send(Msg::SubsUpdated(r));
        });
    }

    pub(crate) fn sync_single_sub(&mut self, id: String) {
        if self.busy.is_some() {
            return;
        }
        self.start("updating sub");
        let tx = self.tx.clone();
        thread::spawn(move || {
            let r = if let Some(client) = active_ipc() {
                match client.request_sync(&IpcRequest::UpdateSubscriptions { target: Some(id) }) {
                    Ok(IpcResponse::SubUpdated {
                        synced_nodes,
                        errors,
                    }) => Ok((synced_nodes, errors)),
                    Ok(IpcResponse::ProfileAdded { count }) => Ok((count, Vec::new())),
                    Ok(IpcResponse::Error(e)) => Err(e),
                    Err(e) => Err(format!("{e:#}")),
                    _ => Err("unexpected daemon response".to_string()),
                }
            } else {
                storage::update_sub(&id)
                    .map(|(_, count)| (count, Vec::new()))
                    .map_err(|e| format!("{e:#}"))
            };
            let _ = tx.send(Msg::SubsUpdated(r));
        });
    }

    pub(crate) fn delete_selected_sub(&mut self) {
        let Some(i) = self.subs_list.selected() else {
            return;
        };
        if i >= self.subs.len() {
            return;
        }
        let sub = self.subs.remove(i);
        if self.subs.is_empty() {
            self.subs_list.select(None);
        } else {
            self.subs_list.select(Some(i.min(self.subs.len() - 1)));
        }

        if let Some(client) = active_ipc() {
            let tx = self.tx.clone();
            let sub_id = sub.id.clone();
            let sub_name = sub.name.clone();
            thread::spawn(move || {
                match client.request_sync(&IpcRequest::RemoveSub {
                    id: sub_id,
                    cleanup: true,
                }) {
                    Ok(IpcResponse::SubRemoved { removed_profiles }) => {
                        let profiles = match client.request_sync(&IpcRequest::GetProfiles) {
                            Ok(IpcResponse::Profiles(ps)) => ps,
                            _ => storage::load_all(),
                        };
                        let subs = match client.request_sync(&IpcRequest::GetSubs) {
                            Ok(IpcResponse::Subs(s)) => s,
                            _ => storage::load_subs(),
                        };
                        let _ = tx.send(Msg::ProfilesLoaded(profiles));
                        let _ = tx.send(Msg::SubsLoaded(subs));
                        let _ = tx.send(Msg::Toast(
                            format!(
                                "PURGED SUBSCRIPTION [{sub_name}] ({removed_profiles} node(s))"
                            ),
                            true,
                        ));
                    }
                    Ok(IpcResponse::Ok) => {
                        let profiles = storage::load_all();
                        let _ = tx.send(Msg::ProfilesLoaded(profiles));
                        let _ = tx.send(Msg::Toast(
                            format!("PURGED SUBSCRIPTION [{sub_name}]"),
                            true,
                        ));
                    }
                    Ok(IpcResponse::Error(e)) => {
                        let _ = tx.send(Msg::Toast(format!("DELETE SUB FAILED: {e}"), false));
                    }
                    Err(e) => {
                        let _ = tx.send(Msg::Toast(format!("DELETE SUB FAILED: {e:#}"), false));
                    }
                    _ => {
                        let _ = tx.send(Msg::Toast("unexpected daemon response".into(), false));
                    }
                }
            });
        } else {
            match storage::remove_sub(&sub.id, true) {
                Ok(removed) => {
                    self.apply_profiles(storage::load_all());
                    self.toast(
                        format!("PURGED SUBSCRIPTION [{}] ({removed} node(s))", sub.name),
                        true,
                    );
                }
                Err(e) => self.toast(format!("DELETE SUB FAILED: {e}"), false),
            }
        }
    }

    pub(crate) fn delete_selected_rule(&mut self) {
        let Some(idx) = self.rules_list.selected() else {
            return;
        };
        let target = (idx + 1).to_string();
        if self.rules_cfg.remove_rule(&target) {
            self.persist_rules_cfg();
            let len = self.rules_cfg.custom_rules.len();
            self.rules_list.select(if len == 0 {
                None
            } else {
                Some(idx.min(len - 1))
            });
            self.toast("ROUTING RULE REMOVED", true);
        }
    }

    pub(crate) fn paste_clip(&mut self) {
        if self.busy.is_some() {
            return;
        }
        self.start("reading clipboard");
        let tx = self.tx.clone();
        thread::spawn(move || {
            let get_text = || -> Option<String> {
                if let Ok(u) = std::env::var("SUDO_USER")
                    && !u.is_empty()
                    && u != "root"
                    && let Ok(o) = Command::new("sudo")
                        .args(["-n", "-u", &u, "wl-paste", "-n"])
                        .output()
                    && o.status.success()
                {
                    let s = String::from_utf8_lossy(&o.stdout).to_string();
                    if !s.trim().is_empty() {
                        return Some(s);
                    }
                }
                if let Ok(o) = Command::new("wl-paste").arg("-n").output()
                    && o.status.success()
                {
                    let s = String::from_utf8_lossy(&o.stdout).to_string();
                    if !s.trim().is_empty() {
                        return Some(s);
                    }
                }
                None
            };

            let res = if let Some(s) = get_text() {
                Ok((s, false))
            } else {
                match crate::desktop::scan_clipboard_qr() {
                    Ok(s) => Ok((s, true)),
                    Err(_) => Err("clipboard empty — or paste with ctrl+shift+v".to_string()),
                }
            };
            let _ = tx.send(Msg::ClipboardPayload(res));
        });
    }

    /// Bracketed paste from the terminal.
    pub(crate) fn paste(&mut self, s: String) {
        match &mut self.mode {
            Mode::Add(i)
            | Mode::Edit(i)
            | Mode::CommandPalette(i)
            | Mode::RuleAdd(i)
            | Mode::RuleExplain(i) => i.push_str(s.trim()),
            Mode::Search(i) => {
                i.push_str(s.trim());
                self.filter = i.clone();
                self.rebuild();
            }
            Mode::Normal => self.import(s),
            _ => {}
        }
    }

    pub(crate) fn mv(&mut self, d: i32) {
        let n = self.view.len() as i32;
        if n > 0 {
            let cur = self.list.selected().unwrap_or(0) as i32;
            self.list.select(Some((cur + d).rem_euclid(n) as usize));
        }
    }

    pub(crate) fn drain(&mut self) -> bool {
        let mut changed = false;
        while let Ok(m) = self.rx.try_recv() {
            changed = true;
            match m {
                Msg::Connected(Ok(s)) => {
                    self.busy = None;
                    self.base = tunnel::bytes(&s.iface).unwrap_or((0, 0));
                    self.last = None;
                    self.down.clear();
                    self.up.clear();
                    self.down_peak = 0;
                    self.up_peak = 0;
                    self.rtt_hist.clear();
                    self.rtt = None;
                    self.toast(format!("TUNNEL ENGAGED // TARGET: {}", s.name), true);
                    self.session = Some(s);
                    self.spawn_ip();
                }
                Msg::Connected(Err(e)) => {
                    self.busy = None;
                    self.session = tunnel::load_session();
                    let toast_msg = if e.contains("CAP_NET_ADMIN")
                        || e.contains("TUNSETIFF")
                        || e.contains("PRIVILEGE ERROR")
                    {
                        "PRIVILEGE ERROR: sing-box needs CAP_NET_ADMIN for TUN. Run `vortex setup` or press 'l' for log".to_string()
                    } else {
                        format!("CONNECT ERROR: {e} [press 'l' for log]")
                    };
                    self.toast(toast_msg, false);
                }
                Msg::Disconnected(r) => {
                    self.busy = None;
                    self.session = None;
                    self.ip.clear();
                    self.rtt = None;
                    self.down_peak = 0;
                    self.up_peak = 0;
                    match r {
                        Ok(()) => self.toast("TUNNEL SEVERED // ROUTE DISENGAGED", true),
                        Err(e) => self.toast(format!("TERMINATION ERR: {e}"), false),
                    }
                }
                Msg::Imported(Ok(n)) => {
                    self.busy = None;
                    self.reload_async();
                    if n == 0 {
                        self.toast("PAYLOAD DUPLICATE // ZERO PROFILES INJECTED", false);
                    } else {
                        self.toast(format!("INJECTION SUCCESSFUL // {n} NODE(S) ARMED"), true);
                        self.test(false);
                    }
                }
                Msg::Imported(Err(e)) => {
                    self.busy = None;
                    self.toast(format!("PAYLOAD REJECTED: {e}"), false);
                }
                Msg::SubsUpdated(Ok((n, errs))) => {
                    self.busy = None;
                    self.reload_async();
                    if self.mode == Mode::Subs {
                        self.refresh_subs_async();
                    }
                    if errs.is_empty() {
                        self.toast(format!("SUBSCRIPTIONS SYNCED // {n} NODE(S) UPDATED"), true);
                    } else {
                        self.toast(
                            format!(
                                "SYNCED {n} NODE(S) WITH {} ERROR(S): {}",
                                errs.len(),
                                errs[0]
                            ),
                            false,
                        );
                    }
                    if n > 0 {
                        self.test(false);
                    }
                }
                Msg::SubsUpdated(Err(e)) => {
                    self.busy = None;
                    self.toast(format!("SUBSCRIPTION SYNC FAIL: {e}"), false);
                }
                Msg::SubsLoaded(subs) => {
                    self.subs = subs;
                    if self.subs.is_empty() {
                        self.subs_list.select(None);
                    } else {
                        let cur = self.subs_list.selected().unwrap_or(0);
                        self.subs_list.select(Some(cur.min(self.subs.len() - 1)));
                    }
                }
                Msg::RulesLoaded(cfg) => {
                    self.rules_cfg = cfg;
                    if self.rules_cfg.custom_rules.is_empty() {
                        self.rules_list.select(None);
                    } else {
                        let cur = self.rules_list.selected().unwrap_or(0);
                        self.rules_list
                            .select(Some(cur.min(self.rules_cfg.custom_rules.len() - 1)));
                    }
                }
                Msg::ProfilesLoaded(profiles) => {
                    self.apply_profiles(profiles);
                }
                Msg::ShieldToggled(Ok(armed)) => {
                    self.shield_armed = armed;
                    if armed {
                        self.toast("ANTI-LEAK SHIELD ARMED // PACKET LEAKAGE BLOCKED", true);
                    } else {
                        self.toast("ANTI-LEAK SHIELD DISARMED // KILL-SWITCH OFF", false);
                    }
                }
                Msg::ShieldToggled(Err(e)) => {
                    self.toast(format!("SHIELD ERR: {e}"), false);
                }
                Msg::CoreOpDone(Ok(msg)) => {
                    self.busy = None;
                    self.toast(msg, true);
                }
                Msg::CoreOpDone(Err(e)) => {
                    self.busy = None;
                    self.toast(format!("CORE ERR: {e}"), false);
                }
                Msg::ClipboardPayload(Ok((payload, was_qr))) => {
                    self.busy = None;
                    if was_qr {
                        self.toast("DECODED QR PAYLOAD FROM CLIPBOARD IMAGE", true);
                    }
                    self.import(payload);
                }
                Msg::ClipboardPayload(Err(msg)) => {
                    self.busy = None;
                    self.toast(msg, false);
                }
                Msg::Toast(msg, ok) => {
                    self.toast(msg, ok);
                }
                Msg::Ip(s) => self.ip = s,
                Msg::Ping(id, r) => {
                    self.pending.remove(&id);
                    self.pings.insert(id, r);
                    if self.sort_mode == SortMode::Latency {
                        self.rebuild();
                    }
                }
                Msg::Rtt(r) => {
                    self.rtt_busy = false;
                    self.rtt = r;
                    if let Some(ms) = r {
                        push(&mut self.rtt_hist, u64::from(ms));
                    }
                }
                Msg::Flows(flows) => {
                    self.flows_busy = false;
                    self.flows = flows;
                }
                Msg::ReconDone(res) => {
                    self.busy = None;
                    self.recon_report = Some(res);
                    self.mode = Mode::Recon;
                }
                Msg::SpeedDone(res) => {
                    self.busy = None;
                    match res {
                        Ok(res) => {
                            self.speed_result = Some(res);
                            self.speed_running = false;
                            self.mode = Mode::Speed;
                            self.toast("BENCHMARK SATURATION COMPLETE", true);
                        }
                        Err(e) => {
                            self.speed_result = None;
                            self.speed_running = false;
                            self.mode = Mode::Speed;
                            self.toast(format!("BENCHMARK FAILED: {e}"), false);
                        }
                    }
                }
                Msg::LeakDone(rep) => {
                    self.busy = None;
                    self.leak_running = false;
                    let ok = rep.is_secure;
                    self.leak_report = Some(rep);
                    self.mode = Mode::Leaks;
                    self.toast(
                        if ok {
                            "LEAK AUDIT PASSED // 0 LEAKS"
                        } else {
                            "SECURITY WARNING // CHECK LEAK REPORT"
                        },
                        ok,
                    );
                }
                Msg::BaselineRefreshed(ip) => {
                    self.busy = None;
                    if let Some(ip_str) = ip {
                        self.toast(format!("ISP BASELINE CAPTURED: {ip_str}"), true);
                    } else {
                        self.toast("COULD NOT DETECT PUBLIC BASELINE IP", false);
                    }
                    self.launch_leak_audit();
                }
                Msg::FlowKilled(res) => match res {
                    Ok(id) => {
                        self.flows.retain(|f| f.id != id);
                        self.toast(format!("TERMINATED FLOW {id}"), true);
                    }
                    Err(e) => self.toast(format!("FLOW KILL FAILED: {e}"), false),
                },
                Msg::AnalyticsLoaded(hist, subs) => {
                    self.history_cache = hist;
                    self.subs = subs;
                    self.mode = Mode::Analytics;
                }
                Msg::LogsRefreshed(lines) => {
                    self.logs_busy = false;
                    if !self.log_paused {
                        self.logs = lines;
                    }
                }
                Msg::DaemonEvent(ev) => {
                    use vortex_core::ipc::DaemonEvent;
                    match ev {
                        DaemonEvent::StatusChanged(st) => {
                            self.shield_armed = st.shield_armed;
                            self.op_mode = st.mode;
                            self.selection_mode = st.selection_mode;
                            if st.xray_version.is_some() {
                                self.xray_ver = st.xray_version.clone();
                            }
                            if st.singbox_version.is_some() {
                                self.singbox_ver = st.singbox_version.clone();
                            }
                            if st.connected {
                                if let Some(ref ap) = st.active_profile {
                                    let prev_id = self.session.as_ref().map(|s| s.id.as_str());
                                    let changed_node = prev_id != Some(ap.id.as_str());
                                    self.session = Some(session_from_status(&st, ap));
                                    if changed_node {
                                        self.base = (0, 0);
                                        self.last = None;
                                        self.spawn_ip();
                                    }
                                }
                            } else {
                                self.session = None;
                            }
                        }
                        DaemonEvent::TrafficStats {
                            rx_bytes_sec,
                            tx_bytes_sec,
                            total_rx,
                            total_tx,
                        } => {
                            if self.last.is_none() {
                                self.base = (total_rx, total_tx);
                            }
                            if rx_bytes_sec > self.down_peak {
                                self.down_peak = rx_bytes_sec;
                            }
                            if tx_bytes_sec > self.up_peak {
                                self.up_peak = tx_bytes_sec;
                            }
                            push(&mut self.down, rx_bytes_sec);
                            push(&mut self.up, tx_bytes_sec);
                            self.last = Some((total_rx, total_tx));
                        }
                        DaemonEvent::LogLine(line) => {
                            if !self.log_paused {
                                self.logs.push(line);
                                if self.logs.len() > 500 {
                                    let drain_n = self.logs.len() - 500;
                                    self.logs.drain(0..drain_n);
                                }
                            }
                        }
                        DaemonEvent::ShieldChanged { armed } => {
                            self.shield_armed = armed;
                        }
                        DaemonEvent::FailoverTriggered { to_id, reason, .. } => {
                            self.toast(format!("AUTO-FAILOVER -> {to_id} ({reason})"), false);
                        }
                        DaemonEvent::RoutingReloaded => {
                            self.refresh_rules_async();
                            theme::reload_palette();
                        }
                        DaemonEvent::ProbeCompleted { profile_id, rtt_ms } => {
                            self.pending.remove(&profile_id);
                            self.pings.insert(
                                profile_id,
                                match rtt_ms {
                                    Some(ms) => Ping::Ms(ms),
                                    None => Ping::Timeout,
                                },
                            );
                            if self.sort_mode == SortMode::Latency {
                                self.rebuild();
                            }
                        }
                    }
                }
            }
        }
        changed
    }

    fn refresh_subs_async(&self) {
        if let Some(client) = active_ipc() {
            let tx = self.tx.clone();
            thread::spawn(move || {
                let subs = match client.request_sync(&IpcRequest::GetSubs) {
                    Ok(IpcResponse::Subs(s)) => s,
                    _ => storage::load_subs(),
                };
                let _ = tx.send(Msg::SubsLoaded(subs));
            });
        }
    }

    fn refresh_rules_async(&self) {
        if let Some(client) = active_ipc() {
            let tx = self.tx.clone();
            thread::spawn(move || {
                let cfg = match client.request_sync(&IpcRequest::GetRulesConfig) {
                    Ok(IpcResponse::RulesConfig(r)) => *r,
                    _ => vortex_core::routing::RulesConfig::load(),
                };
                let _ = tx.send(Msg::RulesLoaded(cfg));
            });
        }
    }

    pub(crate) fn tick(&mut self) -> bool {
        let mut changed = false;
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.2.elapsed() > Duration::from_secs(5))
        {
            self.toast = None;
            changed = true;
        }
        if self.show_flows
            && self.busy.is_none()
            && !self.flows_busy
            && self.last_flows_tick.elapsed() >= Duration::from_millis(1500)
        {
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
        if self.session.is_some()
            && self.busy.is_none()
            && !self.rtt_busy
            && self.last_rtt.elapsed() >= Duration::from_secs(2)
        {
            self.rtt_busy = true;
            self.last_rtt = Instant::now();
            let tx = self.tx.clone();
            thread::spawn(move || {
                let _ = tx.send(Msg::Rtt(ping::probe()));
            });
        }
        if self.last_tick.elapsed() < Duration::from_secs(1) || self.busy.is_some() {
            return changed;
        }
        let elapsed_secs = self.last_tick.elapsed().as_secs_f64();
        self.last_tick = Instant::now();

        let daemon_live = self.daemon_stream_active.load(Ordering::Relaxed);
        if self.show_log && !self.log_paused && !self.logs_busy && !daemon_live {
            self.logs_busy = true;
            let tx = self.tx.clone();
            thread::spawn(move || {
                let _ = tx.send(Msg::LogsRefreshed(tunnel::tail_log(200)));
            });
        }
        if self.session.is_none() {
            return changed;
        }
        changed = true;

        // When subscribed to the live daemon event stream, vortexd pushes TrafficStats and
        // StatusChanged directly — do not double-count traffic or trigger false kernel drops.
        if daemon_live {
            return changed;
        }

        match tunnel::load_session() {
            None => {
                self.session = None;
                self.ip.clear();
                self.rtt = None;
                self.down_peak = 0;
                self.up_peak = 0;
                self.last = None;
                self.down.clear();
                self.up.clear();
                self.toast("TUNNEL SEVERED BY KERNEL", false);
            }
            Some(s) => {
                if let Some((rb, tb)) = tunnel::bytes(&s.iface) {
                    if let Some((lr, lt)) = self.last {
                        let d = if elapsed_secs > 0.0 {
                            ((rb.saturating_sub(lr) as f64) / elapsed_secs).round() as u64
                        } else {
                            rb.saturating_sub(lr)
                        };
                        let u = if elapsed_secs > 0.0 {
                            ((tb.saturating_sub(lt) as f64) / elapsed_secs).round() as u64
                        } else {
                            tb.saturating_sub(lt)
                        };
                        if d > self.down_peak {
                            self.down_peak = d;
                        }
                        if u > self.up_peak {
                            self.up_peak = u;
                        }
                        push(&mut self.down, d);
                        push(&mut self.up, u);
                    } else {
                        self.base = (rb, tb);
                        push(&mut self.down, 0);
                        push(&mut self.up, 0);
                    }
                    self.last = Some((rb, tb));
                } else {
                    push(&mut self.down, 0);
                    push(&mut self.up, 0);
                }
            }
        }
        changed
    }

    pub(crate) fn reconnect(&mut self) {
        if self.busy.is_some() {
            return;
        }
        if let Some(s) = &self.session {
            let sid = s.id.clone();
            if let Some(i) = self
                .view
                .iter()
                .position(|&idx| self.profiles[idx].id == sid)
            {
                self.list.select(Some(i));
            }
            if let Some(p) = self.profiles.iter().find(|p| p.id == sid).cloned() {
                self.connect_profile(p);
                return;
            }
        }
        self.connect();
    }

    pub(crate) fn toggle_shield(&mut self) {
        if let Some(client) = active_ipc() {
            let tx = self.tx.clone();
            thread::spawn(move || {
                let res = match client.request_sync(&IpcRequest::ToggleShield { enable: None }) {
                    Ok(IpcResponse::Status(st)) => Ok(st.shield_armed),
                    Ok(IpcResponse::Error(e)) => Err(e),
                    Err(e) => Err(format!("{e:#}")),
                    _ => Err("unexpected daemon response".into()),
                };
                let _ = tx.send(Msg::ShieldToggled(res));
            });
            return;
        }

        let pref = shield::is_enabled_preference();
        if pref {
            match shield::disarm() {
                Ok(()) => {
                    shield::set_enabled_preference(false);
                    self.shield_armed = false;
                    self.toast("ANTI-LEAK SHIELD DISARMED // KILL-SWITCH OFF", false);
                }
                Err(e) => self.toast(format!("SHIELD DISARM ERROR: {e}"), false),
            }
        } else if let Some(s) = &self.session {
            match shield::arm(Some(&s.iface), Some(&s.server)) {
                Ok(()) => {
                    shield::set_enabled_preference(true);
                    self.shield_armed = true;
                    self.toast("ANTI-LEAK SHIELD ARMED // PACKET LEAKAGE BLOCKED", true);
                }
                Err(e) => self.toast(format!("SHIELD ARM ERROR: {e}"), false),
            }
        } else {
            shield::set_enabled_preference(true);
            self.shield_armed = false;
            self.toast("SHIELD PREFERENCE ARMED (AUTO-LOCK ON CONNECT)", true);
        }
    }

    pub(crate) fn toggle_mode(&mut self) {
        let next = match self.op_mode {
            OperationalMode::Tunnel => OperationalMode::Proxy,
            OperationalMode::Proxy => OperationalMode::Tunnel,
        };
        self.set_operational_mode(next);
        if self.mode == Mode::ModeSelect {
            self.mode = Mode::Normal;
        }
    }

    pub(crate) fn set_operational_mode(&mut self, mode: OperationalMode) {
        if let Some(client) = active_ipc() {
            if self.session.is_some() {
                self.toast(
                    format!(
                        "SWITCHING TO {}…",
                        if mode.is_proxy() { "PROXY" } else { "TUN" }
                    ),
                    true,
                );
            }
            let tx = self.tx.clone();
            thread::spawn(
                move || match client.request_sync(&IpcRequest::SetMode { mode }) {
                    Ok(IpcResponse::Error(e)) => {
                        let _ = tx.send(Msg::Toast(e, false));
                    }
                    Ok(_) => {
                        let msg = match mode {
                            OperationalMode::Tunnel => {
                                "ACTIVATED: TUNNEL MODE (Whole-system VPN via vx0)"
                            }
                            OperationalMode::Proxy => {
                                "ACTIVATED: PROXY MODE (Local SOCKS5/HTTP 127.0.0.1:1080 · No Root)"
                            }
                        };
                        let _ = tx.send(Msg::Toast(msg.into(), true));
                    }
                    Err(e) => {
                        let _ = tx.send(Msg::Toast(format!("DAEMON MODE SYNC ERR: {e:#}"), false));
                    }
                },
            );
            return;
        }
        self.op_mode = mode;
        if let Err(e) = vortex_core::storage::set_mode_preference(mode) {
            self.toast(format!("FAILED TO SAVE MODE: {e}"), false);
        }
        match mode {
            OperationalMode::Tunnel => {
                self.toast("ACTIVATED: TUNNEL MODE (Whole-system VPN via vx0)", true);
            }
            OperationalMode::Proxy => {
                self.toast(
                    "ACTIVATED: PROXY MODE (Local SOCKS5/HTTP 127.0.0.1:1080 · No Root)",
                    true,
                );
            }
        }
        if self.session.is_some() {
            self.reconnect();
        }
    }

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
                            .and_then(|p| crate::desktop::copy_to_clipboard(&p.data));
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
                        .and_then(|p| crate::desktop::generate_qr(&p.data))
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
                _ => {}
            },
            Action::Submit => match std::mem::replace(&mut self.mode, Mode::Normal) {
                Mode::Search(_) => {}
                Mode::Add(s) => {
                    if !s.trim().is_empty() {
                        self.import(s);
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
            Action::TogglePreset(num) => {
                let key = match num {
                    1 => "bypass_lan",
                    2 => "block_ads",
                    3 => "direct_domestic",
                    4 => "proxy_all",
                    5 => "tls_fragment",
                    6 => "ipv6",
                    7 => "fake_dns",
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
                        .and_then(|p| crate::desktop::export_to_file(&p))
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

    fn persist_rules_cfg(&mut self) {
        if let Some(client) = active_ipc() {
            let cfg = self.rules_cfg.clone();
            let tx = self.tx.clone();
            thread::spawn(
                move || match client.request_sync(&IpcRequest::SetRulesConfig(cfg)) {
                    Ok(IpcResponse::Error(e)) => {
                        let _ = tx.send(Msg::Toast(format!("RULES SAVE ERR: {e}"), false));
                    }
                    Err(e) => {
                        let _ = tx.send(Msg::Toast(format!("RULES SAVE ERR: {e:#}"), false));
                    }
                    _ => {}
                },
            );
        } else if let Err(e) = self.rules_cfg.save() {
            self.toast(format!("RULES SAVE ERR: {e}"), false);
        }
    }

    fn launch_leak_audit(&mut self) {
        if self.leak_running {
            self.mode = Mode::Leaks;
            return;
        }
        self.start("leak audit");
        self.leak_running = true;
        self.mode = Mode::Leaks;
        let is_conn = self.session.is_some();
        let srv = self.session.as_ref().map(|s| s.server.clone());
        let tx = self.tx.clone();
        thread::spawn(move || {
            let run_local = || match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(vortex_core::leak::run_leak_suite(
                    is_conn,
                    srv.as_deref(),
                    None,
                )),
                Err(e) => vortex_core::model::LeakReport {
                    real_ip: "unknown".into(),
                    exit_ip: "unknown".into(),
                    dns_resolvers: vec![],
                    ipv6_leak: false,
                    is_secure: false,
                    details: format!("failed to create async runtime: {e}"),
                    checks: vec![],
                },
            };
            let report = if let Some(client) = active_ipc() {
                match client.request_sync(&IpcRequest::RunLeakTest) {
                    Ok(IpcResponse::Leak(r)) => r,
                    _ => run_local(),
                }
            } else {
                run_local()
            };
            let _ = tx.send(Msg::LeakDone(report));
        });
    }

    fn launch_core_op(&mut self, subcmd: &str) {
        if self.busy.is_some() {
            return;
        }
        let sub = subcmd.trim().to_ascii_lowercase();
        let label = match sub.as_str() {
            "update" | "upgrade" => "updating xray core",
            "install" => "installing xray core",
            "doctor" => "checking cores",
            _ => "querying core versions",
        };
        self.start(label);
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res: Result<String, String> = match sub.as_str() {
                "update" | "upgrade" => {
                    if let Some(c) = active_ipc() {
                        match c.request_sync(&IpcRequest::CoreUpdate {
                            target: vortex_core::ipc::CoreTarget::Xray,
                        }) {
                            Ok(IpcResponse::CoreAction {
                                ok: true, message, ..
                            }) => Ok(message),
                            Ok(IpcResponse::CoreAction {
                                ok: false, message, ..
                            }) => Err(message),
                            Ok(IpcResponse::Error(e)) => Err(e),
                            Err(e) => Err(format!("{e:#}")),
                            _ => Err("unexpected daemon response".into()),
                        }
                    } else {
                        vortex_core::xray::install_xray(None)
                            .map(|v| {
                                let _ = vortex_core::xray::refresh_geo_databases();
                                format!("CORE UPDATED: xray {v}")
                            })
                            .map_err(|e| format!("{e:#}"))
                    }
                }
                "install" => {
                    if let Some(c) = active_ipc() {
                        match c.request_sync(&IpcRequest::CoreInstall {
                            target: vortex_core::ipc::CoreTarget::Xray,
                        }) {
                            Ok(IpcResponse::CoreAction {
                                ok: true, message, ..
                            }) => Ok(message),
                            Ok(IpcResponse::CoreAction {
                                ok: false, message, ..
                            }) => Err(message),
                            Ok(IpcResponse::Error(e)) => Err(e),
                            Err(e) => Err(format!("{e:#}")),
                            _ => Err("unexpected daemon response".into()),
                        }
                    } else {
                        vortex_core::xray::install_xray(None)
                            .map(|v| format!("CORE INSTALLED: xray {v}"))
                            .map_err(|e| format!("{e:#}"))
                    }
                }
                "doctor" => {
                    if let Some(c) = active_ipc() {
                        match c.request_sync(&IpcRequest::CoreDoctor) {
                            Ok(IpcResponse::CoreDoctor {
                                singbox_version,
                                xray_version,
                                issues,
                                ..
                            }) => {
                                if issues.is_empty() {
                                    Ok(format!(
                                        "CORES OK // sing-box: {} · xray: {}",
                                        singbox_version.as_deref().unwrap_or("missing"),
                                        xray_version.as_deref().unwrap_or("missing")
                                    ))
                                } else {
                                    Err(issues.join("; "))
                                }
                            }
                            Ok(IpcResponse::Error(e)) => Err(e),
                            Err(e) => Err(format!("{e:#}")),
                            _ => Err("unexpected daemon response".into()),
                        }
                    } else {
                        let pf = vortex_core::privilege::run_preflight_check();
                        let sb = vortex_core::privilege::resolve_singbox_binary()
                            .and_then(|p| vortex_core::privilege::get_singbox_version(&p));
                        let xr = vortex_core::xray::active_xray_version();
                        if !pf.tun_device_exists {
                            Err("/dev/net/tun missing".into())
                        } else if sb.is_none() && xr.is_none() {
                            Err("neither sing-box nor xray is installed".into())
                        } else {
                            Ok(format!(
                                "CORES OK // sing-box: {} · xray: {}",
                                sb.as_deref().unwrap_or("missing"),
                                xr.as_deref().unwrap_or("missing")
                            ))
                        }
                    }
                }
                _ => {
                    let sb = vortex_core::privilege::resolve_singbox_binary()
                        .and_then(|p| vortex_core::privilege::get_singbox_version(&p))
                        .unwrap_or_else(|| "not installed".into());
                    let xr = vortex_core::xray::active_xray_version()
                        .unwrap_or_else(|| "not installed".into());
                    Ok(format!("CORES // sing-box: {sb} · xray: {xr}"))
                }
            };
            let _ = tx.send(Msg::CoreOpDone(res));
        });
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
            "theme" => {
                theme::reload_palette();
                self.toast("RELOADED OMARCHY THEME PALETTE", true);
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

// ───────────────────────── entry ─────────────────────────

struct TerminalGuard {
    active: bool,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        if let Err(e) = execute!(
            stdout(),
            EnterAlternateScreen,
            EnableBracketedPaste,
            EnableMouseCapture
        ) {
            let _ = disable_raw_mode();
            return Err(e.into());
        }
        Ok(Self { active: true })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = restore();
        }
    }
}

pub fn run() -> Result<()> {
    let _guard = TerminalGuard::enter()?;

    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |i| {
        if active_ipc().is_none() {
            let _ = tunnel::disconnect();
        }
        let _ = restore();
        default_hook(i);
    }));

    SHUTDOWN_FLAG.store(false, Ordering::SeqCst);
    RESIZE_FLAG.store(false, Ordering::SeqCst);

    extern "C" fn sig_cleanup(_: libc::c_int) {
        SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let fd = WAKE_WRITE_FD.load(Ordering::Relaxed);
            if fd >= 0 {
                let byte: u8 = 1;
                let _ = unsafe { libc::write(fd, (&raw const byte).cast::<libc::c_void>(), 1) };
            }
        }
    }

    extern "C" fn sig_winch(_: libc::c_int) {
        RESIZE_FLAG.store(true, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let fd = WAKE_WRITE_FD.load(Ordering::Relaxed);
            if fd >= 0 {
                let byte: u8 = 1;
                let _ = unsafe { libc::write(fd, (&raw const byte).cast::<libc::c_void>(), 1) };
            }
        }
    }

    // SAFETY: Both handlers only perform atomic stores and a 1-byte `write` to the self-pipe.
    unsafe {
        libc::signal(libc::SIGINT, sig_cleanup as *const () as usize);
        libc::signal(libc::SIGTERM, sig_cleanup as *const () as usize);
        libc::signal(libc::SIGHUP, sig_cleanup as *const () as usize);
        #[cfg(unix)]
        libc::signal(libc::SIGWINCH, sig_winch as *const () as usize);
    }

    let tty_probe = OpenOptions::new().read(true).open("/dev/tty").ok();
    let mut term = Terminal::new(CrosstermBackend::new(stdout()))?;
    let mut app = App::new();

    let res = (|| -> Result<()> {
        let mut dirty = true;
        loop {
            if SHUTDOWN_FLAG.load(Ordering::SeqCst) {
                if active_ipc().is_none() {
                    let _ = tunnel::disconnect();
                }
                break;
            }
            if RESIZE_FLAG.swap(false, Ordering::SeqCst) {
                dirty = true;
            }
            if app.needs_full_redraw {
                term.clear()?;
                app.needs_full_redraw = false;
                dirty = true;
            }
            if dirty {
                term.draw(|f| draw(f, &mut app))?;
                dirty = false;
            }
            let is_animating = app.busy.is_some() || !app.pending.is_empty();
            let timeout = next_wait_timeout(&app, is_animating);
            let outcome = wait_for_tui_wakeup(tty_probe.as_ref(), app.wake.as_deref(), timeout);
            if SHUTDOWN_FLAG.load(Ordering::SeqCst) {
                if active_ipc().is_none() {
                    let _ = tunnel::disconnect();
                }
                break;
            }
            if RESIZE_FLAG.swap(false, Ordering::SeqCst) {
                dirty = true;
            }
            match outcome {
                WaitOutcome::Disconnected => break,
                WaitOutcome::Timeout | WaitOutcome::Wakeup { from_signal: false } => {}
                WaitOutcome::InputReady | WaitOutcome::Wakeup { from_signal: true } => {
                    for _ in 0..64 {
                        #[cfg(unix)]
                        if terminal_disconnected(tty_probe.as_ref()) {
                            return Ok(());
                        }
                        if !event::poll(Duration::ZERO)? {
                            break;
                        }
                        match event::read()? {
                            Event::Key(k) => {
                                if app.handle_key(k) {
                                    return Ok(());
                                }
                                dirty = true;
                            }
                            Event::Mouse(m) => {
                                if matches!(m.kind, MouseEventKind::Moved) {
                                    continue;
                                }
                                if app.handle_mouse(m) {
                                    return Ok(());
                                }
                                dirty = true;
                            }
                            Event::Paste(s) => {
                                app.paste(s);
                                dirty = true;
                            }
                            Event::Resize(_, _) => {
                                dirty = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
            if app.drain() {
                dirty = true;
            }
            if app.tick() {
                dirty = true;
            }
            if is_animating {
                dirty = true;
            }
        }
        Ok(())
    })();

    #[cfg(unix)]
    WAKE_WRITE_FD.store(-1, Ordering::SeqCst);
    drop(_guard);

    if let Some(s) = tunnel::load_session() {
        println!(
            "tunnel still running: {} — `vortex down` to stop it",
            s.name
        );
    }
    res
}

pub(crate) fn restore() -> Result<()> {
    disable_raw_mode()?;
    execute!(
        stdout(),
        LeaveAlternateScreen,
        DisableBracketedPaste,
        DisableMouseCapture
    )?;
    Ok(())
}

// ───────────────────────── drawing ─────────────────────────

pub(crate) use super::view::draw;
