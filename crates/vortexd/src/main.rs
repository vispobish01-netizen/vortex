use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::ffi::CString;
use std::net::IpAddr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, watch, Mutex, Semaphore};
use tracing::{error, info, warn};
use vortex_core::history::TrafficHistory;
use vortex_core::ipc::*;
use vortex_core::model::*;
use vortex_core::probe::{self, NodeMetrics, ScoringWeights, SelectionMode};
use vortex_core::{benchmark, ping, shield, store, tunnel};

const MAX_CONCURRENT_CLIENTS: usize = 64;
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(30);

fn session_backend_label(s: &tunnel::Session) -> String {
    if let Some(ref b) = s.backend {
        return b.clone();
    }
    if s.conf.ends_with("singbox.json") {
        if s.sidecar_pid.is_some() {
            "sing-box+xray".to_string()
        } else {
            "sing-box".to_string()
        }
    } else if s.kind == Kind::Xray || s.conf.contains("xray") {
        "xray".to_string()
    } else {
        "sing-box".to_string()
    }
}

fn selection_mode_path() -> PathBuf {
    vortex_core::crypto::user_data_dir().join("selection_mode")
}

fn load_selection_mode() -> SelectionMode {
    let p = selection_mode_path();
    if let Ok(raw) = std::fs::read_to_string(&p) {
        return match raw.trim() {
            "auto_best" => SelectionMode::AutoBest,
            "fallback" => SelectionMode::FallbackGroup,
            "load_balance" => SelectionMode::LoadBalanceGroup,
            _ => SelectionMode::Manual,
        };
    }
    SelectionMode::Manual
}

fn save_selection_mode(mode: SelectionMode) {
    let p = selection_mode_path();
    let val = match mode {
        SelectionMode::Manual => "manual",
        SelectionMode::AutoBest => "auto_best",
        SelectionMode::FallbackGroup => "fallback",
        SelectionMode::LoadBalanceGroup => "load_balance",
    };
    let _ = vortex_core::crypto::atomic_write_mode(&p, val.as_bytes(), 0o600);
    vortex_core::crypto::fix_file_ownership(&p);
}

fn resolve_singbox_version_cached() -> Option<String> {
    vortex_core::privilege::resolve_singbox_binary()
        .and_then(|p| vortex_core::privilege::get_singbox_version(&p))
}

/// Sends a lightweight systemd `sd_notify` datagram when `NOTIFY_SOCKET` is present.
fn sd_notify(msg: &str) {
    let Ok(sock_addr) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    let _ = sd_notify_to(&sock_addr, msg);
}

fn sd_notify_to(sock_addr: &str, msg: &str) -> std::io::Result<()> {
    if sock_addr.is_empty() {
        return Ok(());
    }
    let sock = UnixDatagram::unbound()?;
    if let Some(abstract_name) = sock_addr.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes())?;
        sock.send_to_addr(msg.as_bytes(), &addr)?;
    } else {
        sock.send_to(msg.as_bytes(), sock_addr)?;
    }
    Ok(())
}

fn lookup_vortex_gid() -> Option<u32> {
    let grp_name = CString::new("vortex").ok()?;
    unsafe {
        let grp = libc::getgrnam(grp_name.as_ptr());
        if grp.is_null() {
            None
        } else {
            Some((*grp).gr_gid)
        }
    }
}

fn user_in_group(uid: u32, target_gid: u32) -> bool {
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return false;
        }
        if (*pw).pw_gid == target_gid {
            return true;
        }
        let mut ngroups: libc::c_int = 32;
        let mut groups = vec![0 as libc::gid_t; ngroups as usize];
        let ret = libc::getgrouplist(
            (*pw).pw_name,
            (*pw).pw_gid,
            groups.as_mut_ptr(),
            &mut ngroups,
        );
        if ret == -1 && ngroups > 0 {
            groups.resize(ngroups as usize, 0);
            if libc::getgrouplist(
                (*pw).pw_name,
                (*pw).pw_gid,
                groups.as_mut_ptr(),
                &mut ngroups,
            ) == -1
            {
                return false;
            }
        }
        let count = ngroups.max(0) as usize;
        groups.truncate(count.min(groups.len()));
        groups.contains(&target_gid)
    }
}

fn authorize_peer_ids(my_euid: u32, peer_uid: u32, peer_gid: u32, vortex_gid: Option<u32>) -> bool {
    if peer_uid == my_euid || peer_uid == 0 {
        return true;
    }
    if my_euid == 0 {
        if let Some(vgid) = vortex_gid {
            if peer_gid == vgid || user_in_group(peer_uid, vgid) {
                return true;
            }
        }
    }
    false
}

fn authorize_peer(stream: &UnixStream, vortex_gid: Option<u32>) -> bool {
    let Ok(cred) = stream.peer_cred() else {
        return false;
    };
    let my_euid = unsafe { libc::geteuid() };
    authorize_peer_ids(my_euid, cred.uid(), cred.gid(), vortex_gid)
}

struct UmaskGuard(libc::mode_t);
impl UmaskGuard {
    fn set(mask: libc::mode_t) -> Self {
        let prev = unsafe { libc::umask(mask) };
        Self(prev)
    }
}
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        unsafe {
            libc::umask(self.0);
        }
    }
}

/// Safely binds the Unix socket without TOCTOU permission gaps or hijacking an active daemon.
fn bind_socket_safely(sock_path: &Path, vortex_gid: Option<u32>) -> Result<UnixListener> {
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create socket directory {parent:?}"))?;
    }

    if sock_path.exists() {
        // Probe first: if a live vortexd responds, refuse to steal its socket!
        if std::os::unix::net::UnixStream::connect(sock_path).is_ok() {
            bail!(
                "Another vortexd instance is already listening on {:?}; refusing to overwrite live socket",
                sock_path
            );
        }
        std::fs::remove_file(sock_path)
            .with_context(|| format!("Failed to remove stale socket {:?}", sock_path))?;
    }

    let is_root = unsafe { libc::geteuid() == 0 };
    let allow_group = is_root && vortex_gid.is_some();
    let bind_umask = if allow_group { 0o117 } else { 0o177 };
    let perm_mode = if allow_group { 0o660 } else { 0o600 };

    let listener = {
        let _umask = UmaskGuard::set(bind_umask);
        UnixListener::bind(sock_path)
            .with_context(|| format!("Failed to bind Unix domain socket at {:?}", sock_path))?
    };

    if let Err(e) = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(perm_mode))
    {
        warn!("Could not set socket permissions to {:o}: {e}", perm_mode);
    }

    if let (true, Some(gid)) = (is_root, vortex_gid) {
        if let Ok(cpath) = CString::new(sock_path.as_os_str().as_bytes()) {
            unsafe {
                let _ = libc::chown(cpath.as_ptr(), libc::uid_t::MAX, gid);
            }
            info!("Set socket group ownership to 'vortex' (gid {gid})");
        }
    }

    Ok(listener)
}

/// Snapshot of system state gathered in `spawn_blocking` outside the async `DaemonState` lock.
struct StatusProbeSnapshot {
    session: Option<tunnel::Session>,
    active_profile: Option<Profile>,
    mode: OperationalMode,
    shield_armed: Option<bool>,
}

fn gather_status_snapshot(check_shield: bool) -> StatusProbeSnapshot {
    let session = tunnel::load_session();
    let active_profile = session.as_ref().map(|s| {
        store::load_all()
            .into_iter()
            .find(|p| p.id == s.id)
            .unwrap_or_else(|| Profile::new(&s.id, &s.name, s.kind, &s.server, ""))
            .redacted()
    });
    let mode = match session.as_ref() {
        Some(s) if s.iface.contains(':') => OperationalMode::Proxy,
        Some(_) => OperationalMode::Tunnel,
        None => vortex_core::storage::get_mode_preference(),
    };
    let shield_armed = check_shield.then(shield::is_armed);
    StatusProbeSnapshot {
        session,
        active_profile,
        mode,
        shield_armed,
    }
}

struct DaemonState {
    status: DaemonStatus,
    subscribers: broadcast::Sender<DaemonEvent>,
    selection_mode: SelectionMode,
    scoring_weights: ScoringWeights,
    metrics: HashMap<String, NodeMetrics>,
    consecutive_probe_failures: u32,
    last_failover_ts: Option<Instant>,
    failover_attempt: u32,
    history: TrafficHistory,
    cached_xray_version: Option<String>,
    cached_singbox_version: Option<String>,
    cached_shield_armed: bool,
    baseline_ip: Option<String>,
}

impl DaemonState {
    fn new(tx: broadcast::Sender<DaemonEvent>) -> Self {
        let sel_mode = load_selection_mode();
        let metrics = probe::load_metrics_map();
        let xr_ver = vortex_core::xray::active_xray_version();
        let sb_ver = resolve_singbox_version_cached();
        let snap = gather_status_snapshot(true);
        let armed = snap.shield_armed.unwrap_or(false);
        let baseline = vortex_core::leak::load_baseline_ip();

        let mut st = DaemonState {
            status: DaemonStatus {
                connected: false,
                active_profile: None,
                uptime_secs: 0,
                iface: None,
                server_endpoint: None,
                exit_ip: None,
                shield_armed: armed,
                pid: None,
                xray_version: xr_ver.clone(),
                singbox_version: sb_ver.clone(),
                backend: None,
                mode: snap.mode,
                baseline_ip: baseline.clone(),
                selection_mode: sel_mode,
                rx_bytes_sec: 0,
                tx_bytes_sec: 0,
                rx_bytes: 0,
                tx_bytes: 0,
            },
            subscribers: tx,
            selection_mode: sel_mode,
            scoring_weights: ScoringWeights::default(),
            metrics,
            consecutive_probe_failures: 0,
            last_failover_ts: None,
            failover_attempt: 0,
            history: TrafficHistory::load(),
            cached_xray_version: xr_ver,
            cached_singbox_version: sb_ver,
            cached_shield_armed: armed,
            baseline_ip: baseline,
        };
        st.apply_snapshot(snap);
        st
    }

    fn apply_versions(&mut self, xr_ver: Option<String>, sb_ver: Option<String>) {
        self.cached_xray_version = xr_ver.clone();
        self.cached_singbox_version = sb_ver.clone();
        self.status.xray_version = xr_ver;
        self.status.singbox_version = sb_ver;
    }

    fn apply_snapshot(&mut self, snap: StatusProbeSnapshot) {
        if let Some(armed) = snap.shield_armed {
            self.cached_shield_armed = armed;
        }
        let prev_id = self.status.active_profile.as_ref().map(|p| p.id.clone());
        let new_id = snap.session.as_ref().map(|s| s.id.clone());
        if prev_id != new_id {
            self.status.exit_ip = None;
        }
        self.status.connected = snap.session.is_some();
        self.status.iface = snap.session.as_ref().map(|s| s.iface.clone());
        self.status.server_endpoint = snap.session.as_ref().map(|s| s.server.clone());
        self.status.shield_armed = self.cached_shield_armed;
        self.status.pid = snap.session.as_ref().and_then(|s| s.pid);
        self.status.xray_version = self.cached_xray_version.clone();
        self.status.singbox_version = self.cached_singbox_version.clone();
        self.status.backend = snap.session.as_ref().map(session_backend_label);
        self.status.mode = snap.mode;
        self.status.baseline_ip = self.baseline_ip.clone();
        self.status.selection_mode = self.selection_mode;
        if let Some(ref s) = snap.session {
            self.status.uptime_secs = tunnel::now().saturating_sub(s.since);
            self.status.active_profile = snap.active_profile;
        } else {
            self.status.active_profile = None;
            self.status.uptime_secs = 0;
            self.status.exit_ip = None;
            self.status.rx_bytes_sec = 0;
            self.status.tx_bytes_sec = 0;
            self.status.rx_bytes = 0;
            self.status.tx_bytes = 0;
        }
    }

    fn public_status(&self) -> DaemonStatus {
        let mut s = self.status.clone();
        s.active_profile = s.active_profile.map(|p| p.redacted());
        s
    }
}

type SharedState = Arc<Mutex<DaemonState>>;
type OpLock = Arc<Mutex<()>>;

async fn refresh_state(state: &SharedState, check_shield: bool) -> DaemonStatus {
    let snap = tokio::task::spawn_blocking(move || gather_status_snapshot(check_shield))
        .await
        .unwrap_or_else(|_| StatusProbeSnapshot {
            session: None,
            active_profile: None,
            mode: OperationalMode::Tunnel,
            shield_armed: None,
        });
    let mut st = state.lock().await;
    st.apply_snapshot(snap);
    st.public_status()
}

async fn refresh_versions_async(state: &SharedState) {
    if let Ok((xr, sb)) = tokio::task::spawn_blocking(|| {
        (
            vortex_core::xray::active_xray_version(),
            resolve_singbox_version_cached(),
        )
    })
    .await
    {
        let mut st = state.lock().await;
        st.apply_versions(xr, sb);
    }
}

async fn save_history_async(state: &SharedState) {
    let hist_clone = {
        let st = state.lock().await;
        st.history.clone()
    };
    let _ = tokio::task::spawn_blocking(move || hist_clone.save()).await;
}

async fn save_metrics_async(state: &SharedState) {
    let metrics_clone = {
        let st = state.lock().await;
        st.metrics.clone()
    };
    let _ = tokio::task::spawn_blocking(move || probe::save_metrics_map(&metrics_clone)).await;
}

fn parse_cli_args(args: &[String]) -> Result<Option<i32>> {
    match args.first().map(String::as_str) {
        None => Ok(None),
        Some("-v" | "-V" | "--version" | "version") if args.len() == 1 => {
            println!("vortexd {}", env!("CARGO_PKG_VERSION"));
            Ok(Some(0))
        }
        Some("-h" | "--help" | "help") if args.len() == 1 => {
            println!("vortexd - Background daemon for Vortex VPN & Proxy");
            println!("Usage: vortexd [options]");
            println!();
            println!("Options:");
            println!("  -h, --help       Print help information");
            println!("  -V, --version    Print version information");
            Ok(Some(0))
        }
        Some(other) => {
            bail!("Unknown option '{other}'. Run `vortexd --help` for usage.")
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_cli_args(&args) {
        Ok(Some(0)) => return Ok(()),
        Ok(Some(code)) => std::process::exit(code),
        Ok(None) => {}
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    info!("Starting Vortex Daemon v{}", env!("CARGO_PKG_VERSION"));

    // Crash safety: clean any leftover firewall rules if no session is active
    info!("Running crash recovery check...");
    let _ = tokio::task::spawn_blocking(|| {
        if tunnel::load_session().is_none() && !shield::is_enabled_preference() {
            let _ = shield::cleanup_stale_rules();
        }
    })
    .await;

    let sock_path = default_socket_path();
    let vortex_gid = if unsafe { libc::geteuid() == 0 } {
        lookup_vortex_gid()
    } else {
        None
    };

    let listener = bind_socket_safely(&sock_path, vortex_gid)?;

    // Install panic hook to ensure firewall rules & socket are never stranded on panic
    {
        let panic_sock = sock_path.clone();
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = shield::cleanup_stale_rules();
            let _ = std::fs::remove_file(&panic_sock);
            default_hook(info);
        }));
    }

    info!("Vortex daemon listening on {:?}", sock_path);

    let (event_tx, _) = broadcast::channel::<DaemonEvent>(256);
    let initial_state = tokio::task::spawn_blocking({
        let tx = event_tx.clone();
        move || DaemonState::new(tx)
    })
    .await
    .context("Failed to initialize DaemonState")?;
    let state: SharedState = Arc::new(Mutex::new(initial_state));
    let op_lock: OpLock = Arc::new(Mutex::new(()));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    sd_notify("READY=1");

    // Background startup baseline ISP IP detection when tunnel is idle
    {
        let base_state = Arc::clone(&state);
        tokio::spawn(async move {
            let need_baseline = {
                let st = base_state.lock().await;
                !st.status.connected && st.baseline_ip.is_none()
            };
            if need_baseline {
                if let Some(ip) = vortex_core::leak::fetch_public_ip(Duration::from_secs(3)).await {
                    let ip_save = ip.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        vortex_core::leak::save_baseline_ip(&ip_save)
                    })
                    .await;
                    let mut st = base_state.lock().await;
                    st.baseline_ip = Some(ip.clone());
                    st.status.baseline_ip = Some(ip);
                }
            }
        });
    }

    // Background telemetry, log tailer, shield watcher & failover ticker task
    let bg_state = Arc::clone(&state);
    let bg_op_lock = Arc::clone(&op_lock);
    let bg_tx = event_tx.clone();
    let mut bg_shutdown = shutdown_rx.clone();
    let bg_handle = tokio::spawn(async move {
        use std::io::{BufRead, BufReader, Seek, SeekFrom};

        let mut interval = tokio::time::interval(Duration::from_secs(1));
        let mut last_bytes: Option<(u64, u64)> = None;
        let mut last_profile_id: Option<String> = None;
        let mut last_log_offset: u64 = std::fs::metadata(tunnel::run_path("core.log"))
            .map(|m| m.len())
            .unwrap_or(0);
        let mut tick_counter: u64 = 0;
        let mut last_time = tokio::time::Instant::now();

        let mut cached_armed = false;
        let mut cached_connected = false;

        loop {
            tokio::select! {
                _ = bg_shutdown.changed() => {
                    if *bg_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {}
            }
            tick_counter += 1;
            let elapsed_secs = last_time.elapsed().as_secs_f64().max(0.001);
            last_time = tokio::time::Instant::now();
            let has_subscribers = bg_tx.receiver_count() > 0;

            let check_shield = cached_connected
                || cached_armed
                || has_subscribers
                || tick_counter.is_multiple_of(10);

            let snap = tokio::task::spawn_blocking(move || gather_status_snapshot(check_shield))
                .await
                .unwrap_or_else(|_| StatusProbeSnapshot {
                    session: None,
                    active_profile: None,
                    mode: OperationalMode::Tunnel,
                    shield_armed: None,
                });

            let (iface, is_connected, mode_now, cur_profile_id, prev_connected_was_up) = {
                let mut st = bg_state.lock().await;
                let prev_armed = st.cached_shield_armed;
                let prev_conn = st.status.connected;
                st.apply_snapshot(snap);
                let armed_now = st.cached_shield_armed;
                cached_armed = armed_now;
                if prev_armed != armed_now {
                    let _ = bg_tx.send(DaemonEvent::ShieldChanged { armed: armed_now });
                }
                if prev_conn != st.status.connected {
                    let _ = bg_tx.send(DaemonEvent::StatusChanged(st.public_status()));
                }
                (
                    st.status.iface.clone(),
                    st.status.connected,
                    st.status.mode,
                    st.status.active_profile.as_ref().map(|p| p.id.clone()),
                    prev_conn,
                )
            };
            cached_connected = is_connected;

            // Flush history if tunnel disconnected externally
            if prev_connected_was_up && !is_connected {
                save_history_async(&bg_state).await;
            }

            // Reset traffic delta baseline whenever active profile changes
            if cur_profile_id != last_profile_id {
                last_bytes = None;
                last_profile_id = cur_profile_id;
            }

            // Incremental core.log streaming; advance offset even when idle so first subscriber
            // sees live lines instead of replaying hours of stale logs.
            if has_subscribers {
                let (new_log_lines, new_offset) = tokio::task::spawn_blocking(move || {
                    let log_path = tunnel::run_path("core.log");
                    let Ok(meta) = std::fs::metadata(&log_path) else {
                        return (Vec::new(), 0);
                    };
                    let len = meta.len();
                    let mut offset = if len < last_log_offset {
                        0
                    } else {
                        last_log_offset
                    };
                    if len == offset {
                        return (Vec::new(), offset);
                    }
                    let Ok(mut f) = std::fs::File::open(&log_path) else {
                        return (Vec::new(), offset);
                    };
                    if f.seek(SeekFrom::Start(offset)).is_err() {
                        return (Vec::new(), offset);
                    }
                    let mut reader = BufReader::new(f);
                    let mut lines = Vec::new();
                    let mut line = String::new();
                    while lines.len() < 64 {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) => break,
                            Ok(n) => {
                                offset += n as u64;
                                let trimmed = line.trim_end();
                                if !trimmed.is_empty() {
                                    lines.push(trimmed.to_string());
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    (lines, offset)
                })
                .await
                .unwrap_or((Vec::new(), last_log_offset));
                last_log_offset = new_offset;
                for line in new_log_lines {
                    let _ = bg_tx.send(DaemonEvent::LogLine(line));
                }
            } else if tick_counter.is_multiple_of(5) {
                last_log_offset = tokio::task::spawn_blocking(|| {
                    std::fs::metadata(tunnel::run_path("core.log"))
                        .map(|m| m.len())
                        .unwrap_or(0)
                })
                .await
                .unwrap_or(last_log_offset);
            }

            if is_connected {
                if let Some(ifc) = iface {
                    let bytes_opt = tokio::task::spawn_blocking(move || tunnel::bytes(&ifc))
                        .await
                        .ok()
                        .flatten();
                    if let Some((rx, tx)) = bytes_opt {
                        let (delta_rx, delta_tx, rx_sec, tx_sec) =
                            if let Some((prev_rx, prev_tx)) = last_bytes {
                                let d_rx = rx.saturating_sub(prev_rx);
                                let d_tx = tx.saturating_sub(prev_tx);
                                (
                                    d_rx,
                                    d_tx,
                                    ((d_rx as f64) / elapsed_secs).round() as u64,
                                    ((d_tx as f64) / elapsed_secs).round() as u64,
                                )
                            } else {
                                (0, 0, 0, 0)
                            };
                        last_bytes = Some((rx, tx));

                        let need_save = tick_counter.is_multiple_of(60);
                        {
                            let mut st = bg_state.lock().await;
                            st.status.rx_bytes_sec = rx_sec;
                            st.status.tx_bytes_sec = tx_sec;
                            st.status.rx_bytes = rx;
                            st.status.tx_bytes = tx;
                            if delta_rx > 0 || delta_tx > 0 {
                                let active_profile = st.status.active_profile.clone();
                                st.history.record_sample(
                                    delta_rx,
                                    delta_tx,
                                    active_profile.as_ref().map(|p| p.id.as_str()),
                                    active_profile.as_ref().map(|p| p.name.as_str()),
                                    active_profile.as_ref().map(|p| p.kind.tag()),
                                );
                            }
                        }
                        if need_save {
                            save_history_async(&bg_state).await;
                        }

                        let _ = bg_tx.send(DaemonEvent::TrafficStats {
                            rx_bytes_sec: rx_sec,
                            tx_bytes_sec: tx_sec,
                            total_rx: rx,
                            total_tx: tx,
                        });
                    }
                }

                // Health monitoring & multi-candidate auto-failover every 5 seconds
                if tick_counter.is_multiple_of(5) {
                    let (mode, active_opt) = {
                        let st = bg_state.lock().await;
                        (st.selection_mode, st.status.active_profile.clone())
                    };

                    if mode != SelectionMode::Manual {
                        let proxy_opt = if mode_now.is_proxy() {
                            Some(format!("socks5h://127.0.0.1:{}", tunnel::PROXY_PORT))
                        } else {
                            None
                        };
                        let probe_ok = probe::probe_real_delay(
                            proxy_opt.as_deref(),
                            probe::DEFAULT_PROBE_URL,
                            Duration::from_secs(3),
                        )
                        .await
                        .is_some()
                            || if !mode_now.is_proxy() {
                                tokio::task::spawn_blocking(ping::probe)
                                    .await
                                    .ok()
                                    .flatten()
                                    .is_some()
                            } else {
                                false
                            };

                        if probe_ok {
                            let mut st = bg_state.lock().await;
                            st.consecutive_probe_failures = 0;
                            st.failover_attempt = 0;
                        } else {
                            let active_id = active_opt
                                .as_ref()
                                .map(|p| p.id.clone())
                                .unwrap_or_default();
                            let should_failover = {
                                let mut st = bg_state.lock().await;
                                st.consecutive_probe_failures += 1;
                                // Penalize failed node in metrics so it won't be immediately re-selected
                                if !active_id.is_empty() {
                                    st.metrics
                                        .entry(active_id.clone())
                                        .or_default()
                                        .record_sample(None);
                                }
                                warn!(
                                    "Health probe failed through active tunnel '{}' (failures: {})",
                                    active_id, st.consecutive_probe_failures
                                );
                                let now = Instant::now();
                                let cooldown_passed = st
                                    .last_failover_ts
                                    .map(|t| now.duration_since(t) > Duration::from_secs(15))
                                    .unwrap_or(true);
                                if st.consecutive_probe_failures >= 3
                                    && cooldown_passed
                                    && st.failover_attempt < 5
                                {
                                    st.failover_attempt += 1;
                                    st.last_failover_ts = Some(now);
                                    Some((
                                        st.consecutive_probe_failures,
                                        st.metrics.clone(),
                                        st.scoring_weights.clone(),
                                        st.selection_mode,
                                    ))
                                } else {
                                    None
                                }
                            };

                            if let Some((fail_cnt, metrics_snap, weights_snap, sel_mode)) =
                                should_failover
                            {
                                // Try to acquire op_lock without blocking user actions
                                if let Ok(_guard) = bg_op_lock.try_lock() {
                                    let all_profiles = tokio::task::spawn_blocking(store::load_all)
                                        .await
                                        .unwrap_or_default();
                                    let mut remaining: Vec<Profile> = all_profiles
                                        .into_iter()
                                        .filter(|p| p.id != active_id)
                                        .collect();

                                    // Try up to 3 best backup candidates sequentially
                                    for _ in 0..3 {
                                        let Some(target) = probe::select_best_node(
                                            &remaining,
                                            &metrics_snap,
                                            sel_mode,
                                            &weights_snap,
                                        )
                                        .cloned() else {
                                            break;
                                        };
                                        remaining.retain(|p| p.id != target.id);

                                        let reason = format!(
                                            "Health check failed {fail_cnt} consecutive times"
                                        );
                                        warn!(
                                            "Auto-failover: switching from '{}' to '{}' ({reason})",
                                            active_id, target.id
                                        );
                                        let _ = bg_tx.send(DaemonEvent::FailoverTriggered {
                                            from_id: active_id.clone(),
                                            to_id: target.id.clone(),
                                            reason,
                                        });

                                        let t_clone = target.clone();
                                        let ok = tokio::task::spawn_blocking(move || {
                                            tunnel::connect(&t_clone).is_ok()
                                        })
                                        .await
                                        .unwrap_or(false);

                                        if ok {
                                            let status = refresh_state(&bg_state, true).await;
                                            {
                                                let mut st = bg_state.lock().await;
                                                st.consecutive_probe_failures = 0;
                                            }
                                            let _ = bg_tx.send(DaemonEvent::StatusChanged(status));
                                            break;
                                        } else {
                                            let mut st = bg_state.lock().await;
                                            st.metrics
                                                .entry(target.id.clone())
                                                .or_default()
                                                .record_sample(None);
                                        }
                                    }
                                    save_metrics_async(&bg_state).await;
                                }
                            }
                        }
                    }
                }
            } else {
                if last_bytes.is_some() {
                    let mut st = bg_state.lock().await;
                    st.status.rx_bytes_sec = 0;
                    st.status.tx_bytes_sec = 0;
                    st.status.rx_bytes = 0;
                    st.status.tx_bytes = 0;
                }
                last_bytes = None;
            }
        }
    });

    // Signal handler task (SIGINT, SIGTERM, SIGHUP)
    let sig_state = Arc::clone(&state);
    let sig_op_lock = Arc::clone(&op_lock);
    let sig_tx = event_tx.clone();
    let sig_shutdown_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let mut sighup = signal(SignalKind::hangup()).expect("install SIGHUP handler");
        loop {
            tokio::select! {
                _ = sigint.recv() => {
                    info!("Received SIGINT, initiating graceful shutdown...");
                    let _ = sig_shutdown_tx.send(true);
                    break;
                }
                _ = sigterm.recv() => {
                    info!("Received SIGTERM, initiating graceful shutdown...");
                    let _ = sig_shutdown_tx.send(true);
                    break;
                }
                _ = sighup.recv() => {
                    info!("Received SIGHUP, reloading routing configuration...");
                    let _ = reload_routing_and_reconnect(&sig_state, &sig_op_lock, &sig_tx).await;
                }
            }
        }
    });

    // Bounded IPC client accept loop
    let client_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        if !authorize_peer(&stream, vortex_gid) {
                            warn!("Rejected unauthorized IPC peer connection");
                            drop(stream);
                            continue;
                        }
                        let Ok(permit) = client_sem.clone().try_acquire_owned() else {
                            warn!("Max concurrent IPC clients ({MAX_CONCURRENT_CLIENTS}) reached; rejecting connection");
                            drop(stream);
                            continue;
                        };
                        let client_state = Arc::clone(&state);
                        let client_op = Arc::clone(&op_lock);
                        let client_events = event_tx.subscribe();
                        let client_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_client(
                                stream,
                                client_state,
                                client_op,
                                client_events,
                                client_shutdown,
                            )
                            .await
                            {
                                warn!("Client session ended with error: {e}");
                            }
                        });
                    }
                    Err(e) => {
                        error!("Socket accept failed: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }

    // Graceful shutdown sequence
    sd_notify("STOPPING=1");
    let _ = bg_handle.await;
    {
        let _op_guard = op_lock.lock().await;
        save_history_async(&state).await;
        save_metrics_async(&state).await;
        let _ = tokio::task::spawn_blocking(|| {
            let _ = tunnel::disconnect();
            let _ = shield::cleanup_stale_rules();
        })
        .await;
    }
    let _ = std::fs::remove_file(&sock_path);
    info!("Vortex daemon stopped cleanly.");
    Ok(())
}

async fn reload_routing_and_reconnect(
    state: &SharedState,
    op_lock: &OpLock,
    tx: &broadcast::Sender<DaemonEvent>,
) -> std::result::Result<(), String> {
    let _op_guard = op_lock.lock().await;
    let new_sel = tokio::task::spawn_blocking(load_selection_mode)
        .await
        .unwrap_or_default();
    let active_id = {
        let mut st = state.lock().await;
        st.selection_mode = new_sel;
        st.status.selection_mode = new_sel;
        st.status.active_profile.as_ref().map(|p| p.id.clone())
    };
    let _ = tx.send(DaemonEvent::RoutingReloaded);

    if let Some(pid) = active_id {
        let res = run_blocking(move || {
            let p = store::load_all()
                .into_iter()
                .find(|x| x.id == pid)
                .ok_or_else(|| anyhow::anyhow!("Active profile '{pid}' not found for reload"))?;
            tunnel::connect(&p)
        })
        .await;
        if let Err(e) = res {
            warn!("Routing reload reconnect failed: {e}");
            return Err(e);
        }
        let status = refresh_state(state, true).await;
        let _ = tx.send(DaemonEvent::StatusChanged(status));
    }
    Ok(())
}

async fn handle_client(
    mut stream: UnixStream,
    state: SharedState,
    op_lock: OpLock,
    mut event_rx: broadcast::Receiver<DaemonEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let mut subscribed = false;
    loop {
        if subscribed {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                req_res = read_frame_async::<_, IpcRequest>(&mut stream) => {
                    match req_res {
                        Ok(IpcRequest::SubscribeEvents) => {
                            let status = refresh_state(&state, false).await;
                            if write_frame_async(&mut stream, &DaemonEvent::StatusChanged(status)).await.is_err() {
                                break;
                            }
                        }
                        Ok(req) => {
                            if let Some(r) = process_request(req, &state, &op_lock).await {
                                if write_frame_async(&mut stream, &r).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                event_res = event_rx.recv() => {
                    match event_res {
                        Ok(event) => {
                            if write_frame_async(&mut stream, &event).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        } else {
            let req_res = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = tokio::time::timeout(
                    CLIENT_READ_TIMEOUT,
                    read_frame_async::<_, IpcRequest>(&mut stream),
                ) => res,
            };

            match req_res {
                Ok(Ok(IpcRequest::SubscribeEvents)) => {
                    subscribed = true;
                    let status = refresh_state(&state, false).await;
                    if let Err(e) =
                        write_frame_async(&mut stream, &DaemonEvent::StatusChanged(status)).await
                    {
                        warn!("Failed to write initial subscribed status: {e}");
                        break;
                    }
                }
                Ok(Ok(req)) => {
                    if let Some(r) = process_request(req, &state, &op_lock).await {
                        if let Err(e) = write_frame_async(&mut stream, &r).await {
                            warn!("Failed to write IPC response: {e}");
                            break;
                        }
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
    }
    Ok(())
}

async fn execute_connect(state: &SharedState, op_lock: &OpLock, profile_id: String) -> IpcResponse {
    let _op_guard = op_lock.lock().await;
    let res = run_blocking(move || {
        let p = store::load_all()
            .into_iter()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| anyhow::anyhow!("Node '{profile_id}' not found"))?;
        tunnel::connect(&p)
    })
    .await;

    match res {
        Ok(_sess) => {
            let status = refresh_state(state, true).await;
            let tx = {
                let mut st = state.lock().await;
                st.consecutive_probe_failures = 0;
                st.failover_attempt = 0;
                st.subscribers.clone()
            };
            let _ = tx.send(DaemonEvent::StatusChanged(status.clone()));
            IpcResponse::Status(status)
        }
        Err(e) => {
            warn!("Connection failed: {e}");
            IpcResponse::Error(format!("Connection failed: {e}"))
        }
    }
}

async fn run_blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> std::result::Result<T, String> {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{e:#}")),
        Err(e) => Err(format!("worker task panicked: {e}")),
    }
}

async fn process_request(
    req: IpcRequest,
    state: &SharedState,
    op_lock: &OpLock,
) -> Option<IpcResponse> {
    match req {
        IpcRequest::Ping => Some(IpcResponse::Ok),
        IpcRequest::Version => Some(IpcResponse::Version {
            version: PROTOCOL_VERSION,
            app_version: env!("CARGO_PKG_VERSION").into(),
        }),
        IpcRequest::GetStatus => {
            let status = refresh_state(state, true).await;
            Some(IpcResponse::Status(status))
        }
        IpcRequest::GetProfiles => {
            let profiles = tokio::task::spawn_blocking(store::load_all)
                .await
                .unwrap_or_default();
            Some(IpcResponse::Profiles(profiles))
        }
        IpcRequest::Connect { profile_id } => {
            Some(execute_connect(state, op_lock, profile_id).await)
        }
        IpcRequest::Disconnect => {
            let _op_guard = op_lock.lock().await;
            match run_blocking(tunnel::disconnect).await {
                Ok(_) => {
                    save_history_async(state).await;
                    let status = refresh_state(state, true).await;
                    let tx = {
                        let mut st = state.lock().await;
                        st.consecutive_probe_failures = 0;
                        st.failover_attempt = 0;
                        st.subscribers.clone()
                    };
                    let _ = tx.send(DaemonEvent::StatusChanged(status.clone()));
                    Some(IpcResponse::Status(status))
                }
                Err(e) => Some(IpcResponse::Error(format!("Disconnect failed: {e}"))),
            }
        }
        IpcRequest::ToggleShield { enable } => {
            let _op_guard = op_lock.lock().await;
            let res = run_blocking(move || {
                let cur = shield::is_armed();
                let target = enable.unwrap_or(!cur);
                if target {
                    let sess = tunnel::load_session();
                    let iface = sess.as_ref().map(|s| s.iface.as_str());
                    let srv = sess.as_ref().map(|s| s.server.as_str());
                    shield::arm(iface, srv)?;
                    shield::set_enabled_preference(true);
                    Ok(())
                } else {
                    shield::disarm()?;
                    shield::set_enabled_preference(false);
                    Ok(())
                }
            })
            .await;

            match res {
                Ok(_) => {
                    let status = refresh_state(state, true).await;
                    let tx = { state.lock().await.subscribers.clone() };
                    let _ = tx.send(DaemonEvent::ShieldChanged {
                        armed: status.shield_armed,
                    });
                    Some(IpcResponse::Status(status))
                }
                Err(e) => Some(IpcResponse::Error(format!("Shield toggle failed: {e}"))),
            }
        }
        // Pure string import ONLY — daemon must never read arbitrary client-supplied local file paths!
        IpcRequest::AddProfile { raw } => {
            match run_blocking(move || store::import_str(&raw)).await {
                Ok(count) => Some(IpcResponse::ProfileAdded { count }),
                Err(e) => Some(IpcResponse::Error(format!("Import failed: {e}"))),
            }
        }
        IpcRequest::RemoveProfile { id } => match run_blocking(move || store::remove(&id)).await {
            Ok(_) => Some(IpcResponse::Ok),
            Err(e) => Some(IpcResponse::Error(format!("Remove failed: {e}"))),
        },
        IpcRequest::RenameProfile { id, new_name } => {
            match run_blocking(move || store::rename(&id, &new_name)).await {
                Ok(_) => Some(IpcResponse::Ok),
                Err(e) => Some(IpcResponse::Error(format!("Rename failed: {e}"))),
            }
        }
        IpcRequest::GetSubs => {
            let subs = tokio::task::spawn_blocking(store::load_subs)
                .await
                .unwrap_or_default();
            Some(IpcResponse::Subs(subs))
        }
        IpcRequest::AddSub { url, name } => {
            match run_blocking(move || store::add_sub(&url, name.as_deref())).await {
                Ok((sub, count)) => Some(IpcResponse::SubAdded { sub, count }),
                Err(e) => Some(IpcResponse::Error(format!("Subscription add failed: {e}"))),
            }
        }
        IpcRequest::RemoveSub { id, cleanup } => {
            match run_blocking(move || store::remove_sub(&id, cleanup)).await {
                Ok(removed_profiles) => Some(IpcResponse::SubRemoved { removed_profiles }),
                Err(e) => Some(IpcResponse::Error(format!(
                    "Subscription remove failed: {e}"
                ))),
            }
        }
        IpcRequest::UpdateSubscriptions { target } => {
            let res = run_blocking(move || {
                if let Some(t) = target.filter(|s| s != "all") {
                    let (_, count) = store::update_sub(&t)?;
                    Ok((count, Vec::new()))
                } else {
                    let results = store::update_all_subs()?;
                    let mut synced = 0usize;
                    let mut errors = Vec::new();
                    for (sub_name, r) in results {
                        match r {
                            Ok(n) => synced += n,
                            Err(e) => errors.push(format!("{sub_name}: {e}")),
                        }
                    }
                    Ok((synced, errors))
                }
            })
            .await;

            match res {
                Ok((synced_nodes, errors)) => Some(IpcResponse::SubUpdated {
                    synced_nodes,
                    errors,
                }),
                Err(e) => Some(IpcResponse::Error(format!(
                    "Subscription update failed: {e}"
                ))),
            }
        }
        IpcRequest::RunProbe { profile_id } => {
            let profiles = tokio::task::spawn_blocking(store::load_all)
                .await
                .unwrap_or_default();
            let to_probe: Vec<Profile> = if let Some(id) = profile_id {
                profiles.into_iter().filter(|x| x.id == id).collect()
            } else {
                profiles
            };

            // Batch-probe all sing-box nodes through a single ephemeral instance first
            let sb_refs: Vec<&Profile> = to_probe
                .iter()
                .filter(|p| {
                    !p.needs_xray_core() && p.payload_kind != ProfilePayloadKind::CustomConfig
                })
                .collect();
            let sb_delays = if !sb_refs.is_empty() {
                probe::probe_singbox_batch(&sb_refs, Duration::from_millis(2500)).await
            } else {
                HashMap::new()
            };

            // Strictly bound concurrency across all node probes
            let probe_sem = Arc::new(Semaphore::new(16));
            let mut join_set = tokio::task::JoinSet::new();
            for p in to_probe {
                let sem = Arc::clone(&probe_sem);
                let cached_sb_delay = sb_delays.get(&p.id).copied().flatten();
                join_set.spawn(async move {
                    let _permit = sem.acquire_owned().await.ok();
                    let default_port = p.port.unwrap_or(443);
                    let (tcp_ms, tls_ms) = if p.kind.is_udp_native() {
                        (None, None)
                    } else {
                        let tcp = probe::probe_tcp_connect(
                            &p.server,
                            default_port,
                            Duration::from_millis(2000),
                        )
                        .await;
                        let is_tls = p.security != Security::None;
                        let tls = if is_tls && tcp.is_some() {
                            probe::probe_tls_handshake(
                                &p.server,
                                default_port,
                                p.sni.as_deref(),
                                Duration::from_millis(2000),
                            )
                            .await
                        } else {
                            None
                        };
                        (tcp, tls)
                    };

                    let real_delay = if cached_sb_delay.is_some() {
                        cached_sb_delay
                    } else if (p.effective_engine() == CoreEngine::Xray || p.needs_xray_core())
                        && vortex_core::xray::resolve_xray_binary().is_ok()
                    {
                        let p_clone = p.clone();
                        tokio::task::spawn_blocking(move || {
                            vortex_core::xray::XrayBackend::new()
                                .probe_real_delay(&p_clone, Duration::from_millis(2500))
                                .ok()
                        })
                        .await
                        .ok()
                        .flatten()
                    } else {
                        None
                    };

                    let latency = real_delay.or(tls_ms).or(tcp_ms);
                    (p.id.clone(), latency, real_delay, tcp_ms, tls_ms)
                });
            }

            let mut results = vec![];
            while let Some(res) = join_set.join_next().await {
                if let Ok((pid, latency, real_delay, tcp_ms, tls_ms)) = res {
                    {
                        let mut st = state.lock().await;
                        let m = st.metrics.entry(pid.clone()).or_default();
                        m.record_sample(latency);
                        m.last_tcp_ms = tcp_ms;
                        m.last_tls_ms = tls_ms;
                        m.last_real_delay_ms = real_delay;
                        let _ = st.subscribers.send(DaemonEvent::ProbeCompleted {
                            profile_id: pid.clone(),
                            rtt_ms: latency,
                        });
                    }
                    results.push(ProbeResult {
                        profile_id: pid,
                        rtt_ms: latency,
                        is_available: latency.is_some(),
                        real_delay_ms: real_delay,
                        tcp_ms,
                        tls_ms,
                    });
                }
            }
            save_metrics_async(state).await;
            Some(IpcResponse::Probe(results))
        }
        IpcRequest::RunSpeedTest => {
            match run_blocking(|| benchmark::run_speed_test(benchmark::DEFAULT_TEST_DURATION_SECS))
                .await
            {
                Ok(res) => Some(IpcResponse::Speed(res)),
                Err(e) => Some(IpcResponse::Error(format!("Speed test failed: {e}"))),
            }
        }
        IpcRequest::RunLeakTest => {
            let status = refresh_state(state, true).await;
            let cached_baseline = { state.lock().await.baseline_ip.clone() };
            let report = vortex_core::leak::run_leak_suite(
                status.connected,
                status.server_endpoint.as_deref(),
                cached_baseline.as_deref(),
            )
            .await;
            {
                let mut st = state.lock().await;
                if !status.connected && report.real_ip != "unknown" && report.real_ip != "127.0.0.1"
                {
                    st.baseline_ip = Some(report.real_ip.clone());
                    st.status.baseline_ip = Some(report.real_ip.clone());
                } else if status.connected && report.exit_ip != "127.0.0.1" {
                    st.status.exit_ip = Some(report.exit_ip.clone());
                }
            }
            Some(IpcResponse::Leak(report))
        }
        IpcRequest::RunRecon { profile_id } => {
            let res = run_blocking(move || {
                let p = store::load_all()
                    .into_iter()
                    .find(|x| x.id == profile_id || x.name == profile_id)
                    .ok_or_else(|| anyhow::anyhow!("Profile not found"))?;
                vortex_core::recon::probe_recon(&p)
            })
            .await;
            match res {
                Ok(report) => Some(IpcResponse::Recon(report)),
                Err(e) => Some(IpcResponse::Error(format!("Recon failed: {e}"))),
            }
        }
        IpcRequest::GetFlows => {
            let flows = tokio::task::spawn_blocking(tunnel::active_flows)
                .await
                .unwrap_or_default();
            Some(IpcResponse::Flows(flows))
        }
        IpcRequest::KillFlow { id } => match run_blocking(move || tunnel::kill_flow(&id)).await {
            Ok(_) => Some(IpcResponse::Ok),
            Err(e) => Some(IpcResponse::Error(format!("Kill flow failed: {e}"))),
        },
        IpcRequest::GetHistory => {
            let st = state.lock().await;
            Some(IpcResponse::History(st.history.clone()))
        }
        IpcRequest::ExportHistory { format, since_secs } => {
            let st = state.lock().await;
            let out = match format.to_lowercase().as_str() {
                "csv" => st.history.export_csv(since_secs),
                _ => st.history.export_json(since_secs),
            };
            Some(IpcResponse::Export(out))
        }
        IpcRequest::GetLogs { lines } => {
            let capped = lines.min(5000);
            let logs = tokio::task::spawn_blocking(move || tunnel::tail_log(capped))
                .await
                .unwrap_or_default();
            Some(IpcResponse::Logs(logs))
        }
        IpcRequest::GetRulesConfig => {
            let cfg = tokio::task::spawn_blocking(vortex_core::routing::RulesConfig::load)
                .await
                .unwrap_or_default();
            Some(IpcResponse::RulesConfig(cfg))
        }
        IpcRequest::SetRulesConfig(cfg) => {
            let cfg_clone = cfg.clone();
            match run_blocking(move || cfg_clone.save()).await {
                Ok(_) => {
                    let tx = { state.lock().await.subscribers.clone() };
                    let _ = tx.send(DaemonEvent::RoutingReloaded);
                    Some(IpcResponse::RulesConfig(cfg))
                }
                Err(e) => Some(IpcResponse::Error(format!("Save rules failed: {e}"))),
            }
        }
        IpcRequest::ExplainRoute {
            target,
            protocol,
            port,
            process,
        } => {
            let target_fallback = target.clone();
            let res = tokio::task::spawn_blocking(move || {
                let cfg = vortex_core::routing::RulesConfig::load();
                cfg.explain(&target, protocol.as_deref(), port, process.as_deref())
            })
            .await
            .unwrap_or_else(|_| vortex_core::routing::ExplainResult {
                target: target_fallback,
                matched: false,
                rule_id: "fallback".into(),
                rule_index: 0,
                action: vortex_core::routing::RuleAction::Proxy,
                reason: "evaluation failed".into(),
            });
            Some(IpcResponse::ExplainRoute(res))
        }
        IpcRequest::ReloadRouting => {
            let tx = { state.lock().await.subscribers.clone() };
            match reload_routing_and_reconnect(state, op_lock, &tx).await {
                Ok(_) => Some(IpcResponse::Ok),
                Err(e) => Some(IpcResponse::Error(format!("Reload routing failed: {e}"))),
            }
        }
        IpcRequest::SetSelectionMode { mode } => {
            let _ = tokio::task::spawn_blocking(move || save_selection_mode(mode)).await;
            let (status, tx) = {
                let mut st = state.lock().await;
                st.selection_mode = mode;
                st.status.selection_mode = mode;
                st.consecutive_probe_failures = 0;
                st.failover_attempt = 0;
                (st.public_status(), st.subscribers.clone())
            };
            let _ = tx.send(DaemonEvent::StatusChanged(status));
            Some(IpcResponse::SelectionMode(mode))
        }
        IpcRequest::GetSelectionMode => {
            let st = state.lock().await;
            Some(IpcResponse::SelectionMode(st.selection_mode))
        }
        IpcRequest::GetNodeMetrics => {
            let st = state.lock().await;
            Some(IpcResponse::NodeMetrics(st.metrics.clone()))
        }
        IpcRequest::SubscribeEvents => None,
        IpcRequest::GetMode => {
            let mode = tokio::task::spawn_blocking(vortex_core::storage::get_mode_preference)
                .await
                .unwrap_or_default();
            Some(IpcResponse::Mode(mode))
        }
        IpcRequest::SetMode { mode } => {
            let _op_guard = op_lock.lock().await;
            let res = run_blocking(move || {
                let prev_mode = vortex_core::storage::get_mode_preference();
                vortex_core::storage::set_mode_preference(mode)?;
                if let Some(sess) = tunnel::load_session() {
                    let sess_is_proxy = sess.iface.contains(':');
                    if sess_is_proxy != mode.is_proxy() {
                        let profile = store::load_all()
                            .into_iter()
                            .find(|p| p.id == sess.id)
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "Active profile '{}' not found for mode switch",
                                    sess.id
                                )
                            })?;
                        if let Err(e) = tunnel::connect(&profile) {
                            let _ = vortex_core::storage::set_mode_preference(prev_mode);
                            // Restore previous working session if possible so user isn't stranded
                            let _ = tunnel::connect(&profile);
                            bail!("Failed to switch active session to {}: {e}", mode.as_str());
                        }
                    }
                }
                Ok(())
            })
            .await;

            let status = refresh_state(state, true).await;
            let tx = { state.lock().await.subscribers.clone() };
            let _ = tx.send(DaemonEvent::StatusChanged(status));

            match res {
                Ok(_) => Some(IpcResponse::Mode(mode)),
                Err(e) => {
                    warn!("Mode switch to {} failed: {e}", mode.as_str());
                    Some(IpcResponse::Error(e))
                }
            }
        }
        IpcRequest::SetBaselineIp { ip } => {
            let resolved = if let Some(explicit) = ip.filter(|s| !s.trim().is_empty()) {
                let trimmed = explicit.trim().to_string();
                if trimmed.parse::<IpAddr>().is_err() {
                    return Some(IpcResponse::Error(format!(
                        "Invalid IP address '{trimmed}'"
                    )));
                }
                Some(trimmed)
            } else {
                vortex_core::leak::fetch_public_ip(Duration::from_secs(3)).await
            };
            let Some(val) = resolved else {
                return Some(IpcResponse::Error(
                    "Could not detect public IP address; keeping previous baseline".into(),
                ));
            };
            let val_save = val.clone();
            let _ =
                tokio::task::spawn_blocking(move || vortex_core::leak::save_baseline_ip(&val_save))
                    .await;
            let (status, tx) = {
                let mut st = state.lock().await;
                st.baseline_ip = Some(val.clone());
                st.status.baseline_ip = Some(val);
                (st.public_status(), st.subscribers.clone())
            };
            let _ = tx.send(DaemonEvent::StatusChanged(status.clone()));
            Some(IpcResponse::Status(status))
        }
        IpcRequest::CoreVersion => {
            let resp = tokio::task::spawn_blocking(|| {
                let sb_path = vortex_core::privilege::resolve_singbox_binary();
                let sb_ver = sb_path
                    .as_ref()
                    .and_then(|p| vortex_core::privilege::get_singbox_version(p))
                    .or_else(vortex_core::core_mgr::resolve_installed_singbox_version);
                let sb_managed = sb_path
                    .as_ref()
                    .map(|p| {
                        p.starts_with(vortex_core::core_mgr::singbox_data_dir())
                            || p == &vortex_core::privilege::managed_singbox_path()
                    })
                    .unwrap_or(false);

                let xr_path = vortex_core::xray::resolve_xray_binary().ok();
                let xr_ver = xr_path
                    .as_ref()
                    .and_then(|p| vortex_core::xray::get_binary_version(p))
                    .or_else(vortex_core::xray::resolve_installed_version);
                let xr_managed = xr_path
                    .as_ref()
                    .map(|p| p.starts_with(vortex_core::xray::xray_data_dir()))
                    .unwrap_or(false);

                let cached_rules = vortex_core::core_mgr::RULESET_FILES
                    .iter()
                    .filter_map(|(f, _)| {
                        vortex_core::core_mgr::cached_ruleset_path(f).map(|_| (*f).to_string())
                    })
                    .collect();

                IpcResponse::CoreInfo {
                    singbox_version: sb_ver,
                    singbox_path: sb_path.map(|p| p.to_string_lossy().to_string()),
                    singbox_managed: sb_managed,
                    xray_version: xr_ver,
                    xray_path: xr_path.map(|p| p.to_string_lossy().to_string()),
                    xray_managed: xr_managed,
                    cached_rules,
                }
            })
            .await
            .unwrap_or_else(|e| IpcResponse::Error(format!("CoreVersion failed: {e}")));
            Some(resp)
        }
        IpcRequest::CoreDoctor => {
            let resp = tokio::task::spawn_blocking(|| {
                let sb_path = vortex_core::privilege::resolve_singbox_binary();
                let sb_ver = sb_path
                    .as_ref()
                    .and_then(|p| vortex_core::privilege::get_singbox_version(p));
                let xray_doc = vortex_core::xray::run_xray_doctor();
                let mut issues = Vec::new();
                if sb_path.is_none() {
                    issues.push("sing-box binary not found (install `sing-box`)".into());
                }
                issues.extend(xray_doc.issues);
                let healthy = sb_path.is_some() && issues.is_empty();
                IpcResponse::CoreDoctor {
                    healthy,
                    singbox_path: sb_path.map(|p| p.to_string_lossy().to_string()),
                    singbox_version: sb_ver,
                    xray_path: xray_doc
                        .binary_path
                        .map(|p| p.to_string_lossy().to_string()),
                    xray_version: xray_doc.binary_version,
                    issues,
                }
            })
            .await
            .unwrap_or_else(|e| IpcResponse::Error(format!("CoreDoctor failed: {e}")));
            Some(resp)
        }
        IpcRequest::CoreInstall { target } | IpcRequest::CoreUpdate { target } => {
            let _op_guard = op_lock.lock().await;
            let t = target.trim().to_ascii_lowercase();
            let res = run_blocking(move || match t.as_str() {
                "xray" => {
                    let v = vortex_core::xray::install_xray(None)?;
                    let _ = vortex_core::xray::refresh_geo_databases();
                    Ok((format!("xray {v} ready"), Some(v)))
                }
                "sing-box" | "singbox" | "" => {
                    let v = vortex_core::core_mgr::install_singbox(None)?;
                    let _ = vortex_core::core_mgr::refresh_rulesets();
                    Ok((format!("sing-box {v} ready"), Some(v)))
                }
                "all" => {
                    let sb = vortex_core::core_mgr::install_singbox(None)?;
                    let _ = vortex_core::core_mgr::refresh_rulesets();
                    let xr = vortex_core::xray::install_xray(None)?;
                    let _ = vortex_core::xray::refresh_geo_databases();
                    Ok((
                        format!("Updated sing-box {sb} and xray {xr}"),
                        Some(format!("{sb} / {xr}")),
                    ))
                }
                other => anyhow::bail!("Unknown core target '{other}' (use sing-box, xray, all)"),
            })
            .await;
            match res {
                Ok((msg, ver)) => {
                    refresh_versions_async(state).await;
                    Some(IpcResponse::CoreAction {
                        ok: true,
                        message: msg,
                        version: ver,
                    })
                }
                Err(e) => Some(IpcResponse::CoreAction {
                    ok: false,
                    message: e,
                    version: None,
                }),
            }
        }
        IpcRequest::CoreRollback { target } => {
            let _op_guard = op_lock.lock().await;
            let t = target.trim().to_ascii_lowercase();
            let res = run_blocking(move || match t.as_str() {
                "xray" => {
                    let v = vortex_core::xray::rollback_xray()?;
                    Ok((format!("Rolled back xray to {v}"), Some(v)))
                }
                "sing-box" | "singbox" | "" => {
                    let v = vortex_core::core_mgr::rollback_singbox()?;
                    Ok((format!("Rolled back sing-box to {v}"), Some(v)))
                }
                other => anyhow::bail!("Unknown core target '{other}' (use sing-box or xray)"),
            })
            .await;
            match res {
                Ok((msg, ver)) => {
                    refresh_versions_async(state).await;
                    Some(IpcResponse::CoreAction {
                        ok: true,
                        message: msg,
                        version: ver,
                    })
                }
                Err(e) => Some(IpcResponse::CoreAction {
                    ok: false,
                    message: e,
                    version: None,
                }),
            }
        }
        IpcRequest::CoreRulesUpdate => {
            let res = run_blocking(vortex_core::core_mgr::refresh_rulesets).await;
            match res {
                Ok(files) => Some(IpcResponse::CoreAction {
                    ok: true,
                    message: format!("Updated rule-sets: {}", files.join(", ")),
                    version: Some(format!("{} files", files.len())),
                }),
                Err(e) => Some(IpcResponse::CoreAction {
                    ok: false,
                    message: e,
                    version: None,
                }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_args_rejects_unknown_flags() {
        assert!(parse_cli_args(&[]).unwrap().is_none());
        assert_eq!(parse_cli_args(&["--version".into()]).unwrap(), Some(0));
        assert_eq!(parse_cli_args(&["-h".into()]).unwrap(), Some(0));
        assert!(parse_cli_args(&["--bogus-flag".into()]).is_err());
    }

    #[test]
    fn test_authorize_peer_ids_policy() {
        // Same UID allowed
        assert!(authorize_peer_ids(1000, 1000, 1000, None));
        // Root peer allowed
        assert!(authorize_peer_ids(1000, 0, 0, None));
        // Different non-root UID denied on user daemon
        assert!(!authorize_peer_ids(1000, 1001, 1001, Some(999)));
        // Root daemon allows vortex group member
        assert!(authorize_peer_ids(0, 1001, 999, Some(999)));
        // Root daemon denies non-vortex user when no group match
        assert!(!authorize_peer_ids(0, 65534, 65534, Some(999)));
    }

    #[test]
    fn test_sd_notify_delivers_datagram() {
        let dir = std::env::temp_dir().join(format!("vortexd_sdnotify_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("notify.sock");
        let rx = UnixDatagram::bind(&sock_path).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(1))).unwrap();

        sd_notify_to(sock_path.to_str().unwrap(), "READY=1").unwrap();
        let mut buf = [0u8; 32];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_bind_socket_safely_refuses_hijack_and_ipc_roundtrip() {
        let dir = std::env::temp_dir().join(format!("vortexd_ipc_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("test.sock");

        let listener = bind_socket_safely(&sock_path, None).unwrap();
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "User daemon socket must be 0600");

        // Second bind while first listener is live MUST refuse to hijack
        assert!(bind_socket_safely(&sock_path, None).is_err());

        // Wire up real DaemonState + handle_client and verify Ping, Version, Status redaction
        let (tx, _) = broadcast::channel(16);
        let mut raw_state = DaemonState::new(tx.clone());
        let secret_prof = Profile::new(
            "secret-id",
            "Secret Node",
            Kind::Vless,
            "1.2.3.4:443",
            "vless://super-secret-uuid@1.2.3.4:443?pbk=REALITY_PUBKEY#Secret",
        );
        raw_state.status.connected = true;
        raw_state.status.active_profile = Some(secret_prof);
        assert!(
            !raw_state
                .public_status()
                .active_profile
                .unwrap()
                .data
                .contains("super-secret-uuid"),
            "DaemonStatus broadcast must redact profile secrets"
        );

        let shared = Arc::new(Mutex::new(raw_state));
        let op_lock = Arc::new(Mutex::new(()));
        let (shut_tx, shut_rx) = watch::channel(false);

        let srv = tokio::spawn({
            let shared = Arc::clone(&shared);
            let op_lock = Arc::clone(&op_lock);
            let mut srv_shut = shut_rx.clone();
            async move {
                loop {
                    tokio::select! {
                        _ = srv_shut.changed() => break,
                        res = listener.accept() => {
                            let Ok((stream, _)) = res else { break };
                            assert!(authorize_peer(&stream, None));
                            let _ = handle_client(
                                stream,
                                Arc::clone(&shared),
                                Arc::clone(&op_lock),
                                tx.subscribe(),
                                shut_rx.clone(),
                            )
                            .await;
                        }
                    }
                }
            }
        });

        let client = IpcClient::with_path(sock_path.clone());
        assert_eq!(
            client.request(&IpcRequest::Ping).await.unwrap(),
            IpcResponse::Ok
        );
        match client.request(&IpcRequest::Version).await.unwrap() {
            IpcResponse::Version { version, .. } => assert_eq!(version, PROTOCOL_VERSION),
            other => panic!("unexpected version response: {other:?}"),
        }
        match client
            .request(&IpcRequest::ExplainRoute {
                target: "127.0.0.1".into(),
                protocol: Some("tcp".into()),
                port: Some(80),
                process: None,
            })
            .await
            .unwrap()
        {
            IpcResponse::ExplainRoute(res) => assert_eq!(res.target, "127.0.0.1"),
            other => panic!("unexpected explain response: {other:?}"),
        }

        let _ = shut_tx.send(true);
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
