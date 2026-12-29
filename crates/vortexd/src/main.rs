#![cfg_attr(test, allow(clippy::unwrap_used))]

use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore, broadcast, watch};
use tracing::{error, info, warn};
use vortex_core::history::TrafficHistory;
use vortex_core::ipc::{DaemonEvent, DaemonStatus, default_socket_path};
use vortex_core::model::{OperationalMode, Profile};
use vortex_core::probe::{self, NodeMetrics, ScoringWeights, SelectionMode};
use vortex_core::{ping, shield, storage, tunnel};

mod auth;
mod dispatch;
mod server;

use auth::{authorize_peer, bind_socket_safely, lookup_vortex_gid};
use dispatch::{process_request, reload_routing_and_reconnect};
use server::{handle_client, sd_notify};

const MAX_CONCURRENT_CLIENTS: usize = 64;
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(30);

fn session_backend_label(s: &tunnel::Session) -> String {
    s.backend_label().to_string()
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
struct StatusProbeSnapshot {
    session: Option<tunnel::Session>,
    active_profile: Option<Profile>,
    mode: OperationalMode,
    shield_armed: Option<bool>,
}

fn gather_status_snapshot(check_shield: bool) -> StatusProbeSnapshot {
    let session = tunnel::load_session();
    let active_profile = session.as_ref().map(|s| {
        storage::load_all()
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
    let vortex_gid = if vortex_core::net::is_root() {
        lookup_vortex_gid()
    } else {
        None
    };

    let listener = bind_socket_safely(&sock_path, vortex_gid)?;

    // Install panic hook to remove stale socket without disarming an active kill-switch
    // or shelling out during unwind.
    {
        let panic_sock = sock_path.clone();
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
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

    // Background startup baseline ISP IP detection when tunnel and local proxy are idle
    {
        let base_state = Arc::clone(&state);
        tokio::spawn(async move {
            let need_baseline = {
                let st = base_state.lock().await;
                !st.status.connected && st.baseline_ip.is_none()
            };
            if !need_baseline {
                return;
            }
            let idle = tokio::task::spawn_blocking(|| {
                !tunnel::iface_exists(tunnel::TUN_IF) && !tunnel::is_local_proxy_listening()
            })
            .await
            .unwrap_or(false);
            if !idle {
                return;
            }
            if let Some(ip) = vortex_core::leak::fetch_public_ip(Duration::from_secs(3)).await {
                let ip_check = ip.clone();
                let saved = tokio::task::spawn_blocking(move || {
                    if tunnel::iface_exists(tunnel::TUN_IF) || tunnel::is_local_proxy_listening() {
                        return false;
                    }
                    let matches_node = storage::load_all()
                        .into_iter()
                        .any(|p| vortex_core::net::parse_host_port(&p.server).0 == ip_check);
                    if matches_node {
                        return false;
                    }
                    vortex_core::leak::save_baseline_ip(&ip_check);
                    true
                })
                .await
                .unwrap_or(false);
                if saved {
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
        let mut last_log_offset: u64 =
            std::fs::metadata(tunnel::run_path("core.log")).map_or(0, |m| m.len());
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
                    let _ = bg_tx.send(DaemonEvent::StatusChanged(Box::new(st.public_status())));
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
                    std::fs::metadata(tunnel::run_path("core.log")).map_or(0, |m| m.len())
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
                            || if mode_now.is_proxy() {
                                false
                            } else {
                                tokio::task::spawn_blocking(ping::probe)
                                    .await
                                    .ok()
                                    .flatten()
                                    .is_some()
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
                                let cooldown_passed = st.last_failover_ts.is_none_or(|t| {
                                    now.duration_since(t) > Duration::from_secs(15)
                                });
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
                                    let all_profiles =
                                        tokio::task::spawn_blocking(storage::load_all)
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
                                        let t_clone = target.clone();
                                        let ok = tokio::task::spawn_blocking(move || {
                                            tunnel::connect(&t_clone).is_ok()
                                        })
                                        .await
                                        .unwrap_or(false);

                                        if ok {
                                            let _ = bg_tx.send(DaemonEvent::FailoverTriggered {
                                                from_id: active_id.clone(),
                                                to_id: target.id.clone(),
                                                reason,
                                            });
                                            let status = refresh_state(&bg_state, true).await;
                                            {
                                                let mut st = bg_state.lock().await;
                                                st.consecutive_probe_failures = 0;
                                            }
                                            let _ = bg_tx
                                                .send(DaemonEvent::StatusChanged(Box::new(status)));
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
        use tokio::signal::unix::{SignalKind, signal};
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
            if !shield::is_enabled_preference() {
                let _ = shield::cleanup_stale_rules();
            }
        })
        .await;
    }
    let _ = std::fs::remove_file(&sock_path);
    info!("Vortex daemon stopped cleanly.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::authorize_peer_ids;
    use crate::server::sd_notify_to;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixDatagram;
    use vortex_core::ipc::{IpcClient, IpcRequest, IpcResponse, PROTOCOL_VERSION};
    use vortex_core::model::Kind;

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
