use anyhow::bail;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, broadcast};
use tracing::warn;
use vortex_core::ipc::{
    CoreTarget, DaemonEvent, HistoryFormat, IpcRequest, IpcResponse, PROTOCOL_VERSION,
};
use vortex_core::model::{CoreEngine, ProbeResult, Profile, ProfilePayloadKind, Security};
use vortex_core::probe::{self};
use vortex_core::{benchmark, shield, storage, tunnel};

use crate::{
    OpLock, SharedState, load_selection_mode, refresh_state, refresh_versions_async,
    save_history_async, save_metrics_async, save_selection_mode,
};

pub(crate) async fn reload_routing_and_reconnect(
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
            let p = storage::load_by_id(&pid)?;
            tunnel::connect(&p)
        })
        .await;
        if let Err(e) = res {
            warn!("Routing reload reconnect failed: {e}");
            return Err(e);
        }
        let status = refresh_state(state, true).await;
        let _ = tx.send(DaemonEvent::StatusChanged(Box::new(status)));
    }
    Ok(())
}

pub(crate) async fn execute_connect(
    state: &SharedState,
    op_lock: &OpLock,
    profile_id: String,
) -> IpcResponse {
    let _op_guard = op_lock.lock().await;
    let res = run_blocking(move || {
        let p = storage::load_by_id(&profile_id)?;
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
            let _ = tx.send(DaemonEvent::StatusChanged(Box::new(status.clone())));
            IpcResponse::Status(Box::new(status))
        }
        Err(e) => {
            warn!("Connection failed: {e}");
            IpcResponse::Error(format!("Connection failed: {e}"))
        }
    }
}

pub(crate) async fn run_blocking<T: Send + 'static, E: std::fmt::Display + Send + 'static>(
    f: impl FnOnce() -> std::result::Result<T, E> + Send + 'static,
) -> std::result::Result<T, String> {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(e.to_string()),
        Err(e) => Err(format!("worker task panicked: {e}")),
    }
}

pub(crate) async fn process_request(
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
            Some(IpcResponse::Status(Box::new(status)))
        }
        IpcRequest::GetProfiles => {
            let profiles = tokio::task::spawn_blocking(|| {
                storage::load_all()
                    .into_iter()
                    .map(|p| p.redacted())
                    .collect()
            })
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
                Ok(()) => {
                    save_history_async(state).await;
                    let status = refresh_state(state, true).await;
                    let tx = {
                        let mut st = state.lock().await;
                        st.consecutive_probe_failures = 0;
                        st.failover_attempt = 0;
                        st.subscribers.clone()
                    };
                    let _ = tx.send(DaemonEvent::StatusChanged(Box::new(status.clone())));
                    Some(IpcResponse::Status(Box::new(status)))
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
                    Ok::<(), vortex_core::VortexError>(())
                } else {
                    shield::disarm()?;
                    shield::set_enabled_preference(false);
                    Ok(())
                }
            })
            .await;

            match res {
                Ok(()) => {
                    let status = refresh_state(state, true).await;
                    let tx = { state.lock().await.subscribers.clone() };
                    let _ = tx.send(DaemonEvent::ShieldChanged {
                        armed: status.shield_armed,
                    });
                    Some(IpcResponse::Status(Box::new(status)))
                }
                Err(e) => Some(IpcResponse::Error(format!("Shield toggle failed: {e}"))),
            }
        }
        // Pure string import ONLY — daemon must never read arbitrary client-supplied local file paths!
        IpcRequest::AddProfile { raw } => {
            match run_blocking(move || storage::import_str(&raw)).await {
                Ok(count) => Some(IpcResponse::ProfileAdded { count }),
                Err(e) => Some(IpcResponse::Error(format!("Import failed: {e}"))),
            }
        }
        IpcRequest::AddCustomProfile { name, engine, raw } => {
            match run_blocking(move || {
                let (prof, _) =
                    vortex_core::custom::parse_and_validate_custom(&raw, name.as_deref(), engine)?;
                let saved = storage::import_custom_profile(prof)?;
                Ok::<_, vortex_core::VortexError>(saved.redacted())
            })
            .await
            {
                Ok(saved) => Some(IpcResponse::ProfileUpdated(Box::new(saved))),
                Err(e) => Some(IpcResponse::Error(format!("Custom config error: {e}"))),
            }
        }
        IpcRequest::UpdateProfile {
            id,
            name,
            engine,
            raw,
        } => {
            let active_id = {
                let st = state.lock().await;
                st.status.active_profile.as_ref().map(|p| p.id.clone())
            };
            let id_for_save = id.clone();
            match run_blocking(move || {
                let saved =
                    storage::update_profile_payload(&id_for_save, name.as_deref(), engine, &raw)?;
                Ok::<_, vortex_core::VortexError>(saved.redacted())
            })
            .await
            {
                Ok(saved) => {
                    if active_id.as_deref() == Some(id.as_str()) {
                        let _ = execute_connect(state, op_lock, id).await;
                    }
                    Some(IpcResponse::ProfileUpdated(Box::new(saved)))
                }
                Err(e) => Some(IpcResponse::Error(format!("Update profile failed: {e}"))),
            }
        }
        IpcRequest::RemoveProfile { id } => {
            match run_blocking(move || storage::remove(&id)).await {
                Ok(()) => Some(IpcResponse::Ok),
                Err(e) => Some(IpcResponse::Error(format!("Remove failed: {e}"))),
            }
        }
        IpcRequest::RenameProfile { id, new_name } => {
            match run_blocking(move || storage::rename(&id, &new_name)).await {
                Ok(()) => Some(IpcResponse::Ok),
                Err(e) => Some(IpcResponse::Error(format!("Rename failed: {e}"))),
            }
        }
        IpcRequest::GetSubs => {
            let subs = tokio::task::spawn_blocking(storage::load_subs)
                .await
                .unwrap_or_default();
            Some(IpcResponse::Subs(subs))
        }
        IpcRequest::AddSub { url, name } => {
            match run_blocking(move || storage::add_sub(&url, name.as_deref())).await {
                Ok((sub, count)) => Some(IpcResponse::SubAdded { sub, count }),
                Err(e) => Some(IpcResponse::Error(format!("Subscription add failed: {e}"))),
            }
        }
        IpcRequest::RemoveSub { id, cleanup } => {
            match run_blocking(move || storage::remove_sub(&id, cleanup)).await {
                Ok(removed_profiles) => Some(IpcResponse::SubRemoved { removed_profiles }),
                Err(e) => Some(IpcResponse::Error(format!(
                    "Subscription remove failed: {e}"
                ))),
            }
        }
        IpcRequest::UpdateSubscriptions { target } => {
            let res = run_blocking(move || {
                if let Some(t) = target.filter(|s| s != "all") {
                    let (_, count) = storage::update_sub(&t)?;
                    Ok::<_, vortex_core::VortexError>((count, Vec::new()))
                } else {
                    let results = storage::update_all_subs()?;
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
            let profiles = tokio::task::spawn_blocking(storage::load_all)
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
            let has_singbox = vortex_core::privilege::resolve_singbox_binary().is_some();
            let sb_delays = if sb_refs.is_empty() || !has_singbox {
                HashMap::new()
            } else {
                probe::probe_singbox_batch(&sb_refs, Duration::from_millis(2500)).await
            };
            let sb_probed_ids: std::collections::HashSet<String> = if has_singbox {
                sb_refs.iter().map(|p| p.id.clone()).collect()
            } else {
                std::collections::HashSet::new()
            };

            // Strictly bound concurrency across all node probes
            let probe_sem = Arc::new(Semaphore::new(16));
            let mut join_set = tokio::task::JoinSet::new();
            for p in to_probe {
                let sem = Arc::clone(&probe_sem);
                let cached_sb_delay = sb_delays.get(&p.id).copied().flatten();
                let was_sb_batch = sb_probed_ids.contains(&p.id);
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

                    let (real_delay, real_attempted) = if was_sb_batch {
                        (cached_sb_delay, true)
                    } else if (p.effective_engine() == CoreEngine::Xray || p.needs_xray_core())
                        && vortex_core::xray::resolve_xray_binary().is_ok()
                    {
                        let p_clone = p.clone();
                        let d = tokio::task::spawn_blocking(move || {
                            vortex_core::xray::XrayBackend::new()
                                .probe_real_delay(&p_clone, Duration::from_millis(2500))
                                .ok()
                        })
                        .await
                        .ok()
                        .flatten();
                        (d, true)
                    } else if p.payload_kind == ProfilePayloadKind::CustomConfig && has_singbox {
                        let d = probe::probe_singbox_custom_delay(&p, Duration::from_millis(2500))
                            .await;
                        (d, true)
                    } else {
                        (None, false)
                    };

                    // Never let a DPI-spoofed TCP SYN / camouflage TLS handshake mask a dead tunnel!
                    let latency = if real_attempted {
                        real_delay
                    } else {
                        tls_ms.or(tcp_ms)
                    };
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
                let p = storage::load_by_id(&profile_id).or_else(|_| {
                    storage::load_all()
                        .into_iter()
                        .find(|x| x.name == profile_id)
                        .ok_or_else(|| {
                            vortex_core::VortexError::NotFound("Profile not found".into())
                        })
                })?;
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
            Ok(()) => Some(IpcResponse::Ok),
            Err(e) => Some(IpcResponse::Error(format!("Kill flow failed: {e}"))),
        },
        IpcRequest::GetHistory => {
            let st = state.lock().await;
            Some(IpcResponse::History(Box::new(st.history.clone())))
        }
        IpcRequest::ExportHistory { format, since_secs } => {
            let st = state.lock().await;
            let out = match format {
                HistoryFormat::Csv => st.history.export_csv(since_secs),
                HistoryFormat::Json => st.history.export_json(since_secs),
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
            Some(IpcResponse::RulesConfig(Box::new(cfg)))
        }
        IpcRequest::SetRulesConfig(cfg) => {
            let cfg_clone = cfg.clone();
            match run_blocking(move || cfg_clone.save()).await {
                Ok(()) => {
                    let tx = { state.lock().await.subscribers.clone() };
                    let _ = tx.send(DaemonEvent::RoutingReloaded);
                    Some(IpcResponse::RulesConfig(Box::new(cfg)))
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
                Ok(()) => Some(IpcResponse::Ok),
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
            let _ = tx.send(DaemonEvent::StatusChanged(Box::new(status)));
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
                        let profile = storage::load_by_id(&sess.id).map_err(|_| {
                            anyhow::anyhow!(
                                "Active profile '{}' not found for mode switch",
                                sess.id
                            )
                        })?;
                        if let Err(e) = tunnel::connect(&profile) {
                            let pref_err = vortex_core::storage::set_mode_preference(prev_mode)
                                .err()
                                .map(|err| format!(" (mode rollback failed: {err})"))
                                .unwrap_or_default();
                            let conn_err = tunnel::connect(&profile)
                                .err()
                                .map(|err| format!(" (session restore failed: {err})"))
                                .unwrap_or_default();
                            bail!(
                                "Failed to switch active session to {}: {e}{pref_err}{conn_err}",
                                mode.as_str()
                            );
                        }
                    }
                }
                Ok(())
            })
            .await;

            let status = refresh_state(state, true).await;
            let tx = { state.lock().await.subscribers.clone() };
            let _ = tx.send(DaemonEvent::StatusChanged(Box::new(status)));

            match res {
                Ok(()) => Some(IpcResponse::Mode(mode)),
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
            let _ = tx.send(DaemonEvent::StatusChanged(Box::new(status.clone())));
            Some(IpcResponse::Status(Box::new(status)))
        }
        IpcRequest::CoreVersion => {
            let resp = tokio::task::spawn_blocking(|| {
                let sb_path = vortex_core::privilege::resolve_singbox_binary();
                let sb_ver = sb_path
                    .as_ref()
                    .and_then(|p| vortex_core::privilege::get_singbox_version(p))
                    .or_else(vortex_core::core_mgr::resolve_installed_singbox_version);
                let sb_managed = sb_path.as_ref().is_some_and(|p| {
                    p.starts_with(vortex_core::core_mgr::singbox_data_dir())
                        || p == &vortex_core::privilege::managed_singbox_path()
                });

                let xr_path = vortex_core::xray::resolve_xray_binary().ok();
                let xr_ver = xr_path
                    .as_ref()
                    .and_then(|p| vortex_core::xray::get_binary_version(p))
                    .or_else(vortex_core::xray::resolve_installed_version);
                let xr_managed = xr_path
                    .as_ref()
                    .is_some_and(|p| p.starts_with(vortex_core::xray::xray_data_dir()));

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
            let res = run_blocking(move || match target {
                CoreTarget::Xray => {
                    let v = vortex_core::xray::install_xray(None)?;
                    let _ = vortex_core::xray::refresh_geo_databases();
                    Ok::<_, vortex_core::VortexError>((format!("xray {v} ready"), Some(v)))
                }
                CoreTarget::SingBox => {
                    let v = vortex_core::core_mgr::install_singbox(None)?;
                    let _ = vortex_core::core_mgr::refresh_rulesets();
                    Ok((format!("sing-box {v} ready"), Some(v)))
                }
                CoreTarget::All => {
                    let sb = vortex_core::core_mgr::install_singbox(None)?;
                    let _ = vortex_core::core_mgr::refresh_rulesets();
                    let xr = vortex_core::xray::install_xray(None)?;
                    let _ = vortex_core::xray::refresh_geo_databases();
                    Ok((
                        format!("Updated sing-box {sb} and xray {xr}"),
                        Some(format!("{sb} / {xr}")),
                    ))
                }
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
            let res = run_blocking(move || match target {
                CoreTarget::Xray => {
                    let v = vortex_core::xray::rollback_xray()?;
                    Ok((format!("Rolled back xray to {v}"), Some(v)))
                }
                CoreTarget::SingBox => {
                    let v = vortex_core::core_mgr::rollback_singbox()?;
                    Ok((format!("Rolled back sing-box to {v}"), Some(v)))
                }
                CoreTarget::All => Err(vortex_core::VortexError::Config(
                    "rollback requires a specific core target (sing-box or xray)".into(),
                )),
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
