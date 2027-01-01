use crate::model::{CoreEngine, Profile, ProfilePayloadKind, format_host_port, parse_host_port};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

pub const DEFAULT_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
pub const FALLBACK_PROBE_URL: &str = "https://cp.cloudflare.com/generate_204";
pub const MAX_ROLLING_SAMPLES: usize = 20;

static BATCH_PROBE_SEQ: AtomicU64 = AtomicU64::new(1);
static LB_CURSOR: AtomicUsize = AtomicUsize::new(0);

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SelectionMode {
    #[default]
    Manual,
    AutoBest,
    FallbackGroup,
    LoadBalanceGroup,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ScoringWeights {
    pub latency_weight: f64,
    pub jitter_weight: f64,
    pub loss_weight: f64,
}

impl Default for ScoringWeights {
    fn default() -> Self {
        Self {
            latency_weight: 0.45,
            jitter_weight: 0.25,
            loss_weight: 0.30,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct NodeMetrics {
    pub rtt_history: VecDeque<Option<u32>>,
    pub last_probe_ts: Option<u64>,
    pub last_tcp_ms: Option<u32>,
    pub last_tls_ms: Option<u32>,
    pub last_real_delay_ms: Option<u32>,
}

impl NodeMetrics {
    pub fn new() -> Self {
        Self {
            rtt_history: VecDeque::with_capacity(MAX_ROLLING_SAMPLES),
            last_probe_ts: None,
            last_tcp_ms: None,
            last_tls_ms: None,
            last_real_delay_ms: None,
        }
    }

    pub fn record_sample(&mut self, rtt: Option<u32>) {
        if self.rtt_history.len() >= MAX_ROLLING_SAMPLES {
            self.rtt_history.pop_front();
        }
        self.rtt_history.push_back(rtt);
        self.last_probe_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs());
    }

    /// Calculates median RTT from successful samples (overflow-safe).
    pub fn median_rtt(&self) -> Option<u32> {
        let mut valid: Vec<u32> = self.rtt_history.iter().filter_map(|&x| x).collect();
        if valid.is_empty() {
            return None;
        }
        valid.sort_unstable();
        let mid = valid.len() / 2;
        if valid.len().is_multiple_of(2) {
            let sum = u64::from(valid[mid - 1]) + u64::from(valid[mid]);
            Some((sum / 2) as u32)
        } else {
            Some(valid[mid])
        }
    }

    /// Calculates standard deviation jitter (in milliseconds) from successful samples.
    pub fn jitter_stddev(&self) -> f64 {
        let valid: Vec<f64> = self
            .rtt_history
            .iter()
            .filter_map(|&x| x.map(f64::from))
            .collect();
        if valid.len() < 2 {
            return 0.0;
        }
        let mean = valid.iter().sum::<f64>() / valid.len() as f64;
        let variance =
            valid.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / (valid.len() - 1) as f64;
        variance.sqrt()
    }

    /// Calculates packet loss rate (`0.0` = 0%, `1.0` = 100%).
    pub fn packet_loss_rate(&self) -> f64 {
        if self.rtt_history.is_empty() {
            return 0.0;
        }
        let lost = self.rtt_history.iter().filter(|x| x.is_none()).count();
        lost as f64 / self.rtt_history.len() as f64
    }

    /// Computes overall node quality score (lower is better; heavy penalty for loss).
    pub fn score(&self, weights: &ScoringWeights) -> f64 {
        let rtt = f64::from(self.median_rtt().unwrap_or(3000));
        let jitter = self.jitter_stddev();
        let loss = self.packet_loss_rate();

        let base = (rtt * weights.latency_weight) + (jitter * weights.jitter_weight);
        let loss_penalty = (loss * 10_000.0) * weights.loss_weight;
        base + loss_penalty
    }
}

pub use crate::net::is_safe_host_or_sni;

/// Measures TCP handshake latency to the server endpoint with a timeout (IPv6-safe).
pub async fn probe_tcp_connect(server: &str, default_port: u16, timeout: Duration) -> Option<u32> {
    let (host, port_opt) = parse_host_port(server);
    if host.is_empty() {
        return None;
    }
    let port = port_opt.unwrap_or(default_port);
    let target = format_host_port(&host, port);

    let Ok(addrs) = tokio::net::lookup_host(&target).await else {
        return None;
    };

    for addr in addrs {
        let start = Instant::now();
        if let Ok(Ok(_)) = tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
            let elapsed = start.elapsed().as_millis() as u32;
            return Some(elapsed.max(1));
        }
    }
    None
}

/// Probes real HTTP delay through the specified proxy or directly through the active tunnel.
pub async fn probe_real_delay(
    proxy_addr: Option<&str>,
    target_url: &str,
    timeout: Duration,
) -> Option<u32> {
    let parsed = url::Url::parse(target_url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let url_owned = parsed.to_string();
    let proxy_owned = proxy_addr.map(str::to_string);
    let max_t = timeout.max(Duration::from_secs(2));

    let output = tokio::task::spawn_blocking(move || {
        let mut req = crate::http::HttpRequest::get(&url_owned);
        req.timeout = max_t;
        req.proxy = proxy_owned.as_deref();
        req.discard_body = true;
        req.write_out = Some("%{time_total}");
        req.send()
    })
    .await
    .ok()?
    .ok()?;
    if output.status.success() {
        let s = String::from_utf8_lossy(&output.stdout);
        let secs: f64 = s.trim().parse().ok()?;
        Some((secs * 1000.0).max(1.0) as u32)
    } else {
        None
    }
}

/// Measures TLS handshake latency using `openssl s_client` with timeout (IPv6-safe & argument-validated).
pub async fn probe_tls_handshake(
    server: &str,
    default_port: u16,
    sni: Option<&str>,
    timeout: Duration,
) -> Option<u32> {
    let (host, port_opt) = parse_host_port(server);
    if !is_safe_host_or_sni(&host) {
        return None;
    }
    let port = port_opt.unwrap_or(default_port);
    let servername = sni
        .map(str::trim)
        .filter(|s| is_safe_host_or_sni(s))
        .unwrap_or(&host)
        .to_string();
    let target = format_host_port(&host, port);
    let timeout_secs = timeout.as_secs().max(2);

    let output = tokio::task::spawn_blocking(move || {
        let start = Instant::now();
        match crate::http::run_openssl_probe(&target, &servername, timeout_secs, false) {
            Ok(out) if out.status.success() => Some(start.elapsed().as_millis() as u32),
            _ => None,
        }
    })
    .await
    .ok()??;

    Some(output.max(1))
}

pub struct MultiLayerProber {
    semaphore: Arc<Semaphore>,
    timeout: Duration,
    proxy_addr: Option<String>,
}

impl MultiLayerProber {
    pub fn new(concurrency: usize, timeout: Duration, proxy_addr: Option<String>) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(concurrency.max(1))),
            timeout,
            proxy_addr,
        }
    }

    pub async fn probe_profile(&self, p: &Profile) -> (Option<u32>, Option<u32>, Option<u32>) {
        let _permit = self.semaphore.acquire().await.ok();
        let default_port = p.port.unwrap_or(443);

        // 1 & 2. TCP + TLS probes (skipped for QUIC/UDP-native protocols like Hysteria2 / TUIC)
        let (tcp_ms, tls_ms) = if p.kind.is_udp_native() {
            (None, None)
        } else {
            let tcp = probe_tcp_connect(&p.server, default_port, self.timeout).await;
            let is_tls = p.security != crate::model::Security::None;
            let tls = if is_tls && tcp.is_some() {
                probe_tls_handshake(&p.server, default_port, p.sni.as_deref(), self.timeout).await
            } else {
                None
            };
            (tcp, tls)
        };

        // 3. Real end-to-end HTTP delay probe through this specific profile's core
        let real_delay_ms = if (p.effective_engine() == CoreEngine::Xray || p.needs_xray_core())
            && crate::xray::resolve_xray_binary().is_ok()
        {
            let p_clone = p.clone();
            let to = self.timeout;
            tokio::task::spawn_blocking(move || {
                crate::xray::XrayBackend::new()
                    .probe_real_delay(&p_clone, to)
                    .ok()
            })
            .await
            .ok()
            .flatten()
        } else if p.payload_kind == ProfilePayloadKind::CustomConfig
            && crate::privilege::resolve_singbox_binary().is_some()
        {
            probe_singbox_custom_delay(p, self.timeout).await
        } else if crate::privilege::resolve_singbox_binary().is_some() {
            let p_clone = p.clone();
            let to = self.timeout;
            let map = probe_singbox_batch(&[&p_clone], to).await;
            map.get(&p.id).copied().flatten()
        } else if let Some(ref proxy) = self.proxy_addr {
            probe_real_delay(Some(proxy), DEFAULT_PROBE_URL, self.timeout).await
        } else {
            None
        };

        (tcp_ms, tls_ms, real_delay_ms)
    }
}

struct BatchSingBoxGuard {
    pid: Option<u32>,
    tmp_dir: PathBuf,
}

impl Drop for BatchSingBoxGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            crate::tunnel::kill_pid(pid);
        }
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}

/// Probes real HTTPS/204 delay for a lossless `CustomConfig` `sing-box` profile using
/// ephemeral mixed and Clash API ports so it never collides with an active `1080`/`9090` session.
pub async fn probe_singbox_custom_delay(profile: &Profile, timeout: Duration) -> Option<u32> {
    let singbox_bin = crate::privilege::resolve_singbox_binary()?;
    let cfg_val: serde_json::Value = serde_json::from_str(profile.data.trim()).ok()?;
    let (l1, l2) = (
        std::net::TcpListener::bind("127.0.0.1:0").ok()?,
        std::net::TcpListener::bind("127.0.0.1:0").ok()?,
    );
    let mixed_port = l1.local_addr().ok()?.port();
    let clash_port = l2.local_addr().ok()?.port();
    drop((l1, l2));

    let seq = BATCH_PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_dir =
        std::env::temp_dir().join(format!("vortex_sb_cprobe_{}_{seq}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).ok()?;
    let _ = std::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o700));
    let mut guard = BatchSingBoxGuard {
        pid: None,
        tmp_dir: tmp_dir.clone(),
    };

    let secret = crate::crypto::generate_secure_token()
        .map_or_else(|_| format!("vortex-cprobe-{seq}"), |z| z.to_string());
    let log_path = tmp_dir.join("probe.log");
    let conf_path = tmp_dir.join("probe.json");
    let patched = crate::backends::SingBoxBackend::patch_custom_config_with_ports(
        cfg_val, &log_path, true, mixed_port, clash_port, &secret,
    )
    .ok()?;
    crate::crypto::atomic_write_mode(
        &conf_path,
        serde_json::to_string(&patched).ok()?.as_bytes(),
        0o600,
    )
    .ok()?;

    let child = std::process::Command::new(&singbox_bin)
        .args(["run", "-c"])
        .arg(&conf_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let pid = child.id();
    guard.pid = Some(pid);

    let addr = SocketAddr::from(([127, 0, 0, 1], mixed_port));
    let mut ready = false;
    for _ in 0..30 {
        if !crate::tunnel::proc_alive(pid) {
            crate::tunnel::reap_pid(pid);
            break;
        }
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !ready {
        return None;
    }

    let proxy = format!("socks5h://127.0.0.1:{mixed_port}");
    if let Some(ms) = probe_real_delay(Some(&proxy), DEFAULT_PROBE_URL, timeout).await {
        return Some(ms);
    }
    probe_real_delay(Some(&proxy), FALLBACK_PROBE_URL, timeout).await
}

/// Probes real HTTP delay for up to N sing-box profiles concurrently through a single ephemeral
/// `sing-box` instance exposing authenticated Clash API `/proxies/<tag>/delay`.
pub async fn probe_singbox_batch(
    profiles: &[&Profile],
    timeout: Duration,
) -> HashMap<String, Option<u32>> {
    let mut results: HashMap<String, Option<u32>> = HashMap::new();
    let Some(singbox_bin) = crate::privilege::resolve_singbox_binary() else {
        return results;
    };

    let mut outbounds = Vec::new();
    let mut tag_to_id: Vec<(String, String)> = Vec::new();
    for (idx, p) in profiles.iter().enumerate() {
        if p.needs_xray_core() || p.payload_kind == ProfilePayloadKind::CustomConfig {
            continue;
        }
        if let Ok((_, mut ob, _, _)) = crate::parser::singbox_outbound_from_str(&p.data) {
            let tag = format!("p{idx}");
            ob["tag"] = serde_json::json!(&tag);
            outbounds.push(ob);
            tag_to_id.push((tag, p.id.clone()));
        }
    }
    if outbounds.is_empty() {
        return results;
    }

    let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") else {
        return results;
    };
    let clash_port = listener.local_addr().map_or(19091, |a| a.port());
    drop(listener);

    let seq = BATCH_PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_dir =
        std::env::temp_dir().join(format!("vortex_sb_batch_{}_{}", std::process::id(), seq));
    if std::fs::create_dir_all(&tmp_dir).is_err() {
        return results;
    }
    let _ = std::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o700));

    let mut guard = BatchSingBoxGuard {
        pid: None,
        tmp_dir: tmp_dir.clone(),
    };

    let secret = crate::crypto::generate_secure_token()
        .map_or_else(|_| format!("vortex-probe-{seq}"), |z| z.to_string());
    let conf_path = tmp_dir.join("probe.json");
    let cfg = crate::backends::SingBoxBackend::build_probe_config(outbounds, clash_port, &secret);
    if crate::crypto::atomic_write_mode(
        &conf_path,
        serde_json::to_string(&cfg).unwrap_or_default().as_bytes(),
        0o600,
    )
    .is_err()
    {
        return results;
    }

    let Ok(child) = std::process::Command::new(&singbox_bin)
        .args(["run", "-c"])
        .arg(&conf_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return results;
    };
    let pid = child.id();
    guard.pid = Some(pid);

    let addr = SocketAddr::from(([127, 0, 0, 1], clash_port));
    let mut ready = false;
    for _ in 0..30 {
        if !crate::tunnel::proc_alive(pid) {
            crate::tunnel::reap_pid(pid);
            break;
        }
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    if ready {
        let timeout_ms = (timeout.as_millis() as u64).clamp(1500, 10_000);
        let sem = Arc::new(Semaphore::new(12));
        let secret_arc = Arc::new(secret);
        let mut handles = Vec::new();
        for (tag, id) in tag_to_id {
            let permit = sem.clone().acquire_owned().await.ok();
            let secret_cl = secret_arc.clone();
            handles.push(tokio::spawn(async move {
                let _p = permit;
                let path = format!(
                    "/proxies/{tag}/delay?timeout={timeout_ms}&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"
                );
                let delay = tokio::task::spawn_blocking(move || {
                    let (status, body) = crate::tunnel::clash_http_request_on(
                        clash_port,
                        Some(&secret_cl),
                        "GET",
                        &path,
                        timeout_ms + 800,
                    )?;
                    if !(200..300).contains(&status) {
                        return None;
                    }
                    let val: serde_json::Value = serde_json::from_slice(&body).ok()?;
                    val["delay"].as_u64().map(|d| d as u32)
                })
                .await
                .ok()
                .flatten();
                (id, delay)
            }));
        }
        for h in handles {
            if let Ok((id, delay)) = h.await {
                results.insert(id, delay);
            }
        }
    }

    drop(guard);
    results
}

pub fn default_metrics_path() -> PathBuf {
    crate::crypto::user_data_dir().join("metrics.json")
}

pub fn load_metrics_map() -> HashMap<String, NodeMetrics> {
    let p = default_metrics_path();
    let Ok(raw) = std::fs::read_to_string(&p) else {
        return HashMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_metrics_map(map: &HashMap<String, NodeMetrics>) -> crate::error::Result<()> {
    let p = default_metrics_path();
    let json = serde_json::to_string_pretty(map)?;
    crate::crypto::atomic_write_mode(&p, json.as_bytes(), 0o600)?;
    crate::crypto::fix_file_ownership(&p);
    Ok(())
}

/// Chooses the optimal node from a candidate list according to selection mode.
pub fn select_best_node<'a>(
    profiles: &'a [Profile],
    metrics_map: &HashMap<String, NodeMetrics>,
    mode: SelectionMode,
    weights: &ScoringWeights,
) -> Option<&'a Profile> {
    if profiles.is_empty() {
        return None;
    }

    match mode {
        SelectionMode::Manual => profiles.first(),
        SelectionMode::FallbackGroup => profiles
            .iter()
            .find(|p| {
                if let Some(m) = metrics_map.get(&p.id) {
                    m.packet_loss_rate() < 0.50 && m.median_rtt().is_some()
                } else {
                    true
                }
            })
            .or_else(|| profiles.first()),
        SelectionMode::AutoBest => {
            let mut scored: Vec<(&Profile, f64)> = profiles
                .iter()
                .map(|p| {
                    let sc = metrics_map.get(&p.id).map_or(999.0, |m| m.score(weights));
                    (p, sc)
                })
                .collect();
            scored.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
            scored.first().map(|(p, _)| *p)
        }
        SelectionMode::LoadBalanceGroup => {
            // Round-robin across the healthy top pool (nodes with < 50% packet loss)
            let mut healthy: Vec<(&Profile, f64)> = profiles
                .iter()
                .filter_map(|p| {
                    if let Some(m) = metrics_map.get(&p.id) {
                        if m.packet_loss_rate() < 0.50 {
                            Some((p, m.score(weights)))
                        } else {
                            None
                        }
                    } else {
                        Some((p, 999.0))
                    }
                })
                .collect();
            if healthy.is_empty() {
                return profiles.first();
            }
            healthy.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
            let pool_size = healthy.len().min(3);
            let idx = LB_CURSOR.fetch_add(1, Ordering::Relaxed) % pool_size;
            Some(healthy[idx].0)
        }
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Computes backoff duration with exponential factor and jitter (overflow-safe).
pub fn exponential_backoff_with_jitter(attempt: u32, base_ms: u64, max_ms: u64) -> Duration {
    let factor = 2u64.saturating_pow(attempt.min(6));
    let raw = base_ms.saturating_mul(factor).min(max_ms);
    let jitter = now_secs() % 250;
    Duration::from_millis(raw.saturating_add(jitter))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Kind;

    #[test]
    fn test_node_metrics_median_and_jitter() {
        let mut m = NodeMetrics::new();
        m.record_sample(Some(50));
        m.record_sample(Some(60));
        m.record_sample(Some(40));
        m.record_sample(Some(50));
        m.record_sample(Some(55));

        assert_eq!(m.median_rtt(), Some(50));
        assert!(m.jitter_stddev() > 0.0);
        assert_eq!(m.packet_loss_rate(), 0.0);

        m.record_sample(None);
        assert!(m.packet_loss_rate() > 0.0);
    }

    #[test]
    fn test_median_rtt_no_overflow() {
        let mut m = NodeMetrics::new();
        m.record_sample(Some(u32::MAX - 10));
        m.record_sample(Some(u32::MAX - 2));
        assert_eq!(m.median_rtt(), Some(u32::MAX - 6));
    }

    #[test]
    fn test_scoring_prefers_lower_latency_and_loss() {
        let weights = ScoringWeights::default();

        let mut m_good = NodeMetrics::new();
        m_good.record_sample(Some(30));
        m_good.record_sample(Some(35));
        m_good.record_sample(Some(32));

        let mut m_lossy = NodeMetrics::new();
        m_lossy.record_sample(Some(30));
        m_lossy.record_sample(None);
        m_lossy.record_sample(None);

        assert!(m_good.score(&weights) < m_lossy.score(&weights));
    }

    #[test]
    fn test_select_best_node_auto_and_load_balance() {
        let p1 = Profile::new("n1", "Node 1", Kind::Vless, "1.1.1.1:443", "");
        let p2 = Profile::new("n2", "Node 2", Kind::Vless, "2.2.2.2:443", "");
        let profiles = vec![p1, p2];

        let mut map = HashMap::new();
        let mut m1 = NodeMetrics::new();
        m1.record_sample(Some(120));
        map.insert("n1".into(), m1);

        let mut m2 = NodeMetrics::new();
        m2.record_sample(Some(45));
        map.insert("n2".into(), m2);

        let best = select_best_node(
            &profiles,
            &map,
            SelectionMode::AutoBest,
            &ScoringWeights::default(),
        );
        assert_eq!(best.unwrap().id, "n2");

        // LoadBalanceGroup rotates across healthy candidates
        let first = select_best_node(
            &profiles,
            &map,
            SelectionMode::LoadBalanceGroup,
            &ScoringWeights::default(),
        )
        .unwrap()
        .id
        .clone();
        let second = select_best_node(
            &profiles,
            &map,
            SelectionMode::LoadBalanceGroup,
            &ScoringWeights::default(),
        )
        .unwrap()
        .id
        .clone();
        assert_ne!(first, second);
    }

    #[test]
    fn test_exponential_backoff_saturating() {
        let d0 = exponential_backoff_with_jitter(0, 1000, 10000);
        let d3 = exponential_backoff_with_jitter(3, 1000, 10000);
        assert!(d3 > d0);
        let _ = exponential_backoff_with_jitter(10, u64::MAX, u64::MAX);
    }
}
