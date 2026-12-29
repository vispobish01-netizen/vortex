use crate::error::{Result, ResultExt, VortexError};
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

use super::config::{
    DEFAULT_XRAY_PROXY_PORT, DEFAULT_XRAY_TUN_IFACE, generate_xray_bridge_config,
    generate_xray_config, validate_xray_config_file,
};
use super::install::resolve_xray_binary;
use crate::backend::Backend;
use crate::model::Profile;
use crate::tunnel::{
    Session, active_run_dir, flush_dns_caches, iface_exists, is_proxy_only_mode, kill_pid, now,
    proc_alive, reap_pid, spawn_detached_with_log, tail_log_from, write_secret_path,
};

static XRAY_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct ProbeGuard {
    pid: Option<u32>,
    temp_dir: PathBuf,
}

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            kill_pid(pid);
        }
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

/// Backend implementation driving Xray-core as a first-class tunnel engine.
pub struct XrayBackend;

impl XrayBackend {
    pub fn new() -> Self {
        Self
    }

    /// Selects an unused random port on 127.0.0.1.
    pub fn pick_random_api_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map_or(54321, |a| a.port())
    }

    /// Selects two distinct ephemeral localhost ports.
    pub fn pick_two_free_ports() -> (u16, u16) {
        let l1 = TcpListener::bind("127.0.0.1:0").ok();
        let l2 = TcpListener::bind("127.0.0.1:0").ok();
        let p1 = l1
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map_or(10808, |a| a.port());
        let p2 = l2
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map_or_else(|| p1.saturating_add(1), |a| a.port());
        (p1, p2)
    }

    /// Starts Xray-core as an unprivileged local SOCKS5 bridge (`127.0.0.1:<port>`)
    /// behind the sing-box Master Router (Throne dual-core architecture).
    pub fn start_bridge(
        &self,
        profile: &Profile,
        runtime_dir: &Path,
        egress_iface: Option<&str>,
    ) -> Result<(u16, Session)> {
        let xray_bin = resolve_xray_binary().err_ctx(
            VortexError::Backend,
            "Cannot start Xray bridge: binary not found",
        )?;
        let (socks_port, api_port) = Self::pick_two_free_ports();

        let can_bind_raw = crate::privilege::check_file_cap_raw(&xray_bin);
        let effective_iface = if can_bind_raw { egress_iface } else { None };

        let conf_path = runtime_dir.join("xray.json");
        let log_path = runtime_dir.join("xray.log");
        let api_port_path = runtime_dir.join("xray_api_port");

        let cfg = generate_xray_bridge_config(
            profile,
            socks_port,
            api_port,
            Some(&log_path),
            effective_iface,
        )?;
        let cfg_str = serde_json::to_string_pretty(&cfg)?;
        write_secret_path(&conf_path, &cfg_str)?;
        write_secret_path(&api_port_path, &api_port.to_string())?;

        if let Err(e) = validate_xray_config_file(&xray_bin, &conf_path).err_ctx(
            VortexError::Backend,
            "Xray rejected bridge configuration on startup",
        ) {
            let _ = fs::remove_file(&conf_path);
            let _ = fs::remove_file(&api_port_path);
            return Err(e);
        }

        let log_file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)?;

        let mut cmd = Command::new(&xray_bin);
        if let Some(asset_dir) = crate::xray::install::geo_assets_dir() {
            cmd.env("XRAY_LOCATION_ASSET", asset_dir);
        }
        cmd.args(["run", "-c"]).arg(&conf_path);

        let pid = spawn_detached_with_log(&mut cmd, log_file)?;

        for _ in 0..80 {
            if !proc_alive(pid) {
                reap_pid(pid);
                let last_err = tail_log_from(&log_path, 3).join(" ");
                let _ = fs::remove_file(&conf_path);
                let _ = fs::remove_file(&api_port_path);
                return Err(VortexError::Backend(format!(
                    "Xray bridge exited unexpectedly (pid {pid}): {last_err}"
                )));
            }
            if std::net::TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], socks_port)),
                Duration::from_millis(50),
            )
            .is_ok()
            {
                let session = Session {
                    id: profile.id.clone(),
                    name: profile.name.clone(),
                    kind: profile.kind,
                    server: profile.server.clone(),
                    iface: format!("127.0.0.1:{socks_port}"),
                    pid: Some(pid),
                    sidecar_pid: None,
                    backend: Some("xray-bridge".to_string()),
                    since: now(),
                    conf: conf_path.to_string_lossy().to_string(),
                };
                return Ok((socks_port, session));
            }
            sleep(Duration::from_millis(50));
        }

        kill_pid(pid);
        let _ = fs::remove_file(&conf_path);
        let _ = fs::remove_file(&api_port_path);
        Err(VortexError::Backend(format!(
            "Timed out waiting for Xray SOCKS5 bridge to bind on 127.0.0.1:{socks_port}"
        )))
    }

    /// Runs a real end-to-end HTTP delay test through a temporary isolated Xray bridge instance.
    pub fn probe_real_delay(&self, profile: &Profile, timeout: Duration) -> Result<u32> {
        let xray_bin = resolve_xray_binary()?;
        let (temp_port, api_port) = Self::pick_two_free_ports();

        let cfg = generate_xray_bridge_config(profile, temp_port, api_port, None, None)?;

        let seq = XRAY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_dir =
            std::env::temp_dir().join(format!("vortex_xray_probe_{}_{}", std::process::id(), seq));
        fs::create_dir_all(&temp_dir)?;
        let _ = fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o700));
        let mut guard = ProbeGuard {
            pid: None,
            temp_dir: temp_dir.clone(),
        };

        let conf_file = temp_dir.join("config.json");
        crate::crypto::atomic_write_mode(
            &conf_file,
            serde_json::to_string(&cfg)?.as_bytes(),
            0o600,
        )?;

        let mut cmd = Command::new(&xray_bin);
        if let Some(asset_dir) = crate::xray::install::geo_assets_dir() {
            cmd.env("XRAY_LOCATION_ASSET", asset_dir);
        }
        let child = cmd
            .args(["run", "-c"])
            .arg(&conf_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .err_ctx(VortexError::Backend, "Failed to spawn probe Xray instance")?;

        let child_pid = child.id();
        guard.pid = Some(child_pid);

        let mut ready = false;
        for _ in 0..30 {
            if !proc_alive(child_pid) {
                reap_pid(child_pid);
                break;
            }
            if std::net::TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], temp_port)),
                Duration::from_millis(50),
            )
            .is_ok()
            {
                ready = true;
                break;
            }
            sleep(Duration::from_millis(50));
        }

        if !ready {
            return Err(VortexError::Backend(
                "Temporary probe Xray instance failed to bind".to_string(),
            ));
        }

        let test_urls = [
            "http://cp.cloudflare.com/generate_204",
            "http://www.google.com/generate_204",
            "http://connectivitycheck.gstatic.com/generate_204",
        ];
        let max_time = timeout.as_secs().max(1).to_string();
        let proxy_url = format!("socks5h://127.0.0.1:{temp_port}");

        for url in test_urls {
            let start = Instant::now();
            let curl_out = Command::new("curl")
                .args(["-fsS", "--max-time", &max_time, "-x", &proxy_url, url])
                .output();

            if let Ok(o) = curl_out
                && o.status.success()
            {
                return Ok(start.elapsed().as_millis() as u32);
            }
        }

        Err(VortexError::Backend(
            "HTTP probe through Xray proxy timed out or failed".to_string(),
        ))
    }
}

impl Default for XrayBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for XrayBackend {
    fn name(&self) -> &'static str {
        "xray"
    }

    fn is_available(&self) -> bool {
        resolve_xray_binary().is_ok()
    }

    fn validate_config(&self, config_content: &str) -> Result<()> {
        let xray_bin = resolve_xray_binary()?;
        let seq = XRAY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_dir =
            std::env::temp_dir().join(format!("vortex_xray_val_{}_{}", std::process::id(), seq));
        fs::create_dir_all(&temp_dir)?;
        let _ = fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o700));
        let _guard = ProbeGuard {
            pid: None,
            temp_dir: temp_dir.clone(),
        };
        let conf_path = temp_dir.join("test.json");
        crate::crypto::atomic_write_mode(&conf_path, config_content.as_bytes(), 0o600)?;

        validate_xray_config_file(&xray_bin, &conf_path)
    }

    fn start(&self, profile: &Profile, runtime_dir: &Path) -> Result<Session> {
        let xray_bin = resolve_xray_binary()
            .err_ctx(VortexError::Backend, "Cannot start Xray: binary not found")?;

        let tun_iface = DEFAULT_XRAY_TUN_IFACE;
        let mixed_port = DEFAULT_XRAY_PROXY_PORT;
        let api_port = Self::pick_random_api_port();

        let is_proxy_only = is_proxy_only_mode(profile);

        let conf_path = runtime_dir.join("xray.json");
        let log_path = runtime_dir.join("xray.log");
        let api_port_path = runtime_dir.join("xray_api_port");

        let cfg = generate_xray_config(
            profile,
            tun_iface,
            mixed_port,
            api_port,
            Some(&log_path),
            is_proxy_only,
        )?;

        let cfg_str = serde_json::to_string_pretty(&cfg)?;
        write_secret_path(&conf_path, &cfg_str)?;
        write_secret_path(&api_port_path, &api_port.to_string())?;

        if let Err(e) = validate_xray_config_file(&xray_bin, &conf_path).err_ctx(
            VortexError::Backend,
            "Xray rejected configuration on startup",
        ) {
            let _ = fs::remove_file(&conf_path);
            let _ = fs::remove_file(&api_port_path);
            return Err(e);
        }

        let log_file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)?;

        let asset_dir = crate::xray::install::geo_assets_dir();
        let mut cmd = if is_proxy_only {
            let mut c = Command::new(&xray_bin);
            if let Some(ref dir) = asset_dir {
                c.env("XRAY_LOCATION_ASSET", dir);
            }
            c
        } else {
            let preflight = crate::privilege::run_preflight_check();
            if !preflight.tun_device_exists {
                let _ = fs::remove_file(&conf_path);
                let _ = fs::remove_file(&api_port_path);
                return Err(VortexError::Backend("Linux TUN device /dev/net/tun is missing (run `sudo modprobe tun` to enable the kernel TUN driver)".to_string()));
            }

            let (has_caps, _) = crate::privilege::check_file_caps(&xray_bin);
            if crate::net::is_root() || has_caps {
                let mut c = Command::new(&xray_bin);
                if let Some(ref dir) = asset_dir {
                    c.env("XRAY_LOCATION_ASSET", dir);
                }
                c
            } else if crate::privilege::check_sudo_passwordless() {
                let mut c = Command::new("sudo");
                c.arg("-n");
                if let Some(ref dir) = asset_dir {
                    c.arg("env");
                    let mut env_arg = std::ffi::OsString::from("XRAY_LOCATION_ASSET=");
                    env_arg.push(dir);
                    c.arg(env_arg);
                }
                c.arg(&xray_bin);
                c
            } else {
                let _ = fs::remove_file(&conf_path);
                let _ = fs::remove_file(&api_port_path);
                return Err(VortexError::Backend("Xray requires CAP_NET_ADMIN or root to configure TUN interface. Run `vortex setup` to grant passwordless capabilities, authenticate via sudo, or switch to proxy mode using `vortex mode proxy`.".to_string()));
            }
        };

        cmd.args(["run", "-c"]).arg(&conf_path);

        let pid = spawn_detached_with_log(&mut cmd, log_file)?;

        for _ in 0..80 {
            if !proc_alive(pid) {
                reap_pid(pid);
                let last_err = tail_log_from(&log_path, 3).join(" ");
                let _ = fs::remove_file(&conf_path);
                let _ = fs::remove_file(&api_port_path);
                return Err(VortexError::Backend(format!(
                    "Xray process exited unexpectedly (pid {pid}): {last_err}"
                )));
            }

            if is_proxy_only {
                if std::net::TcpStream::connect_timeout(
                    &SocketAddr::from(([127, 0, 0, 1], mixed_port)),
                    Duration::from_millis(50),
                )
                .is_ok()
                {
                    let session = Session {
                        id: profile.id.clone(),
                        name: profile.name.clone(),
                        kind: profile.kind,
                        server: profile.server.clone(),
                        iface: format!("127.0.0.1:{mixed_port}"),
                        pid: Some(pid),
                        sidecar_pid: None,
                        backend: Some("xray".to_string()),
                        since: now(),
                        conf: conf_path.to_string_lossy().to_string(),
                    };
                    return Ok(session);
                }
            } else if iface_exists(tun_iface) {
                let session = Session {
                    id: profile.id.clone(),
                    name: profile.name.clone(),
                    kind: profile.kind,
                    server: profile.server.clone(),
                    iface: tun_iface.to_string(),
                    pid: Some(pid),
                    sidecar_pid: None,
                    backend: Some("xray".to_string()),
                    since: now(),
                    conf: conf_path.to_string_lossy().to_string(),
                };
                return Ok(session);
            }
            sleep(Duration::from_millis(50));
        }

        kill_pid(pid);
        let _ = fs::remove_file(&conf_path);
        let _ = fs::remove_file(&api_port_path);
        Err(VortexError::Backend(
            "Timed out waiting for Xray tunnel to initialize".to_string(),
        ))
    }

    fn stop(&self, session: &Session) -> Result<()> {
        if let Some(pid) = session.pid {
            kill_pid(pid);
        }
        if let Some(spid) = session.sidecar_pid {
            kill_pid(spid);
        }

        let _ = fs::remove_file(&session.conf);
        if let Some(sess_dir) = Path::new(&session.conf).parent() {
            let _ = fs::remove_file(sess_dir.join("xray_api_port"));
        }
        let r_dir = active_run_dir();
        let _ = fs::remove_file(r_dir.join("xray_api_port"));

        let iface = &session.iface;
        if !iface.contains(':') && !iface.contains('/') && iface_exists(iface) {
            let _ = Command::new("ip")
                .args(["link", "delete", "dev", iface])
                .output();
            if iface_exists(iface) && !crate::net::is_root() {
                let _ = Command::new("sudo")
                    .args(["-n", "ip", "link", "delete", "dev", iface])
                    .output();
            }
            flush_dns_caches(Some(iface));
        }

        Ok(())
    }
}

/// Queries live RX/TX byte counters from Xray-core gRPC `StatsService`.
/// Counts only the `"proxy"` outbound (falling back to primary inbound) so `dialerProxy`
/// chains (e.g. TLS fragmentation) are never double-counted.
pub(crate) fn query_xray_stats() -> Option<(u64, u64)> {
    let r_dir = active_run_dir();
    let api_port = fs::read_to_string(r_dir.join("xray_api_port"))
        .or_else(|_| fs::read_to_string(Path::new(crate::tunnel::RUN).join("xray_api_port")))
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())?;
    let xray_bin = resolve_xray_binary().ok()?;
    let out = Command::new(&xray_bin)
        .args([
            "api",
            "statsquery",
            &format!("--server=127.0.0.1:{api_port}"),
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val = serde_json::from_slice::<serde_json::Value>(&out.stdout).ok()?;
    let stats = val["stat"].as_array()?;
    let mut proxy_rx = 0u64;
    let mut proxy_tx = 0u64;
    let mut in_rx = 0u64;
    let mut in_tx = 0u64;
    for s in stats {
        let name = s["name"].as_str().unwrap_or("");
        let value = s["value"]
            .as_u64()
            .or_else(|| s["value"].as_str().and_then(|v| v.parse::<u64>().ok()))
            .unwrap_or(0);
        if name.starts_with("outbound>>>proxy>>>traffic>>>") {
            if name.ends_with(">>>downlink") {
                proxy_rx = proxy_rx.saturating_add(value);
            } else if name.ends_with(">>>uplink") {
                proxy_tx = proxy_tx.saturating_add(value);
            }
        } else if name.starts_with("inbound>>>") && !name.starts_with("inbound>>>api-in>>>") {
            if name.ends_with(">>>downlink") {
                in_rx = in_rx.saturating_add(value);
            } else if name.ends_with(">>>uplink") {
                in_tx = in_tx.saturating_add(value);
            }
        }
    }
    if proxy_rx > 0 || proxy_tx > 0 {
        Some((proxy_rx, proxy_tx))
    } else {
        Some((in_rx, in_tx))
    }
}
