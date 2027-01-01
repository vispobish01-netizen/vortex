#![expect(
    unsafe_code,
    reason = "POSIX access, waitpid, kill, and setsid pre_exec"
)]
use crate::backend::{resolve_backend, resolve_backend_for_session};
use crate::error::{Result, VortexError};
use crate::model::{Kind, Profile};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    ffi::CString,
    fs,
    io::{Read, Seek, SeekFrom, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread::sleep,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const RUN: &str = "/run/vortex";
pub const TUN_IF: &str = "vx0";
pub const PROXY_PORT: u16 = 1080;

pub use crate::model::ActiveFlow;

static EPHEMERAL_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Session {
    pub id: String,
    pub name: String,
    pub kind: Kind,
    pub server: String,
    pub iface: String,
    pub pid: Option<u32>,
    #[serde(default)]
    pub sidecar_pid: Option<u32>,
    #[serde(default)]
    pub backend: Option<String>,
    pub since: u64,
    pub conf: String,
}

impl Session {
    /// Returns the canonical backend label for this session (`"sing-box"`, `"sing-box+xray"`, or `"xray"`).
    pub fn backend_label(&self) -> &'static str {
        match self.backend.as_deref() {
            Some("sing-box+xray") => "sing-box+xray",
            Some("sing-box") => "sing-box",
            Some("xray" | "xray-bridge") => "xray",
            _ if self.conf.ends_with("singbox.json") && self.sidecar_pid.is_some() => {
                "sing-box+xray"
            }
            _ if self.conf.ends_with("singbox.json") => "sing-box",
            _ if self.kind == Kind::Xray || self.conf.contains("xray") => "xray",
            _ => "sing-box",
        }
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn dir_is_writable(path: &Path) -> bool {
    let Ok(cstr) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `cstr` is a valid NUL-terminated path string living across the `access` syscall.
    unsafe { libc::access(cstr.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

pub fn active_run_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("VORTEX_RUN_DIR")
        && !dir.is_empty()
    {
        let p = PathBuf::from(dir);
        let _ = fs::create_dir_all(&p);
        return p;
    }
    let default_run = Path::new(RUN);
    if default_run.is_dir() {
        if dir_is_writable(default_run) {
            return default_run.to_path_buf();
        }
    } else if fs::create_dir_all(default_run).is_ok() {
        let _ = fs::set_permissions(default_run, fs::Permissions::from_mode(0o755));
        return default_run.to_path_buf();
    }
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR")
        && !dir.is_empty()
    {
        let user_run = PathBuf::from(dir).join("vortex");
        if fs::create_dir_all(&user_run).is_ok() {
            let _ = fs::set_permissions(&user_run, fs::Permissions::from_mode(0o700));
            return user_run;
        }
    }
    let uid = crate::net::real_uid();
    let tmp = PathBuf::from(format!("/tmp/vortex-{uid}"));
    if let Ok(meta) = fs::symlink_metadata(&tmp) {
        if !meta.file_type().is_symlink() && meta.is_dir() && meta.uid() == uid {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700));
            return tmp;
        }
        // Fallback private path if /tmp/vortex-<uid> was pre-created by another user/symlink
        let alt = PathBuf::from(format!("/tmp/vortex-{uid}-{}", std::process::id()));
        let _ = fs::create_dir_all(&alt);
        let _ = fs::set_permissions(&alt, fs::Permissions::from_mode(0o700));
        return alt;
    }
    let _ = fs::create_dir_all(&tmp);
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700));
    tmp
}

pub fn run_path(file: &str) -> PathBuf {
    active_run_dir().join(file)
}

fn sess_path() -> PathBuf {
    run_path("session.json")
}

fn write_session(s: &Session) -> Result<()> {
    let path = sess_path();
    let json = serde_json::to_string(s)?;
    crate::crypto::atomic_write_mode(&path, json.as_bytes(), 0o600)?;
    crate::crypto::fix_file_ownership(&path);
    Ok(())
}

/// Atomically writes a sensitive runtime file with `0600` permissions.
pub fn write_secret_path(path: &Path, content: &str) -> Result<()> {
    crate::crypto::atomic_write_mode(path, content.as_bytes(), 0o600)?;
    crate::crypto::fix_file_ownership(path);
    Ok(())
}

pub fn is_proxy_only_mode(_p: &Profile) -> bool {
    crate::storage::get_mode_preference().is_proxy()
        || std::env::var("VORTEX_MODE").is_ok_and(|m| m.eq_ignore_ascii_case("proxy"))
}

/// Returns true if the local mixed/SOCKS5 proxy port (`127.0.0.1:PROXY_PORT`) is accepting connections.
pub fn is_local_proxy_listening() -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], PROXY_PORT)),
        Duration::from_millis(80),
    )
    .is_ok()
}

/// Checks if an executable binary exists in standard system directories or `PATH`.
pub fn have(bin: &str) -> bool {
    crate::xray::install::which_in_path(bin).is_some()
}

pub fn proc_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| {
            s.rsplit(')')
                .next()
                .and_then(|r| r.trim_start().chars().next())
        })
        .is_some_and(|c| c != 'Z')
}

pub fn ifaces() -> Vec<String> {
    fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect()
}

pub fn iface_exists(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains("..")
        && Path::new(&format!("/sys/class/net/{name}")).exists()
}

/// Returns the name of the host's primary physical default-route interface (excluding virtual TUN links).
pub fn default_egress_interface() -> Option<String> {
    let out = Command::new("ip")
        .args(["-o", "-4", "route", "show", "to", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for w in tokens.windows(2) {
            if w[0] == "dev" {
                let ifc = w[1];
                if !ifc.starts_with("vx")
                    && !ifc.starts_with("tun")
                    && !ifc.starts_with("tap")
                    && !ifc.starts_with("wg")
                    && !ifc.starts_with("awg")
                    && ifc != "lo"
                {
                    return Some(ifc.to_string());
                }
            }
        }
    }
    None
}

/// Reads the last `n` lines of a specific log file (bounded to last 64 KiB).
pub fn tail_log_from(path: &Path, n: usize) -> Vec<String> {
    let Ok(mut f) = fs::File::open(path) else {
        return Vec::new();
    };
    let len = f.metadata().map_or(0, |m| m.len());
    let offset = len.saturating_sub(65536);
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return Vec::new();
    }
    let mut buf = String::new();
    if f.read_to_string(&mut buf).is_err() {
        return Vec::new();
    }
    let lines: Vec<&str> = buf.lines().collect();
    let start = usize::from(offset > 0 && lines.len() > 1);
    let valid_lines = &lines[start..];
    valid_lines[valid_lines.len().saturating_sub(n)..]
        .iter()
        .map(std::string::ToString::to_string)
        .collect()
}

pub fn tail_log(n: usize) -> Vec<String> {
    let primary = run_path("core.log");
    if primary.is_file() {
        return tail_log_from(&primary, n);
    }
    let fallback = Path::new(RUN).join("core.log");
    tail_log_from(&fallback, n)
}

// ───────────────────────── session ─────────────────────────

fn read_session() -> Option<Session> {
    if let Ok(content) = fs::read_to_string(sess_path())
        && let Ok(s) = serde_json::from_str(&content)
    {
        return Some(s);
    }
    let default_sess = Path::new(RUN).join("session.json");
    if default_sess != sess_path()
        && let Ok(content) = fs::read_to_string(&default_sess)
        && let Ok(s) = serde_json::from_str(&content)
    {
        return Some(s);
    }
    None
}

/// The active session, if its tunnel (and optional bridge sidecar) is actually still up.
pub fn load_session() -> Option<Session> {
    let s = read_session()?;
    let main_up = match s.pid {
        Some(p) => proc_alive(p),
        None => iface_exists(&s.iface),
    };
    let sidecar_up = s.sidecar_pid.is_none_or(proc_alive);
    if main_up && sidecar_up {
        Some(s)
    } else {
        if main_up && let Some(p) = s.pid {
            kill_pid(p);
        }
        if let Some(sp) = s.sidecar_pid
            && proc_alive(sp)
        {
            kill_pid(sp);
        }
        let _ = fs::remove_file(sess_path());
        let _ = fs::remove_file(Path::new(RUN).join("session.json"));
        None
    }
}

// ───────────────────────── Clash API & traffic stats ─────────────────────────

fn read_clash_secret() -> Option<String> {
    fs::read_to_string(run_path("clash_secret"))
        .or_else(|_| fs::read_to_string(Path::new(RUN).join("clash_secret")))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Decodes an HTTP/1.1 response body, handling `Transfer-Encoding: chunked` transparently.
pub(crate) fn decode_http_body(headers_lower: &str, raw_body: &[u8]) -> Vec<u8> {
    if !headers_lower.contains("transfer-encoding:") || !headers_lower.contains("chunked") {
        return raw_body.to_vec();
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw_body.len() {
        let Some(rel_end) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = &raw_body[pos..pos + rel_end];
        let size_str = std::str::from_utf8(size_line)
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let Ok(chunk_len) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = pos.saturating_add(chunk_len).min(raw_body.len());
        out.extend_from_slice(&raw_body[pos..end]);
        pos = end.saturating_add(2); // skip trailing \r\n
    }
    out
}

pub(crate) fn clash_http_request_on(
    port: u16,
    secret: Option<&str>,
    method: &str,
    path: &str,
    timeout_ms: u64,
) -> Option<(u16, Vec<u8>)> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(80)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(80)));

    let auth_hdr = match secret.filter(|s| !s.is_empty()) {
        Some(s) => format!("Authorization: Bearer {s}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth_hdr}Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;

    let mut response = Vec::new();
    // Cap Clash API responses to 4 MiB to prevent unbounded memory growth.
    stream
        .take(4 * 1024 * 1024)
        .read_to_end(&mut response)
        .ok()?;

    let hdr_end = response.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header_str = String::from_utf8_lossy(&response[..hdr_end]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = decode_http_body(&header_str.to_ascii_lowercase(), &response[hdr_end + 4..]);
    Some((status, body))
}

fn clash_http_request(method: &str, path: &str, timeout_ms: u64) -> Option<(u16, Vec<u8>)> {
    let secret = read_clash_secret();
    clash_http_request_on(9090, secret.as_deref(), method, path, timeout_ms)
}

fn query_clash_traffic() -> Option<(u64, u64)> {
    let (status, body) = clash_http_request("GET", "/connections", 150)?;
    if !(200..300).contains(&status) {
        return None;
    }
    let val: Value = serde_json::from_slice(&body).ok()?;
    let download = val["downloadTotal"].as_u64()?;
    let upload = val["uploadTotal"].as_u64()?;
    Some((download, upload))
}

pub fn bytes(iface: &str) -> Option<(u64, u64)> {
    // 1. Check sysfs interface statistics
    if !iface.is_empty() && !iface.contains(':') && !iface.contains('/') {
        let r = |f: &str| -> Option<u64> {
            fs::read_to_string(format!("/sys/class/net/{iface}/statistics/{f}"))
                .ok()?
                .trim()
                .parse()
                .ok()
        };
        if let (Some(rx), Some(tx)) = (r("rx_bytes"), r("tx_bytes"))
            && (rx > 0 || tx > 0)
        {
            return Some((rx, tx));
        }
    }

    // 2 & 3. Query sing-box Clash API or Xray gRPC stats for our TUN/proxy endpoint
    if iface == TUN_IF || iface.contains(':') {
        if let Some((rx, tx)) = query_clash_traffic()
            && (rx > 0 || tx > 0 || iface.contains(':'))
        {
            return Some((rx, tx));
        }

        if let Some((rx, tx)) = crate::xray::backend::query_xray_stats()
            && (rx > 0 || tx > 0 || iface.contains(':'))
        {
            return Some((rx, tx));
        }
    }

    // 4. Fallback to sysfs even if 0
    if !iface.is_empty() && !iface.contains(':') && !iface.contains('/') {
        let r = |f: &str| -> Option<u64> {
            fs::read_to_string(format!("/sys/class/net/{iface}/statistics/{f}"))
                .ok()?
                .trim()
                .parse()
                .ok()
        };
        if let (Some(rx), Some(tx)) = (r("rx_bytes"), r("tx_bytes")) {
            return Some((rx, tx));
        }
    }

    // 5. Proxy mode (e.g. 127.0.0.1:1080) fallback when idle
    if iface.contains(':') {
        return Some((0, 0));
    }

    None
}

/// Fetches the current public exit IP & country, automatically routing through the local
/// SOCKS5 proxy (`127.0.0.1:1080`) when in Proxy-only mode.
pub fn public_ip() -> String {
    let proxy_url = (!iface_exists(TUN_IF) && is_local_proxy_listening())
        .then(|| format!("socks5h://127.0.0.1:{PROXY_PORT}"));
    let mut req = crate::http::HttpRequest::get("https://ipinfo.io/json");
    req.timeout = Duration::from_secs(6);
    req.follow_redirects = false;
    req.https_only = true;
    req.proxy = proxy_url.as_deref();

    req.send()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .and_then(|v| {
            let ip = v["ip"].as_str()?;
            Some(
                format!("{ip}  {}", v["country"].as_str().unwrap_or(""))
                    .trim()
                    .to_string(),
            )
        })
        .unwrap_or_else(|| "unreachable".into())
}

fn parse_ss_output(text: &str) -> Vec<ActiveFlow> {
    let mut flows = Vec::new();
    let mut lines = text.lines();
    let header = lines.next().unwrap_or("");
    let has_netid = header.trim_start().starts_with("Netid");

    for l in lines {
        let parts: Vec<&str> = l.split_whitespace().collect();
        let (proto, local_idx, peer_idx, proc_idx) = if has_netid {
            let p = parts.first().copied().unwrap_or("tcp");
            let net = if p.starts_with("udp") { "udp" } else { "tcp" };
            (net, 3usize, 4usize, 5usize)
        } else {
            ("tcp", 2usize, 3usize, 4usize)
        };

        if parts.len() > peer_idx {
            let local = parts[local_idx];
            let peer = parts[peer_idx];
            let proc_info = parts.get(proc_idx).copied().unwrap_or("");
            let proc_name = if let Some((_, rest)) = proc_info.split_once("users:((\"") {
                rest.split_once('"').map_or("unknown", |(n, _)| n)
            } else {
                "kernel"
            };

            flows.push(ActiveFlow {
                id: format!("{local}->{peer}"),
                network: proto.into(),
                host: String::new(),
                destination: peer.to_string(),
                source: local.to_string(),
                process: proc_name.to_string(),
                upload: 0,
                download: 0,
                duration_secs: None,
                rule: None,
            });
        }
    }
    flows
}

pub fn active_flows() -> Vec<ActiveFlow> {
    if let Some((status, body)) = clash_http_request("GET", "/connections", 200)
        && (200..300).contains(&status)
        && let Ok(val) = serde_json::from_slice::<Value>(&body)
        && let Some(conns) = val["connections"].as_array()
    {
        let mut flows = vec![];
        for c in conns {
            let id = c["id"].as_str().unwrap_or("").to_string();
            let net = c["metadata"]["network"]
                .as_str()
                .unwrap_or("tcp")
                .to_string();
            let host = c["metadata"]["host"].as_str().unwrap_or("").to_string();
            let dst_ip = c["metadata"]["destinationIP"].as_str().unwrap_or("");
            let dst_p = c["metadata"]["destinationPort"].as_str().unwrap_or("");
            let destination = if dst_ip.is_empty() {
                host.clone()
            } else {
                format!("{dst_ip}:{dst_p}")
            };
            let src_ip = c["metadata"]["sourceIP"].as_str().unwrap_or("");
            let src_p = c["metadata"]["sourcePort"].as_str().unwrap_or("");
            let source = format!("{src_ip}:{src_p}");
            let proc_path = c["metadata"]["processPath"].as_str().unwrap_or("");
            let process = if proc_path.is_empty() {
                "system".to_string()
            } else {
                proc_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(proc_path)
                    .to_string()
            };
            let upload = c["upload"].as_u64().unwrap_or(0);
            let download = c["download"].as_u64().unwrap_or(0);

            flows.push(ActiveFlow {
                id,
                network: net,
                host,
                destination,
                source,
                process,
                upload,
                download,
                duration_secs: None,
                rule: c["rule"].as_str().map(String::from),
            });
        }
        if !flows.is_empty() {
            return flows;
        }
    }

    for ss_args in [
        ["-ntup", "state", "established"].as_slice(),
        ["-ntp", "state", "established"].as_slice(),
    ] {
        if let Ok(o) = Command::new("ss").args(ss_args).output()
            && o.status.success()
        {
            let flows = parse_ss_output(&String::from_utf8_lossy(&o.stdout));
            if !flows.is_empty() {
                return flows;
            }
        }
    }
    Vec::new()
}

/// Validates a Clash connection flow ID to prevent HTTP request/path injection.
fn validate_flow_id(id: &str) -> Result<&str> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(VortexError::Backend("Invalid flow ID length".to_string()));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(VortexError::Backend(
            "Flow ID contains illegal characters".to_string(),
        ));
    }
    Ok(trimmed)
}

/// Terminates an active connection flow by ID via sing-box Clash controller.
pub fn kill_flow(id: &str) -> Result<()> {
    let trimmed = validate_flow_id(id)?;
    let path = format!("/connections/{trimmed}");
    match clash_http_request("DELETE", &path, 300) {
        Some((status, _)) if (200..300).contains(&status) || status == 204 => Ok(()),
        Some((status, _)) => Err(VortexError::Backend(format!(
            "Clash controller rejected kill for flow '{trimmed}' (HTTP {status})"
        ))),
        None => Err(VortexError::Backend(
            "sing-box Clash controller (127.0.0.1:9090) unreachable".to_string(),
        )),
    }
}

// ───────────────────────── connect / disconnect ─────────────────────────

/// Connects to `profile`, tearing down any existing tunnel cleanly first.
/// When kill-switch shield is enabled, updates the nftables endpoint whitelist BEFORE
/// starting the new core so server switches never hit a firewall catch-22 lockout.
pub fn connect(p: &Profile) -> Result<Session> {
    let _ = disconnect();
    let is_proxy_only = is_proxy_only_mode(p);
    let shield_wanted = crate::shield::is_enabled_preference() && !is_proxy_only;

    if shield_wanted {
        crate::shield::arm(Some(TUN_IF), Some(&p.server)).map_err(|e| {
            VortexError::Backend(format!(
                "Kill-switch shield failed to arm before connect: {e}"
            ))
        })?;
    }

    let r_dir = active_run_dir();
    let backend = resolve_backend(p);
    let mut s = backend.start(p, &r_dir)?;
    s.since = now();

    if let Err(e) = write_session(&s) {
        let _ = resolve_backend_for_session(&s).stop(&s);
        return Err(e);
    }
    crate::storage::set_last(&s.id);

    if shield_wanted
        && s.iface != TUN_IF
        && let Err(e) = crate::shield::arm(Some(&s.iface), Some(&s.server))
    {
        let _ = resolve_backend_for_session(&s).stop(&s);
        let _ = fs::remove_file(sess_path());
        return Err(VortexError::Backend(format!(
            "Kill-switch shield failed to bind interface '{}': {e}",
            s.iface
        )));
    }

    Ok(s)
}

/// Runs a short maintenance command without ever blocking for long D-Bus timeouts.
pub fn run_quick_command(bin: &str, args: &[&str], timeout: Duration) {
    let Ok(mut child) = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if start.elapsed() < timeout => sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
    }
}

/// Returns the first real non-loopback upstream DNS IP from systemd-resolved or /etc/resolv.conf,
/// skipping loopback (`127.0.0.0/8`, `::1`) and TUN subnets (`172.19.*`, `172.27.*`, `198.18.*`)
/// so sing-box's direct DNS server never loops back into `vx0`.
pub fn non_loopback_upstream_dns() -> String {
    for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        if let Ok(text) = fs::read_to_string(path) {
            for line in text.lines() {
                let trimmed = line.trim();
                let Some(rest) = trimmed.strip_prefix("nameserver") else {
                    continue;
                };
                let ip_s = rest.trim();
                let Ok(ip) = ip_s.parse::<std::net::IpAddr>() else {
                    continue;
                };
                if ip.is_loopback() || ip.is_unspecified() {
                    continue;
                }
                if let std::net::IpAddr::V4(v4) = ip {
                    let o = v4.octets();
                    if (o[0] == 172 && (o[1] == 19 || o[1] == 27))
                        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                    {
                        continue;
                    }
                }
                return ip.to_string();
            }
        }
    }
    "1.1.1.1".to_string()
}

/// Detects an active third-party proxy TUN interface (e.g. Throne/Nekoray/Hiddify) that
/// installs high-priority policy routing rules and conflicts with Vortex's `vx0` TUN.
pub fn detect_conflicting_tun() -> Option<String> {
    const KNOWN_CONFLICTING: &[&str] = &[
        "throne-tun",
        "nekoray-tun",
        "hiddify-tun",
        "singbox_tun",
        "mihomo",
    ];
    for name in KNOWN_CONFLICTING {
        if iface_exists(name) {
            let flags = fs::read_to_string(format!("/sys/class/net/{name}/flags"))
                .ok()
                .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
                .unwrap_or(0);
            // IFF_UP == 0x1
            if (flags & 0x1) != 0 {
                return Some((*name).to_string());
            }
        }
    }
    None
}

/// Points systemd-resolved at the TUN interface's hijack DNS IP so local stub queries
/// (`127.0.0.53`) flow through `vx0` into sing-box instead of leaking to the LAN router.
pub fn configure_tun_dns(iface: &str, dns_ip: &str) {
    if !have("resolvectl") {
        return;
    }
    run_quick_command(
        "resolvectl",
        &["dns", iface, dns_ip],
        Duration::from_millis(700),
    );
    run_quick_command(
        "resolvectl",
        &["domain", iface, "~."],
        Duration::from_millis(700),
    );
    run_quick_command(
        "resolvectl",
        &["default-route", iface, "true"],
        Duration::from_millis(700),
    );
    run_quick_command(
        "resolvectl",
        &["dnsovertls", iface, "no"],
        Duration::from_millis(700),
    );
    run_quick_command("resolvectl", &["flush-caches"], Duration::from_millis(700));
}

/// Reverts DNS state for `iface` (if provided) and flushes resolver caches with a bounded timeout.
pub fn flush_dns_caches(iface: Option<&str>) {
    if !have("resolvectl") {
        return;
    }
    if let Some(ifc) = iface {
        run_quick_command("resolvectl", &["revert", ifc], Duration::from_millis(700));
    }
    run_quick_command("resolvectl", &["flush-caches"], Duration::from_millis(700));
}

/// Stops any active session and removes runtime state files & lingering tunnel interfaces.
pub fn disconnect() -> Result<()> {
    let had_tun = iface_exists(TUN_IF);
    let mut active_non_proxy_session = false;
    if let Some(s) = read_session() {
        active_non_proxy_session = !s.iface.contains(':');
        let _ = resolve_backend_for_session(&s).stop(&s);
        let _ = fs::remove_file(&s.conf);
        let _ = fs::remove_file(run_path("xray_api_port"));
        let _ = fs::remove_file(run_path("clash_secret"));
        let _ = fs::remove_file(run_path("xray.json"));
        let _ = fs::remove_file(run_path("singbox.json"));
        let _ = fs::remove_file(sess_path());
        let _ = fs::remove_file(Path::new(RUN).join("session.json"));
    }

    if had_tun || active_non_proxy_session || iface_exists(TUN_IF) {
        flush_dns_caches(Some(TUN_IF));
    }
    if iface_exists(TUN_IF) {
        let _ = Command::new("ip")
            .args(["link", "delete", "dev", TUN_IF])
            .output();
        if iface_exists(TUN_IF) && !crate::net::is_root() {
            let _ = Command::new("sudo")
                .args(["-n", "ip", "link", "delete", "dev", TUN_IF])
                .output();
        }
    }
    if crate::shield::is_armed() && !crate::shield::is_enabled_preference() {
        let _ = crate::shield::disarm();
    }
    Ok(())
}

pub fn reap_pid(pid: u32) {
    if pid <= 1 || pid > i32::MAX as u32 {
        return;
    }
    // SAFETY: `pid` is bounded to `(1, i32::MAX]`, so casting cannot wrap or target init/group.
    unsafe {
        let _ = libc::waitpid(pid as i32, std::ptr::null_mut(), libc::WNOHANG);
    }
}

pub fn kill_pid(pid: u32) {
    // Guard against PID 0 (process group), PID 1 (init), or overflow into negative PID!
    if pid <= 1 || pid > i32::MAX as u32 {
        return;
    }
    // SAFETY: `pid` is bounded to `(1, i32::MAX]`, targeting a single non-init process.
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
    for _ in 0..20 {
        reap_pid(pid);
        if !proc_alive(pid) {
            reap_pid(pid);
            return;
        }
        sleep(Duration::from_millis(50));
    }
    // SAFETY: `pid` is bounded to `(1, i32::MAX]`, targeting a single non-init process.
    unsafe {
        libc::kill(pid as i32, libc::SIGKILL);
    }
    for _ in 0..5 {
        reap_pid(pid);
        if !proc_alive(pid) {
            break;
        }
        sleep(Duration::from_millis(20));
    }
    if proc_alive(pid) && !crate::net::is_root() {
        let _ = Command::new("sudo")
            .args(["-n", "kill", "-TERM", &pid.to_string()])
            .output();
        sleep(Duration::from_millis(100));
        if proc_alive(pid) {
            let _ = Command::new("sudo")
                .args(["-n", "kill", "-KILL", &pid.to_string()])
                .output();
        }
    }
    reap_pid(pid);
}

pub fn spawn_detached_with_log(cmd: &mut Command, log: fs::File) -> Result<u32> {
    // SAFETY: `setsid` is async-signal-safe and detaches only the newly forked child process.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log))
        .spawn()?;
    Ok(child.id())
}

// ───────────────────────── kernel checks & sing-box sanitizers ─────────────────────────

pub fn ipv6_supported() -> bool {
    if fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6").is_ok_and(|s| s.trim() == "1")
    {
        return false;
    }
    Path::new("/proc/sys/net/ipv6").exists()
}

/// Sanitizes sing-box route rules against defined rule-sets to prevent sing-box FATAL errors
/// during runtime initialization (e.g. `rule-set not found`).
pub fn sanitize_singbox_rules(rules: &mut Vec<Value>, rule_sets: &[Value]) {
    let defined_rule_sets: std::collections::HashSet<&str> = rule_sets
        .iter()
        .filter_map(|rs| rs.get("tag").and_then(|t| t.as_str()))
        .collect();

    rules.retain_mut(|rule| {
        if let Some(obj) = rule.as_object_mut() {
            if let Some(rs_val) = obj.get_mut("rule_set")
                && let Some(arr) = rs_val.as_array_mut()
            {
                arr.retain(|t| t.as_str().is_some_and(|s| defined_rule_sets.contains(s)));
                if arr.is_empty() {
                    obj.remove("rule_set");
                }
            }
            let is_matcherless_action = obj
                .get("action")
                .and_then(|v| v.as_str())
                .is_some_and(|a| matches!(a, "sniff" | "resolve"));
            if is_matcherless_action {
                return true;
            }

            obj.keys()
                .any(|k| k != "action" && k != "outbound" && k != "tag" && k != "description")
        } else {
            true
        }
    });
}

// ───────────────────────── Ephemeral proxy (`vortex exec`) ─────────────────────────

/// RAII handle for an isolated temporary SOCKS5 + HTTP proxy bound for `vortex exec`.
pub struct EphemeralProxy {
    pub port: u16,
    pub http_port: u16,
    pid: u32,
    temp_dir: PathBuf,
}

impl EphemeralProxy {
    pub fn socks_url(&self) -> String {
        format!("socks5h://127.0.0.1:{}", self.port)
    }

    pub fn http_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.http_port)
    }
}

impl Drop for EphemeralProxy {
    fn drop(&mut self) {
        kill_pid(self.pid);
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

struct TempDirCleanup(Option<PathBuf>);
impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_dir_all(p);
        }
    }
}

/// Starts a temporary isolated unprivileged local proxy for a profile without disturbing
/// any global TUN session. Used by `vortex exec`.
pub fn start_ephemeral_proxy(
    profile: &Profile,
    requested_port: Option<u16>,
) -> Result<EphemeralProxy> {
    let socks_port = match requested_port {
        Some(p) if p > 0 => p,
        _ => TcpListener::bind("127.0.0.1:0")?.local_addr()?.port(),
    };
    let seq = EPHEMERAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_dir = std::env::temp_dir().join(format!("vortex_exec_{}_{}", std::process::id(), seq));
    fs::create_dir_all(&temp_dir)?;
    let _ = fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o700));
    let mut cleanup = TempDirCleanup(Some(temp_dir.clone()));

    let engine = profile.effective_engine();
    let (mut cmd, http_port) =
        if engine == crate::model::CoreEngine::Xray || profile.needs_xray_core() {
            let bin = crate::xray::resolve_xray_binary()?;
            let (http_p, api_p) = crate::xray::XrayBackend::pick_two_free_ports();
            let cfg = crate::xray::config::generate_xray_ephemeral_config(
                profile, socks_port, http_p, api_p, None,
            )?;
            let conf_path = temp_dir.join("xray.json");
            crate::crypto::atomic_write_mode(
                &conf_path,
                serde_json::to_string_pretty(&cfg)?.as_bytes(),
                0o600,
            )?;
            let mut c = Command::new(bin);
            if let Some(asset_dir) = crate::xray::install::geo_assets_dir() {
                c.env("XRAY_LOCATION_ASSET", asset_dir);
            }
            c.args(["run", "-c"]).arg(&conf_path);
            (c, http_p)
        } else {
            let bin = crate::privilege::resolve_singbox_binary()
                .ok_or_else(|| VortexError::Backend("sing-box binary not found".to_string()))?;
            let log_path = temp_dir.join("core.log");
            let cfg = if profile.payload_kind == crate::model::ProfilePayloadKind::CustomConfig {
                let mut val: Value = serde_json::from_str(profile.data.trim())?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "inbounds".to_string(),
                        serde_json::json!([{
                            "type": "mixed",
                            "tag": "mixed-in",
                            "listen": "127.0.0.1",
                            "listen_port": socks_port
                        }]),
                    );
                    obj.remove("experimental");
                }
                val
            } else {
                let (_, outbound, _, _) = crate::parser::singbox_outbound_from_str(&profile.data)?;
                crate::backends::singbox::SingBoxBackend::build_ephemeral_config(
                    outbound, &log_path, socks_port,
                )
            };
            let conf_path = temp_dir.join("singbox.json");
            crate::crypto::atomic_write_mode(
                &conf_path,
                serde_json::to_string_pretty(&cfg)?.as_bytes(),
                0o600,
            )?;
            let mut c = Command::new(bin);
            c.args(["run", "-c"]).arg(&conf_path);
            (c, socks_port)
        };

    let log = fs::File::create(temp_dir.join("exec.log"))?;
    let pid = spawn_detached_with_log(&mut cmd, log)?;
    for _ in 0..40 {
        if !proc_alive(pid) {
            reap_pid(pid);
            let err = fs::read_to_string(temp_dir.join("exec.log")).unwrap_or_default();
            return Err(VortexError::Backend(format!(
                "Ephemeral proxy exited unexpectedly: {}",
                err.trim()
            )));
        }
        if TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], socks_port)),
            Duration::from_millis(50),
        )
        .is_ok()
        {
            cleanup.0.take();
            return Ok(EphemeralProxy {
                port: socks_port,
                http_port,
                pid,
                temp_dir,
            });
        }
        sleep(Duration::from_millis(50));
    }

    kill_pid(pid);
    Err(VortexError::Backend(format!(
        "Timed out waiting for ephemeral proxy on 127.0.0.1:{socks_port}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::SingBoxBackend;
    use serde_json::json;

    #[test]
    fn test_singbox_generated_config_passes_check() {
        let Some(sb) = crate::privilege::resolve_singbox_binary() else {
            return;
        };
        let ob = json!({
            "type": "vless",
            "tag": "proxy",
            "server": "1.2.3.4",
            "server_port": 443,
            "uuid": "a0a0a0a0-a0a0-a0a0-a0a0-a0a0a0a0a0a0",
            "packet_encoding": "xudp"
        });
        let cfg = SingBoxBackend::build_config_with_outbound(
            ob,
            &["1.2.3.4".to_string()],
            &["1.2.3.4/32".to_string()],
            Path::new("/tmp/test-core.log"),
            false,
            "test-secret-token",
        );

        let tmp = std::env::temp_dir().join(format!("singbox_test_{}.json", std::process::id()));
        fs::write(&tmp, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
        let chk = Command::new(sb)
            .args(["check", "-c"])
            .arg(&tmp)
            .output()
            .unwrap();
        let _ = fs::remove_file(&tmp);
        assert!(
            chk.status.success(),
            "sing-box check failed: {}",
            String::from_utf8_lossy(&chk.stderr)
        );
    }

    #[test]
    fn test_sanitize_singbox_rules_strips_undefined_rule_sets() {
        let rule_sets = vec![json!({"tag": "geoip-cn", "type": "inline", "rules": []})];
        let mut rules = vec![
            json!({
                "action": "reject",
                "domain_keyword": ["tracker"],
                "rule_set": ["geoip-cn", "geosite-category-ads-all"]
            }),
            json!({
                "action": "reject",
                "rule_set": ["geosite-category-ads-all"]
            }),
            json!({
                "outbound": "direct",
                "rule_set": ["geoip-cn"]
            }),
            json!({
                "outbound": "direct",
                "ip_is_private": true
            }),
        ];

        sanitize_singbox_rules(&mut rules, &rule_sets);

        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["domain_keyword"], json!(["tracker"]));
        assert_eq!(rules[0]["rule_set"], json!(["geoip-cn"]));
        assert_eq!(rules[1]["outbound"], "direct");
        assert_eq!(rules[1]["rule_set"], json!(["geoip-cn"]));
        assert_eq!(rules[2]["ip_is_private"], true);
    }

    #[test]
    fn test_parse_ss_output_both_formats() {
        let ntup = "\
Netid Recv-Q Send-Q Local Address:Port Peer Address:Port Process
udp   0      0      10.0.0.2:46502     1.1.1.1:443
tcp   0      0      10.0.0.2:56594     172.217.118.4:443 users:((\"firefox\",pid=1234,fd=32))
";
        let flows = parse_ss_output(ntup);
        assert_eq!(flows.len(), 2);
        assert_eq!(flows[0].network, "udp");
        assert_eq!(flows[0].source, "10.0.0.2:46502");
        assert_eq!(flows[0].destination, "1.1.1.1:443");
        assert_eq!(flows[1].network, "tcp");
        assert_eq!(flows[1].destination, "172.217.118.4:443");
        assert_eq!(flows[1].process, "firefox");

        let ntp = "\
Recv-Q Send-Q Local Address:Port Peer Address:Port Process
0      0      127.0.0.1:44779    10.0.0.1:443      users:((\"curl\",pid=99,fd=3))
";
        let flows2 = parse_ss_output(ntp);
        assert_eq!(flows2.len(), 1);
        assert_eq!(flows2[0].source, "127.0.0.1:44779");
        assert_eq!(flows2[0].destination, "10.0.0.1:443");
        assert_eq!(flows2[0].process, "curl");
    }

    #[test]
    fn test_decode_chunked_http_body() {
        let raw = b"7\r\n{\"a\":1}\r\n0\r\n\r\n";
        let decoded = decode_http_body("transfer-encoding: chunked\r\n", raw);
        assert_eq!(decoded, br#"{"a":1}"#);
    }

    #[test]
    fn test_validate_flow_id_rejects_http_injection() {
        assert!(validate_flow_id("550e8400-e29b-41d4-a716-446655440000").is_ok());
        assert!(validate_flow_id("").is_err());
        assert!(validate_flow_id("../configs").is_err());
        assert!(validate_flow_id("abc HTTP/1.1\r\nX-Test: 1").is_err());
    }

    #[test]
    fn test_bytes_proxy_mode_fallback() {
        let res = bytes("127.0.0.1:1080");
        assert!(res.is_some());
    }

    #[test]
    fn test_bytes_invalid_iface_returns_none() {
        let res = bytes("nonexistent_device_xyz123");
        assert!(res.is_none());
    }

    #[test]
    fn test_kill_pid_guards_pid_0_and_1() {
        // Must be a safe no-op without signaling process group or init!
        kill_pid(0);
        kill_pid(1);
        kill_pid(u32::MAX);
    }

    #[test]
    fn test_kill_pid_reaps_child_without_zombie() {
        let log = fs::File::open("/dev/null").expect("open /dev/null");
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        let pid = spawn_detached_with_log(&mut cmd, log).expect("spawn sleep");
        assert!(proc_alive(pid));
        kill_pid(pid);
        assert!(!proc_alive(pid));
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "killed child PID {pid} was left as a zombie"
        );
    }
}
