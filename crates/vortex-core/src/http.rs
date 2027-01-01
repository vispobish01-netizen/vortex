use crate::error::{Result, VortexError};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

pub const USER_AGENT: &str = concat!("vortex/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone)]
pub struct HttpRequest<'a> {
    pub url: &'a str,
    pub timeout: Duration,
    pub proxy: Option<&'a str>,
    pub headers: &'a [&'a str],
    pub https_only: bool,
    pub no_proxy_loopback: bool,
    pub max_filesize: Option<u64>,
    pub write_out: Option<&'a str>,
    pub discard_body: bool,
    pub follow_redirects: bool,
    pub extra_args: &'a [&'a str],
}

impl<'a> HttpRequest<'a> {
    pub fn get(url: &'a str) -> Self {
        Self {
            url,
            timeout: Duration::from_secs(15),
            proxy: None,
            headers: &[],
            https_only: false,
            no_proxy_loopback: false,
            max_filesize: None,
            write_out: None,
            discard_body: false,
            follow_redirects: true,
            extra_args: &[],
        }
    }

    pub fn build_command(&self) -> Command {
        let mut cmd = Command::new("curl");
        let proto = if self.https_only {
            "=https"
        } else {
            "=http,https"
        };
        cmd.arg(if self.follow_redirects {
            "-fsSL"
        } else {
            "-fsS"
        });
        cmd.args(["--proto", proto, "--proto-redir", proto]);
        cmd.args(["--max-time", &self.timeout.as_secs().max(1).to_string()]);
        cmd.args(["-A", USER_AGENT]);
        if self.no_proxy_loopback {
            cmd.args(["--noproxy", "127.0.0.1,localhost,::1"]);
        }
        if let Some(max) = self.max_filesize {
            cmd.args(["--max-filesize", &max.to_string()]);
        }
        if self.discard_body {
            cmd.args(["-o", "/dev/null"]);
        }
        if let Some(w) = self.write_out {
            cmd.args(["-w", w]);
        }
        for h in self.headers {
            cmd.args(["-H", h]);
        }
        if let Some(p) = self.proxy {
            cmd.args(["-x", p]);
        }
        cmd.args(self.extra_args);
        cmd.arg("--").arg(self.url);
        cmd
    }

    pub fn send(&self) -> Result<Output> {
        let out = self
            .build_command()
            .output()
            .map_err(|e| VortexError::Network(format!("failed to execute curl: {e}")))?;
        Ok(out)
    }

    pub fn send_with_stdin(&self, body: &[u8]) -> Result<Output> {
        use std::io::Write as _;
        let mut child = self
            .build_command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| VortexError::Network(format!("failed to spawn curl: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(body);
        }
        child
            .wait_with_output()
            .map_err(|e| VortexError::Network(format!("curl failed: {e}")))
    }
}

/// Fetches raw bytes over HTTP(S), automatically retrying through the local Vortex SOCKS5 proxy
/// when direct egress fails and the local proxy port is listening.
pub fn fetch_bytes(url: &str, timeout: Duration, headers: &[&str]) -> Result<Vec<u8>> {
    let mut req = HttpRequest::get(url);
    req.timeout = timeout;
    req.headers = headers;
    req.no_proxy_loopback = true;

    let mut out = req.send()?;
    if !out.status.success() && crate::tunnel::is_local_proxy_listening() {
        let proxy_url = format!("socks5h://127.0.0.1:{}", crate::tunnel::PROXY_PORT);
        req.proxy = Some(&proxy_url);
        if let Ok(retry) = req.send()
            && retry.status.success()
        {
            out = retry;
        }
    }
    if !out.status.success() {
        return Err(VortexError::Network(format!(
            "HTTP fetch failed ({url}): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

/// Runs `openssl s_client -brief` with a hard `timeout` wrapper (falling back to direct `openssl`
/// when `timeout` is unavailable). Shared by `probe` and `recon` to avoid duplicate CLI spawning.
pub fn run_openssl_probe(
    target: &str,
    sni: &str,
    timeout_secs: u64,
    capture_output: bool,
) -> std::io::Result<Output> {
    if target.starts_with('-') || sni.starts_with('-') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid openssl probe argument",
        ));
    }
    let t_secs = timeout_secs.max(1).to_string();
    let configure = |cmd: &mut Command| {
        cmd.stdin(Stdio::null());
        if !capture_output {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
    };
    let mut primary = Command::new("timeout");
    primary.args([
        &t_secs,
        "openssl",
        "s_client",
        "-connect",
        target,
        "-servername",
        sni,
        "-brief",
    ]);
    configure(&mut primary);
    primary.output().or_else(|_| {
        let mut fallback = Command::new("openssl");
        fallback.args(["s_client", "-connect", target, "-servername", sni, "-brief"]);
        configure(&mut fallback);
        fallback.output()
    })
}
