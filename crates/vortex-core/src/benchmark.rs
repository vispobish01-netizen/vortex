use anyhow::{bail, Result};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

pub use crate::model::SpeedResult;

pub const DEFAULT_TEST_DURATION_SECS: u64 = 6;

fn active_socks_proxy() -> Option<String> {
    if crate::storage::get_mode_preference().is_proxy() && crate::tunnel::is_local_proxy_listening()
    {
        return Some(format!("socks5h://127.0.0.1:{}", crate::tunnel::PROXY_PORT));
    }
    None
}

fn measure_upload(proxy: Option<&str>, timeout_secs: u64) -> Option<(f64, f64)> {
    let payload_size = 2 * 1024 * 1024usize;
    let t_str = timeout_secs.max(4).to_string();
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsSL",
        "--max-time",
        &t_str,
        "-X",
        "POST",
        "--data-binary",
        "@-",
        "-w",
        "%{time_total}:%{speed_upload}",
        "-o",
        "/dev/null",
    ]);
    if let Some(p) = proxy {
        cmd.args(["-x", p]);
    }
    cmd.arg("https://speed.cloudflare.com/__up");
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let chunk = vec![b'0'; 65536];
        for _ in 0..(payload_size / chunk.len()) {
            if stdin.write_all(&chunk).is_err() {
                break;
            }
        }
    }
    let out = child.wait_with_output().ok()?;
    // Accept exit 0 or curl max-time (28) when bytes were transferred
    if !out.status.success() && out.status.code() != Some(28) {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let (_, speed_str) = s.split_once(':')?;
    let speed_bytes: f64 = speed_str.parse().ok()?;
    if speed_bytes <= 0.0 {
        return None;
    }
    let mbps = (speed_bytes * 8.0) / 1_000_000.0;
    let mbs = speed_bytes / 1_048_576.0;
    Some((mbps, mbs))
}

fn measure_loaded_latency(proxy: Option<&str>, done: &AtomicBool) -> Option<u32> {
    // Wait up to 1s so the download stream ramps up and saturates the link first.
    for _ in 0..20 {
        if done.load(Ordering::Relaxed) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsSL",
        "--max-time",
        "3",
        "-o",
        "/dev/null",
        "-w",
        "%{time_total}",
    ]);
    if let Some(p) = proxy {
        cmd.args(["-x", p]);
    }
    cmd.arg("http://cp.cloudflare.com/generate_204");
    let start = Instant::now();
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let ms = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<f64>()
        .map(|s| (s * 1000.0).max(1.0) as u32)
        .unwrap_or_else(|_| start.elapsed().as_millis().max(1) as u32);
    Some(ms)
}

/// Runs a speed benchmark (Download, Upload, Loaded Latency), auto-routing through `:1080` in Proxy mode.
pub fn run_speed_test(timeout_secs: u64) -> Result<SpeedResult> {
    let proxy = active_socks_proxy();
    run_speed_test_with_proxy(timeout_secs, proxy.as_deref())
}

/// Runs a speed benchmark with an optional explicit proxy URI (e.g. `socks5h://127.0.0.1:1080`).
pub fn run_speed_test_with_proxy(timeout_secs: u64, proxy: Option<&str>) -> Result<SpeedResult> {
    let endpoints = [
        "https://speed.cloudflare.com/__down?bytes=25000000",
        "https://cachefly.cachefly.net/10mb.test",
        "https://speed.hetzner.de/100MB.bin",
    ];

    let t_str = timeout_secs.max(2).to_string();

    for url in endpoints {
        let download_done = Arc::new(AtomicBool::new(false));
        let done_cl = download_done.clone();
        let proxy_clone = proxy.map(str::to_string);
        let lat_handle =
            std::thread::spawn(move || measure_loaded_latency(proxy_clone.as_deref(), &done_cl));

        let mut cmd = Command::new("curl");
        cmd.args([
            "-fsSL",
            "--max-time",
            &t_str,
            "-w",
            "%{time_total}:%{size_download}:%{speed_download}",
            "-o",
            "/dev/null",
        ]);
        if let Some(p) = proxy {
            cmd.args(["-x", p]);
        }
        let out = cmd.arg(url).output();
        download_done.store(true, Ordering::Relaxed);
        let loaded_latency_ms = lat_handle.join().ok().flatten();

        if let Ok(o) = out {
            // Accept exit 0 or curl max-time (28) when meaningful data was transferred
            if !o.status.success() && o.status.code() != Some(28) {
                continue;
            }
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let parts: Vec<&str> = s.split(':').collect();
            if parts.len() == 3 {
                let duration: f64 = parts[0].parse().unwrap_or(0.0);
                let bytes: u64 = parts[1].parse::<f64>().map(|b| b as u64).unwrap_or(0);
                let speed_bytes: f64 = parts[2].parse().unwrap_or(0.0);

                if bytes > 1024 && duration > 0.0 && speed_bytes > 0.0 {
                    let mbps = (speed_bytes * 8.0) / 1_000_000.0;
                    let mbs = speed_bytes / 1_048_576.0;
                    let upload = measure_upload(proxy, timeout_secs);
                    let (upload_mbps, upload_mbs) = match upload {
                        Some((u_mbps, u_mbs)) => (Some(u_mbps), Some(u_mbs)),
                        None => (None, None),
                    };
                    return Ok(SpeedResult {
                        bytes,
                        duration_secs: duration,
                        mbps,
                        mbs,
                        upload_mbps,
                        upload_mbs,
                        loaded_latency_ms,
                    });
                }
            }
        }
    }

    bail!("all speed test endpoints timed out or failed to transfer data")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_speed_result_calc() {
        let res = SpeedResult {
            bytes: 10_000_000,
            duration_secs: 2.0,
            mbps: 40.0,
            mbs: 5.0,
            upload_mbps: Some(15.0),
            upload_mbs: Some(1.875),
            loaded_latency_ms: Some(42),
        };
        assert_eq!(res.bytes, 10_000_000);
        assert!((res.mbps - 40.0).abs() < f64::EPSILON);
        assert_eq!(res.loaded_latency_ms, Some(42));
    }
}
