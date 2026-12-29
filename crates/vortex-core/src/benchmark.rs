use crate::error::{Result, VortexError};
use crate::http::HttpRequest;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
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
    let body = vec![b'0'; payload_size];
    let mut req = HttpRequest::get("https://speed.cloudflare.com/__up");
    req.timeout = Duration::from_secs(timeout_secs.max(4));
    req.proxy = proxy;
    req.discard_body = true;
    req.https_only = true;
    req.write_out = Some("%{time_total}:%{speed_upload}");
    req.extra_args = &["-X", "POST", "--data-binary", "@-"];
    let out = req.send_with_stdin(&body).ok()?;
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
    let mut req = HttpRequest::get("https://cp.cloudflare.com/generate_204");
    req.timeout = Duration::from_secs(3);
    req.proxy = proxy;
    req.discard_body = true;
    req.https_only = true;
    req.write_out = Some("%{time_total}");
    let start = Instant::now();
    let out = req.send().ok()?;
    if !out.status.success() {
        return None;
    }
    let ms = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<f64>()
        .map_or_else(
            |_| start.elapsed().as_millis().max(1) as u32,
            |s| (s * 1000.0).max(1.0) as u32,
        );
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

    let dl_timeout = Duration::from_secs(timeout_secs.max(2));

    for url in endpoints {
        let download_done = Arc::new(AtomicBool::new(false));
        let done_cl = download_done.clone();
        let proxy_clone = proxy.map(str::to_string);
        let lat_handle =
            std::thread::spawn(move || measure_loaded_latency(proxy_clone.as_deref(), &done_cl));

        let mut req = HttpRequest::get(url);
        req.timeout = dl_timeout;
        req.proxy = proxy;
        req.discard_body = true;
        req.https_only = true;
        req.write_out = Some("%{time_total}:%{size_download}:%{speed_download}");
        let out = req.send();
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
                let bytes: u64 = parts[1].parse::<f64>().map_or(0, |b| b as u64);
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

    Err(VortexError::Network(
        "all speed test endpoints timed out or failed to transfer data".to_string(),
    ))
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
