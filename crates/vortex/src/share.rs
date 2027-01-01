use anyhow::{Result, anyhow, bail};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use vortex_core::crypto;
use vortex_core::model::{CoreEngine, Profile, ProfilePayloadKind};
use vortex_core::parser::{parse_any_str, singbox_outbound_from_str};
use vortex_core::xray::generate_xray_config;

/// Renders a compact terminal Unicode QR code for a profile share link.
#[cfg(feature = "qr")]
pub fn generate_qr(data: &str) -> Result<String> {
    use qrcode::QrCode;
    use qrcode::render::unicode;
    let code = QrCode::new(data.as_bytes()).map_err(|e| anyhow!("QR generation failed: {e}"))?;
    Ok(code.render::<unicode::Dense1x2>().quiet_zone(false).build())
}

#[cfg(not(feature = "qr"))]
pub fn generate_qr(_data: &str) -> Result<String> {
    bail!("QR support disabled in this build (rebuild with --features qr)")
}

/// Decodes a QR code payload from raw image bytes (PNG/JPEG).
#[cfg(feature = "qr")]
pub fn decode_qr_bytes(bytes: &[u8]) -> Result<String> {
    let dyn_img =
        image::load_from_memory(bytes).map_err(|e| anyhow!("failed to decode image bytes: {e}"))?;
    let mut prepared = rqrr::PreparedImage::prepare(dyn_img.to_luma8());
    for grid in prepared.detect_grids() {
        let mut out = Vec::new();
        if grid.decode_to(&mut out).is_ok() && !out.is_empty() {
            return Ok(String::from_utf8_lossy(&out).to_string());
        }
    }
    bail!("no QR code detected in image")
}

#[cfg(not(feature = "qr"))]
pub fn decode_qr_bytes(_bytes: &[u8]) -> Result<String> {
    bail!("QR decoding disabled in this build (rebuild with --features qr)")
}

/// Decodes a QR image file using pure-Rust `rqrr`, falling back to `zbarimg`.
pub fn scan_qr_file(path: &Path) -> Result<String> {
    if let Ok(bytes) = fs::read(path)
        && let Ok(decoded) = decode_qr_bytes(&bytes)
    {
        return Ok(decoded);
    }
    if let Ok(out) = Command::new("zbarimg")
        .args(["-q", "--raw", "--"])
        .arg(path)
        .output()
        && out.status.success()
    {
        let content = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !content.is_empty() {
            return Ok(content);
        }
    }
    bail!("no QR code detected in {}", path.display())
}

/// Parses one or more profiles from a QR image file via `parse_any_str`.
pub fn parse_qr_image(path: &Path) -> Result<Vec<Profile>> {
    let content = scan_qr_file(path)?;
    parse_any_str(&content).map_err(|e| anyhow!("{e}"))
}

/// Reads an image from the Wayland/X11 clipboard and decodes a QR payload from it.
pub fn scan_clipboard_qr() -> Result<String> {
    let bytes = if let Ok(out) = Command::new("wl-paste").args(["-t", "image/png"]).output()
        && out.status.success()
        && !out.stdout.is_empty()
    {
        out.stdout
    } else if let Ok(out) = Command::new("xclip")
        .args(["-selection", "clipboard", "-t", "image/png", "-o"])
        .output()
        && out.status.success()
        && !out.stdout.is_empty()
    {
        out.stdout
    } else {
        bail!("no PNG image found on clipboard (requires wl-paste or xclip)");
    };
    decode_qr_bytes(&bytes)
}

/// Emits an OSC 52 escape sequence to `/dev/tty` so clipboard copy works over SSH and pure TTYs.
pub fn osc52_copy(text: &str) -> Result<()> {
    use base64::Engine as _;
    use std::io::Write as _;
    // Standard terminals cap OSC 52 payloads at ~100 KB base64 (~74,994 raw bytes).
    if text.len() > 74_994 {
        bail!("payload exceeds OSC 52 clipboard limit");
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
    let seq = if std::env::var_os("TMUX").is_some() {
        format!("\x1bPtmux;\x1b\x1b]52;c;{encoded}\x07\x1b\\")
    } else {
        format!("\x1b]52;c;{encoded}\x07")
    };
    let mut tty = fs::OpenOptions::new().write(true).open("/dev/tty")?;
    tty.write_all(seq.as_bytes())?;
    tty.flush()?;
    Ok(())
}

/// Copies text to the Wayland/X11 clipboard without shell interpolation,
/// also emitting OSC 52 so copy works over SSH and pure TTY sessions.
pub fn copy_to_clipboard(text: &str) -> Result<()> {
    let try_cmd = |mut cmd: Command| -> Result<()> {
        use std::io::Write as _;
        let mut child = cmd
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(text.as_bytes())?;
        }
        let status = child.wait()?;
        if status.success() {
            Ok(())
        } else {
            bail!("clipboard helper exited with {status}")
        }
    };

    let mut wl = Command::new("wl-copy");
    wl.arg("--");
    let native_ok = try_cmd(wl).is_ok()
        || {
            let mut xc = Command::new("xclip");
            xc.args(["-selection", "clipboard"]);
            try_cmd(xc).is_ok()
        }
        || {
            let mut xs = Command::new("xsel");
            xs.args(["--clipboard", "--input"]);
            try_cmd(xs).is_ok()
        };

    let osc_ok = osc52_copy(text).is_ok();
    if native_ok || osc_ok {
        return Ok(());
    }

    bail!("no clipboard tool available (install wl-clipboard, xclip, or xsel)")
}

/// Exports a profile configuration atomically with `0o600` permissions.
pub fn export_to_file_in(p: &Profile, dir: &Path) -> Result<PathBuf> {
    crypto::validate_safe_id(&p.id)?;
    let (ext, content) = if p.payload_kind == ProfilePayloadKind::CustomConfig {
        ("json", p.data.clone())
    } else if p.effective_engine() == CoreEngine::Xray {
        if let Ok(cfg) = generate_xray_config(p, "vx0", 1080, 54321, None, false) {
            ("json", serde_json::to_string_pretty(&cfg)?)
        } else {
            ("txt", p.data.clone())
        }
    } else if let Ok((_, ob, _, _)) = singbox_outbound_from_str(&p.data) {
        ("json", serde_json::to_string_pretty(&ob)?)
    } else {
        ("txt", p.data.clone())
    };

    let target = dir.join(format!("vortex-{}.{ext}", p.id));
    crypto::atomic_write_mode(&target, content.as_bytes(), 0o600)?;
    Ok(target)
}

pub fn export_to_file(p: &Profile) -> Result<PathBuf> {
    export_to_file_in(p, &crypto::user_home_dir())
}

/// Structured key/value metadata summary for TUI panels and modals.
pub fn details(p: &Profile) -> Vec<(&'static str, String)> {
    let mut v: Vec<(&'static str, String)> = vec![
        ("engine", p.effective_engine().as_str().to_string()),
        ("payload", p.payload_kind.label().to_string()),
        ("transport", p.display_transport()),
        ("security", p.display_security()),
    ];
    if let Some(port) = p.port {
        v.push(("port", port.to_string()));
    }
    if let Some(sni) = &p.sni {
        v.push(("sni", sni.clone()));
    }
    if let Some(alpn) = &p.alpn {
        v.push(("alpn", alpn.clone()));
    }
    if let Some(obfs) = &p.obfs {
        v.push(("obfs", obfs.clone()));
    }
    if let Some(flow) = p.flow.as_deref().filter(|s| !s.is_empty()) {
        v.push(("flow", flow.to_string()));
    }
    if let Some(pq) = &p.post_quantum {
        v.push(("encryption", pq.clone()));
    }
    if let Some(frag) = &p.fragment {
        v.push(("fragment", frag.clone()));
    }
    if p.sni.is_none()
        && !p.data.is_empty()
        && !p.data.trim_start().starts_with('<')
        && p.kind.is_singbox()
        && let Ok((_, ob, _, _)) = singbox_outbound_from_str(&p.data)
    {
        if let Some(x) = ob["flow"].as_str().filter(|s| !s.is_empty()) {
            v.push(("flow", x.to_string()));
        }
        if let Some(x) = ob["method"].as_str().filter(|s| !s.is_empty()) {
            v.push(("cipher", x.to_string()));
        }
    }
    let mut seen = HashSet::new();
    v.retain(|(k, _)| seen.insert(*k));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use vortex_core::model::Kind;

    #[cfg(feature = "qr")]
    #[test]
    fn generates_terminal_qr() {
        let qr = generate_qr("vless://u@example.com:443?security=reality#Frankfurt").unwrap();
        assert!(qr.lines().count() > 10);
    }

    #[test]
    fn exports_valid_json_with_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = Profile::new(
            "test-export-node",
            "Test Export",
            Kind::Vless,
            "1.2.3.4:443",
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=example.com#Node",
        );
        let path = export_to_file_in(&p, dir.path()).unwrap();
        let val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(val["type"], "vless");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
