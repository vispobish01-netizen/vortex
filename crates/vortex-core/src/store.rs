use anyhow::{anyhow, bail, Result};
use serde_json::Value;
use std::{
    collections::HashSet,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

pub use crate::model::{
    CoreEngine, Kind, OperationalMode, Profile, ProfilePayloadKind, Security, Subscription,
    Transport,
};

// ───────────────────────── storage facade ─────────────────────────

pub fn user_home() -> PathBuf {
    crate::crypto::user_home_dir()
}

pub fn ensure_dirs() -> Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        let _ = fs::create_dir_all(crate::tunnel::RUN);
        let _ = fs::set_permissions(crate::tunnel::RUN, fs::Permissions::from_mode(0o755));
        crate::crypto::repair_user_tree_ownership(&crate::crypto::user_config_dir());
        crate::crypto::repair_user_tree_ownership(&crate::crypto::user_data_dir());
    }
    crate::storage::ensure_dirs()?;
    Ok(())
}

pub fn load_all() -> Vec<Profile> {
    crate::storage::load_all()
}

pub fn save(p: &Profile) -> Result<()> {
    crate::storage::save_profile(p).map_err(|e| anyhow!("{e}"))
}

pub fn remove(id: &str) -> Result<()> {
    crate::storage::remove(id).map_err(|e| anyhow!("{e}"))
}

pub fn rename(id: &str, name: &str) -> Result<()> {
    crate::storage::rename(id, name).map_err(|e| anyhow!("{e}"))
}

pub fn set_last(id: &str) {
    crate::storage::set_last(id);
}

pub fn last() -> Option<String> {
    crate::storage::last()
}

// ───────────────────────── subscriptions facade ─────────────────────────

pub fn load_subs() -> Vec<Subscription> {
    crate::storage::load_subs()
}

pub fn sub_name_from_url(url_str: &str) -> (String, String) {
    crate::storage::sub_name_from_url(url_str)
}

pub fn add_sub(url: &str, name_hint: Option<&str>) -> Result<(Subscription, usize)> {
    crate::storage::add_sub(url, name_hint).map_err(|e| anyhow!("{e}"))
}

pub fn update_sub(id_or_url: &str) -> Result<(Subscription, usize)> {
    crate::storage::update_sub(id_or_url).map_err(|e| anyhow!("{e}"))
}

pub fn update_all_subs() -> Result<Vec<(String, Result<usize>)>> {
    let res = crate::storage::update_all_subs().map_err(|e| anyhow!("{e}"))?;
    Ok(res
        .into_iter()
        .map(|(n, r)| (n, r.map_err(|e| anyhow!("{e}"))))
        .collect())
}

pub fn remove_sub(id_or_url: &str, purge_nodes: bool) -> Result<usize> {
    crate::storage::remove_sub(id_or_url, purge_nodes).map_err(|e| anyhow!("{e}"))
}

pub fn import(input: &str) -> Result<usize> {
    crate::storage::import(input).map_err(|e| anyhow!("{e}"))
}

pub fn import_str(input: &str) -> Result<usize> {
    crate::storage::import_str(input).map_err(|e| anyhow!("{e}"))
}

/// Build the sing-box outbound for a stored link or raw JSON outbound.
pub fn outbound(link: &str) -> Result<(Kind, Value, String, String)> {
    crate::parser::singbox_outbound_from_str(link).map_err(|e| anyhow!("{e}"))
}

// ───────────────────────── QR, clipboard & export ─────────────────────────

#[cfg(feature = "qr")]
pub fn generate_qr(data: &str) -> Result<String> {
    use qrcode::render::unicode;
    use qrcode::QrCode;
    let code = QrCode::new(data.as_bytes()).map_err(|e| anyhow!("QR generation failed: {e}"))?;
    Ok(code.render::<unicode::Dense1x2>().quiet_zone(false).build())
}

pub fn export_to_file_in(p: &Profile, dir: &Path) -> Result<PathBuf> {
    crate::crypto::validate_safe_id(&p.id)?;
    let (ext, content) = if p.payload_kind == ProfilePayloadKind::CustomConfig {
        ("json", p.data.clone())
    } else if p.effective_engine() == CoreEngine::Xray {
        if let Ok(cfg) = crate::xray::generate_xray_config(p, "vx0", 1080, 54321, None, false) {
            ("json", serde_json::to_string_pretty(&cfg)?)
        } else {
            ("txt", p.data.clone())
        }
    } else if let Ok((_, ob, _, _)) = outbound(&p.data) {
        ("json", serde_json::to_string_pretty(&ob)?)
    } else {
        ("txt", p.data.clone())
    };

    let filename = format!("vortex-{}.{}", p.id, ext);
    let target = dir.join(&filename);
    crate::crypto::atomic_write_mode(&target, content.as_bytes(), 0o600)?;
    Ok(target)
}

pub fn export_to_file(p: &Profile) -> Result<PathBuf> {
    export_to_file_in(p, &user_home())
}

pub fn copy_to_clipboard(text: &str) -> Result<()> {
    let try_cmd = |mut cmd: Command| -> Result<()> {
        let mut child = cmd
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin.write_all(text.as_bytes())?;
        }
        let status = child.wait()?;
        if status.success() {
            Ok(())
        } else {
            bail!("clipboard command failed")
        }
    };

    if unsafe { libc::geteuid() == 0 } {
        if let Ok(u) = std::env::var("SUDO_USER") {
            if !u.is_empty() && u != "root" && !u.starts_with('-') && !u.contains('/') {
                let mut cmd = Command::new("sudo");
                cmd.args(["-n", "-u", &u, "--", "wl-copy"]);
                if try_cmd(cmd).is_ok() {
                    return Ok(());
                }
            }
        }
    }

    if try_cmd(Command::new("wl-copy")).is_ok() {
        return Ok(());
    }

    let mut cmd = Command::new("xclip");
    cmd.args(["-selection", "clipboard"]);
    if try_cmd(cmd).is_ok() {
        return Ok(());
    }

    bail!("could not copy to clipboard (wl-copy or xclip needed)")
}

#[cfg(feature = "qr")]
pub fn decode_qr_bytes(bytes: &[u8]) -> Result<String> {
    if let Ok(dyn_img) = image::load_from_memory(bytes) {
        let img = dyn_img.to_luma8();
        let mut prepared = rqrr::PreparedImage::prepare(img);
        for grid in prepared.detect_grids() {
            let mut decoded = Vec::new();
            if grid.decode_to(&mut decoded).is_ok() && !decoded.is_empty() {
                let s = String::from_utf8_lossy(&decoded).trim().to_string();
                if !s.is_empty() {
                    return Ok(s);
                }
            }
        }
    }
    bail!("no QR code found in image")
}

#[cfg(feature = "qr")]
pub fn scan_qr_file(path: &Path) -> Result<String> {
    if let Ok(bytes) = fs::read(path) {
        if let Ok(decoded) = decode_qr_bytes(&bytes) {
            return Ok(decoded);
        }
    }
    if let Ok(out) = Command::new("zbarimg")
        .args(["-q", "--raw", "--"])
        .arg(path)
        .output()
    {
        if out.status.success() {
            let res = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !res.is_empty() {
                return Ok(res);
            }
        }
    }
    bail!("no QR code found in {}", path.display())
}

#[cfg(feature = "qr")]
pub fn scan_clipboard_qr() -> Result<String> {
    let get_img = || -> Option<Vec<u8>> {
        if unsafe { libc::geteuid() == 0 } {
            if let Ok(u) = std::env::var("SUDO_USER") {
                if !u.is_empty() && u != "root" && !u.starts_with('-') && !u.contains('/') {
                    if let Ok(o) = Command::new("sudo")
                        .args(["-n", "-u", &u, "--", "wl-paste", "--type", "image/png"])
                        .output()
                    {
                        if o.status.success() && !o.stdout.is_empty() {
                            return Some(o.stdout);
                        }
                    }
                }
            }
        }
        if let Ok(o) = Command::new("wl-paste")
            .args(["--type", "image/png"])
            .output()
        {
            if o.status.success() && !o.stdout.is_empty() {
                return Some(o.stdout);
            }
        }
        None
    };

    let bytes = get_img().ok_or_else(|| anyhow!("no image in clipboard"))?;
    decode_qr_bytes(&bytes)
}

/// Human-readable facts about a profile (engine, payload, transport, security, endpoint…) for UI/CLI.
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
    if let Some(flow) = &p.flow {
        if !flow.is_empty() {
            v.push(("flow", flow.clone()));
        }
    }
    if let Some(pq) = &p.post_quantum {
        v.push(("encryption", pq.clone()));
    }
    if let Some(frag) = &p.fragment {
        v.push(("fragment", frag.clone()));
    }
    if p.kind.is_singbox() {
        if let Ok((_, ob, _, _)) = outbound(&p.data) {
            if let Some(x) = ob["flow"].as_str().filter(|s| !s.is_empty()) {
                v.push(("flow", x.to_string()));
            }
            if let Some(x) = ob["method"].as_str().filter(|s| !s.is_empty()) {
                v.push(("cipher", x.to_string()));
            }
        }
    }
    let mut seen = HashSet::new();
    v.retain(|(k, _)| seen.insert(*k));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose as b, Engine};

    #[test]
    fn vless_reality() {
        let l = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=www.google.com&fp=chrome&pbk=PUBKEY&sid=ab12&flow=xtls-rprx-vision&type=tcp#My%20Node";
        let (k, o, n, s) = outbound(l).unwrap();
        assert_eq!(k, Kind::Vless);
        assert_eq!(n, "My Node");
        assert_eq!(s, "example.com:443");
        assert_eq!(o["tls"]["reality"]["public_key"], "PUBKEY");
        assert_eq!(o["flow"], "xtls-rprx-vision");
    }

    #[test]
    fn vless_ws() {
        let l = "vless://u@h.io:443?security=tls&type=ws&path=%2Fws%3Fed%3D2048&host=cdn.h.io&sni=cdn.h.io#x";
        let (_, o, _, _) = outbound(l).unwrap();
        assert_eq!(o["transport"]["path"], "/ws");
        assert_eq!(o["transport"]["max_early_data"], 2048);
        assert_eq!(o["transport"]["headers"]["Host"], "cdn.h.io");
    }

    #[test]
    fn vmess_json() {
        let j = r#"{"v":"2","ps":"vm","add":"1.2.3.4","port":"443","id":"uuid","aid":"0","net":"ws","host":"a.b","path":"/p","tls":"tls","sni":"a.b"}"#;
        let l = format!("vmess://{}", b::STANDARD.encode(j));
        let (k, o, n, _) = outbound(&l).unwrap();
        assert_eq!(k, Kind::Vmess);
        assert_eq!(n, "vm");
        assert_eq!(o["transport"]["type"], "ws");
        assert_eq!(o["tls"]["server_name"], "a.b");
    }

    #[test]
    fn test_outbound_json_format() {
        let j = r#"{"type":"vless","tag":"vless-node","server":"1.2.3.4","server_port":443,"uuid":"12345"}"#;
        let (k, o, n, s) = outbound(j).unwrap();
        assert_eq!(k, Kind::Vless);
        assert_eq!(n, "vless-node");
        assert_eq!(s, "1.2.3.4:443");
        assert_eq!(o["tag"], "proxy");
        assert_eq!(o["type"], "vless");
    }

    #[test]
    fn ss_forms() {
        let ui = b::URL_SAFE_NO_PAD.encode("aes-256-gcm:secret");
        let (_, o, n, _) = outbound(&format!("ss://{ui}@9.9.9.9:8388#Hi")).unwrap();
        assert_eq!(o["method"], "aes-256-gcm");
        assert_eq!(n, "Hi");
        let whole = b::STANDARD.encode("chacha20-ietf-poly1305:pw@h.io:1234");
        let (_, o, _, s) = outbound(&format!("ss://{whole}")).unwrap();
        assert_eq!(o["password"], "pw");
        assert_eq!(s, "h.io:1234");
    }

    #[test]
    fn hysteria2() {
        let l = "hy2://pass@h.io:443?sni=h.io&insecure=1&obfs=salamander&obfs-password=xx#H";
        let (k, o, _, _) = outbound(l).unwrap();
        assert_eq!(k, Kind::Hy2);
        assert_eq!(o["obfs"]["password"], "xx");
        assert_eq!(o["tls"]["insecure"], true);
        let (_, o, _, _) = outbound("hysteria2://p@h.io:443?mport=20000-30000,40000").unwrap();
        assert_eq!(o["server_ports"][0], "20000:30000");
        assert_eq!(o["server_ports"][1], "40000:40000");
    }

    #[test]
    fn trojan_and_tuic() {
        let (_, o, _, _) = outbound("trojan://pw:extra@h.io:443?sni=h.io#T").unwrap();
        assert_eq!(o["tls"]["enabled"], true);
        assert_eq!(o["password"], "pw:extra");
        let (k, o, _, _) =
            outbound("tuic://uid:pw@h.io:443?congestion_control=bbr&alpn=h3#U").unwrap();
        assert_eq!(k, Kind::Tuic);
        assert_eq!(o["tls"]["alpn"][0], "h3");
    }

    #[test]
    fn test_padded_tags() {
        let kinds = [
            Kind::Vless,
            Kind::Vmess,
            Kind::Trojan,
            Kind::Ss,
            Kind::Hy2,
            Kind::Tuic,
            Kind::AnyTls,
            Kind::Xray,
        ];
        for k in kinds {
            assert_eq!(k.padded_tag().len(), 6);
        }
    }

    #[cfg(feature = "qr")]
    #[test]
    fn test_generate_qr() {
        let link = "vless://u@example.com:443?security=reality#Frankfurt";
        let qr = generate_qr(link).unwrap();
        assert!(!qr.is_empty());
        assert!(qr.lines().count() > 10);
    }

    #[test]
    fn test_export_to_file_produces_valid_json() {
        let dir = std::env::temp_dir().join(format!("vortex_export_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = Profile::new(
            "test-export-node",
            "Test Export",
            Kind::Vless,
            "1.2.3.4:443",
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=example.com#Node",
        );
        let export_path = export_to_file_in(&p, &dir).unwrap();
        let raw = fs::read_to_string(&export_path).unwrap();
        let val: serde_json::Value = serde_json::from_str(&raw).expect("export must be valid JSON");
        assert_eq!(val["type"], "vless");
        let mode = fs::metadata(&export_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }
}
