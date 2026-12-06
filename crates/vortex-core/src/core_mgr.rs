use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tracing::{info, warn};

use crate::crypto::{atomic_write_mode, fix_file_ownership, user_data_dir};
use crate::xray::install::SemVer;

pub const SINGBOX_RELEASES_API: &str = "https://api.github.com/repos/SagerNet/sing-box/releases";

pub const RULESET_FILES: &[(&str, &str)] = &[
    (
        "geoip-ir.srs",
        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs",
    ),
    (
        "geoip-cn.srs",
        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
    ),
    (
        "geosite-ir.srs",
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-ir.srs",
    ),
];

pub fn singbox_data_dir() -> PathBuf {
    if unsafe { libc::geteuid() == 0 } {
        return PathBuf::from("/var/lib/vortex/cores/sing-box");
    }
    user_data_dir().join("sing-box")
}

pub fn singbox_current_symlink() -> PathBuf {
    singbox_data_dir().join("current")
}

pub fn managed_singbox_release_binary() -> PathBuf {
    singbox_current_symlink().join("sing-box")
}

pub fn rules_dir() -> PathBuf {
    user_data_dir().join("rules")
}

pub fn cached_ruleset_path(tag: &str) -> Option<PathBuf> {
    let filename = if tag.ends_with(".srs") {
        tag.to_string()
    } else {
        format!("{tag}.srs")
    };
    let p = rules_dir().join(filename);
    if p.is_file() && fs::metadata(&p).map(|m| m.len() > 32).unwrap_or(false) {
        Some(p)
    } else {
        None
    }
}

pub fn target_singbox_arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("linux-amd64"),
        "aarch64" => Ok("linux-arm64"),
        other => bail!("Unsupported CPU architecture for sing-box download: {other}"),
    }
}

#[derive(Debug, Clone)]
pub struct SingBoxReleaseInfo {
    pub tag: String,
    pub semver: SemVer,
    pub tarball_name: String,
    pub tarball_url: String,
    pub expected_sha256: Option<String>,
    pub sha256_url: Option<String>,
}

fn curl_fetch_bytes(url: &str, timeout_secs: u64, headers: &[&str]) -> Result<Vec<u8>> {
    let t = timeout_secs.to_string();
    let run = |proxy: Option<&str>| {
        let mut cmd = Command::new("curl");
        cmd.args([
            "-fsSL",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
            "--noproxy",
            "127.0.0.1,localhost,::1",
            "--max-time",
            &t,
            "-A",
            "vortex/0.4",
        ]);
        for h in headers {
            cmd.args(["-H", h]);
        }
        if let Some(p) = proxy {
            cmd.args(["-x", p]);
        }
        cmd.arg("--").arg(url).output()
    };

    let mut out = run(None).context("Failed to execute curl")?;
    if !out.status.success() && crate::tunnel::is_local_proxy_listening() {
        let proxy_url = format!("socks5h://127.0.0.1:{}", crate::tunnel::PROXY_PORT);
        if let Ok(retry) = run(Some(&proxy_url)) {
            if retry.status.success() {
                out = retry;
            }
        }
    }

    if !out.status.success() {
        bail!(
            "HTTP fetch failed ({}): {}",
            url,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

fn parse_github_sha256_digest(asset: &serde_json::Value) -> Option<String> {
    let raw = asset.get("digest")?.as_str()?.trim();
    let hex = raw.strip_prefix("sha256:").unwrap_or(raw).trim();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn fetch_latest_singbox_release(api_url: Option<&str>) -> Result<SingBoxReleaseInfo> {
    let url = api_url.unwrap_or(SINGBOX_RELEASES_API);
    let raw = curl_fetch_bytes(url, 20, &["Accept: application/vnd.github.v3+json"])?;
    let releases: serde_json::Value =
        serde_json::from_slice(&raw).context("Invalid GitHub releases JSON")?;
    let array = releases
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("GitHub API did not return releases array"))?;

    let arch = target_singbox_arch()?;
    let arch_suffix = format!("-{arch}.tar.gz");
    let mut parsed = Vec::new();

    for rel in array {
        if rel["draft"].as_bool() == Some(true) || rel["prerelease"].as_bool() == Some(true) {
            continue;
        }
        let Some(tag) = rel["tag_name"].as_str() else {
            continue;
        };
        let Some(semver) = SemVer::parse(tag) else {
            continue;
        };
        let Some(assets) = rel["assets"].as_array() else {
            continue;
        };

        let mut tar_name: Option<String> = None;
        let mut tar_url: Option<String> = None;
        let mut expected_sha256: Option<String> = None;

        for a in assets {
            let name = a["name"].as_str().unwrap_or("");
            let dl = a["browser_download_url"].as_str().unwrap_or("");
            if name.starts_with("sing-box-") && name.ends_with(&arch_suffix) {
                tar_name = Some(name.to_string());
                tar_url = Some(dl.to_string());
                expected_sha256 = parse_github_sha256_digest(a);
                break;
            }
        }

        let (Some(tn), Some(tu)) = (tar_name, tar_url) else {
            continue;
        };

        // Match ONLY a checksum file for this exact tarball or a multi-file manifest
        let exact_sha_name = format!("{tn}.sha256");
        let sha_url = assets.iter().find_map(|a| {
            let name = a["name"].as_str().unwrap_or("");
            let dl = a["browser_download_url"].as_str().unwrap_or("");
            if name == exact_sha_name
                || name.eq_ignore_ascii_case("sha256sums")
                || name.eq_ignore_ascii_case("sha256sums.txt")
                || name.eq_ignore_ascii_case("checksums.txt")
            {
                Some(dl.to_string())
            } else {
                None
            }
        });

        parsed.push(SingBoxReleaseInfo {
            tag: tag.to_string(),
            semver,
            tarball_name: tn,
            tarball_url: tu,
            expected_sha256,
            sha256_url: sha_url,
        });
    }

    if parsed.is_empty() {
        bail!("No stable sing-box release found for {arch}");
    }

    parsed.sort_by(|a, b| b.semver.cmp(&a.semver));
    Ok(parsed.remove(0))
}

fn verify_sha256_hex(tar_bytes: &[u8], expected_hex: &str) -> Result<()> {
    let exp = expected_hex.trim().to_ascii_lowercase();
    if exp.len() != 64 || !exp.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Invalid expected SHA256 digest format");
    }
    let mut hasher = Sha256::new();
    hasher.update(tar_bytes);
    let actual = format!("{:x}", hasher.finalize());
    if actual != exp {
        bail!("sing-box SHA256 mismatch: expected {exp}, got {actual}");
    }
    info!("sing-box SHA256 checksum verified: {actual}");
    Ok(())
}

fn verify_singbox_tar_sha256(tar_bytes: &[u8], tar_name: &str, checksum_txt: &str) -> Result<()> {
    let expected = checksum_txt.lines().find_map(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if (parts.len() >= 2 && parts[1].trim_start_matches('*').ends_with(tar_name))
            || (parts.len() == 1
                && parts[0].len() == 64
                && parts[0].bytes().all(|b| b.is_ascii_hexdigit()))
        {
            Some(parts[0].trim().to_ascii_lowercase())
        } else {
            None
        }
    });

    let Some(exp) = expected else {
        bail!("Checksum manifest did not contain an entry for '{tar_name}'");
    };
    verify_sha256_hex(tar_bytes, &exp)
}

pub fn switch_singbox_symlink(version_tag: &str) -> Result<()> {
    if SemVer::parse(version_tag).is_none() {
        bail!("Invalid sing-box version tag '{version_tag}'");
    }
    let base = singbox_data_dir();
    let target = base.join(version_tag);
    if !target.exists() {
        bail!("sing-box version directory {:?} does not exist", target);
    }
    let current = singbox_current_symlink();
    let tmp = base.join(format!(".current_tmp_{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(&target, &tmp)?;
    fs::rename(&tmp, &current)?;
    fix_file_ownership(&current);
    Ok(())
}

pub fn install_singbox(target: Option<SingBoxReleaseInfo>) -> Result<String> {
    let rel = match target {
        Some(r) => r,
        None => fetch_latest_singbox_release(None)?,
    };

    if SemVer::parse(&rel.tag).is_none() {
        bail!("Invalid sing-box release tag '{}'", rel.tag);
    }

    let base_dir = singbox_data_dir();
    fs::create_dir_all(&base_dir)?;
    fix_file_ownership(&base_dir);

    let version_dir = base_dir.join(&rel.tag);
    if version_dir.join("sing-box").is_file() {
        switch_singbox_symlink(&rel.tag)?;
        sync_managed_bin_copy(&version_dir.join("sing-box"))?;
        return Ok(rel.tag);
    }

    info!("Downloading sing-box {} from {}", rel.tag, rel.tarball_url);
    let tar_bytes = curl_fetch_bytes(&rel.tarball_url, 90, &[])?;

    // Fail-closed SHA256 integrity verification
    if let Some(ref digest_hex) = rel.expected_sha256 {
        verify_sha256_hex(&tar_bytes, digest_hex)?;
    } else if let Some(ref sha_url) = rel.sha256_url {
        let chk_bytes = curl_fetch_bytes(sha_url, 20, &[])
            .context("Failed to download sing-box SHA256 checksum file")?;
        let chk_str = String::from_utf8_lossy(&chk_bytes);
        verify_singbox_tar_sha256(&tar_bytes, &rel.tarball_name, &chk_str)?;
    } else if std::env::var("VORTEX_ALLOW_UNVERIFIED_SINGBOX").as_deref() == Ok("1") {
        warn!(
            "Installing sing-box {} without SHA256 verification (VORTEX_ALLOW_UNVERIFIED_SINGBOX=1)",
            rel.tag
        );
    } else {
        bail!(
            "Upstream sing-box release {} provides no SHA256 digest or checksum asset. \
             Install sing-box via your OS package manager (e.g. `sudo pacman -S sing-box`), \
             or set VORTEX_ALLOW_UNVERIFIED_SINGBOX=1 to override.",
            rel.tag
        );
    }

    let tmp_dir = base_dir.join(format!(".tmp_sb_{}_{}", rel.tag, std::process::id()));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    fs::create_dir_all(&tmp_dir)?;

    let tmp_tar = tmp_dir.join(&rel.tarball_name);
    fs::write(&tmp_tar, &tar_bytes)?;

    let status = Command::new("tar")
        .arg("-xzf")
        .arg(&tmp_tar)
        .arg("-C")
        .arg(&tmp_dir)
        .status()
        .context("Failed to execute `tar`")?;
    let _ = fs::remove_file(&tmp_tar);

    if !status.success() {
        let _ = fs::remove_dir_all(&tmp_dir);
        bail!("Failed to extract sing-box tarball (status: {status})");
    }

    let extracted_bin = find_extracted_singbox(&tmp_dir).ok_or_else(|| {
        let _ = fs::remove_dir_all(&tmp_dir);
        anyhow::anyhow!("Extracted archive did not contain 'sing-box' binary")
    })?;

    let final_bin = tmp_dir.join("sing-box");
    if extracted_bin != final_bin {
        fs::rename(&extracted_bin, &final_bin)?;
    }
    fs::set_permissions(&final_bin, fs::Permissions::from_mode(0o755))?;
    fix_file_ownership(&final_bin);

    if version_dir.exists() {
        let _ = fs::remove_dir_all(&version_dir);
    }
    fs::rename(&tmp_dir, &version_dir)?;
    fix_file_ownership(&version_dir);
    switch_singbox_symlink(&rel.tag)?;
    sync_managed_bin_copy(&version_dir.join("sing-box"))?;

    Ok(rel.tag)
}

fn find_extracted_singbox(root: &Path) -> Option<PathBuf> {
    let direct = root.join("sing-box");
    if direct.is_file() {
        return Some(direct);
    }
    for entry in fs::read_dir(root).ok()?.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let candidate = p.join("sing-box");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Atomically installs the managed sing-box copy using write-temp + rename
/// so replacing a currently running binary never fails with `ETXTBSY`.
fn sync_managed_bin_copy(src: &Path) -> Result<()> {
    if unsafe { libc::geteuid() == 0 } {
        return Ok(());
    }
    let dst = crate::privilege::managed_singbox_path();
    let Some(parent) = dst.parent() else {
        bail!("Invalid managed sing-box destination path");
    };
    fs::create_dir_all(parent)?;
    fix_file_ownership(parent);

    let tmp = parent.join(format!(".sing-box.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    fs::copy(src, &tmp)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
    fix_file_ownership(&tmp);
    fs::rename(&tmp, &dst)?;
    fix_file_ownership(&dst);
    Ok(())
}

/// Rolls back to the highest installed sing-box version strictly older than the active version.
pub fn rollback_singbox() -> Result<String> {
    let base = singbox_data_dir();
    if !base.exists() {
        bail!("No managed sing-box installations found in {:?}", base);
    }
    let mut versions = Vec::new();
    for entry in fs::read_dir(&base)?.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "current" || name.starts_with('.') {
            continue;
        }
        if entry.path().is_dir() && entry.path().join("sing-box").is_file() {
            if let Some(v) = SemVer::parse(&name) {
                versions.push(v);
            }
        }
    }
    if versions.len() < 2 {
        bail!("Cannot rollback: fewer than two managed sing-box versions installed");
    }
    versions.sort_by(|a, b| b.cmp(a));
    let current_raw = resolve_installed_singbox_version().unwrap_or_default();
    let current_ver = SemVer::parse(&current_raw);
    let prev = if let Some(ref cur) = current_ver {
        versions.iter().find(|v| v < &cur)
    } else {
        versions.iter().find(|v| v.raw != current_raw)
    }
    .ok_or_else(|| anyhow::anyhow!("No older sing-box version found"))?;
    switch_singbox_symlink(&prev.raw)?;
    sync_managed_bin_copy(&managed_singbox_release_binary())?;
    Ok(prev.raw.clone())
}

pub fn resolve_installed_singbox_version() -> Option<String> {
    let link = singbox_current_symlink();
    if let Ok(target) = fs::read_link(&link) {
        if let Some(name) = target.file_name() {
            return Some(name.to_string_lossy().to_string());
        }
    }
    None
}

/// Downloads and caches `.srs` binary rule-sets locally under `~/.local/share/vortex/rules/`.
pub fn refresh_rulesets() -> Result<Vec<String>> {
    let dir = rules_dir();
    fs::create_dir_all(&dir)?;
    fix_file_ownership(&dir);

    let mut updated = Vec::new();
    for (filename, url) in RULESET_FILES {
        match curl_fetch_bytes(url, 30, &[]) {
            Ok(bytes) if bytes.len() > 32 => {
                let dst = dir.join(filename);
                atomic_write_mode(&dst, &bytes, 0o644)?;
                fix_file_ownership(&dst);
                updated.push((*filename).to_string());
            }
            Ok(_) => warn!("Downloaded ruleset {} was unexpectedly small", filename),
            Err(e) => warn!("Failed to update ruleset {}: {e}", filename),
        }
    }
    if updated.is_empty() {
        bail!("Failed to update any .srs rule-sets (check internet/proxy connectivity)");
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_singbox_tar_sha256_fail_closed() {
        let payload = b"vortex sing-box tarball bytes";
        let mut hasher = Sha256::new();
        hasher.update(payload);
        let hex = format!("{:x}", hasher.finalize());
        let txt = format!("{hex}  sing-box-1.14.6-linux-amd64.tar.gz\n");
        assert!(
            verify_singbox_tar_sha256(payload, "sing-box-1.14.6-linux-amd64.tar.gz", &txt).is_ok()
        );
        // Mismatch must fail
        assert!(
            verify_singbox_tar_sha256(b"bad", "sing-box-1.14.6-linux-amd64.tar.gz", &txt).is_err()
        );
        // Missing filename entry must fail closed (never silently succeed)
        assert!(
            verify_singbox_tar_sha256(payload, "sing-box-1.14.6-linux-arm64.tar.gz", &txt).is_err()
        );
    }

    #[test]
    fn test_parse_github_sha256_digest() {
        let asset = serde_json::json!({
            "digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        });
        assert_eq!(
            parse_github_sha256_digest(&asset).as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        let bad = serde_json::json!({"digest": "sha256:short"});
        assert!(parse_github_sha256_digest(&bad).is_none());
    }
}
