use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tracing::{info, warn};

use crate::crypto::{fix_file_ownership, user_data_dir};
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
    (
        "geosite-category-ads-all.srs",
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
    ),
];

pub fn singbox_data_dir() -> PathBuf {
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

pub fn target_singbox_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "linux-arm64",
        _ => "linux-amd64",
    }
}

#[derive(Debug, Clone)]
pub struct SingBoxReleaseInfo {
    pub tag: String,
    pub semver: SemVer,
    pub tarball_name: String,
    pub tarball_url: String,
    pub sha256_url: Option<String>,
}

fn curl_fetch_bytes(url: &str, timeout_secs: u64, headers: &[&str]) -> Result<Vec<u8>> {
    let t = timeout_secs.to_string();
    let run = |proxy: Option<&str>| {
        let mut cmd = Command::new("curl");
        cmd.args(["-fsSL", "--max-time", &t, "-A", "vortex/0.4"]);
        for h in headers {
            cmd.args(["-H", h]);
        }
        if let Some(p) = proxy {
            cmd.args(["-x", p]);
        }
        cmd.arg(url).output()
    };

    let mut out = run(None).context("Failed to execute curl")?;
    if !out.status.success()
        && std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], crate::tunnel::PROXY_PORT)),
            std::time::Duration::from_millis(80),
        )
        .is_ok()
    {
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

pub fn fetch_latest_singbox_release(api_url: Option<&str>) -> Result<SingBoxReleaseInfo> {
    let url = api_url.unwrap_or(SINGBOX_RELEASES_API);
    let raw = curl_fetch_bytes(url, 20, &["Accept: application/vnd.github.v3+json"])?;
    let releases: serde_json::Value =
        serde_json::from_slice(&raw).context("Invalid GitHub releases JSON")?;
    let array = releases
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("GitHub API did not return releases array"))?;

    let arch_suffix = format!("-{}.tar.gz", target_singbox_arch());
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

        let mut tar_name = None;
        let mut tar_url = None;
        let mut sha_url = None;

        for a in assets {
            let name = a["name"].as_str().unwrap_or("");
            let dl = a["browser_download_url"].as_str().unwrap_or("");
            if name.starts_with("sing-box-") && name.ends_with(&arch_suffix) {
                tar_name = Some(name.to_string());
                tar_url = Some(dl.to_string());
            } else if name.ends_with(".sha256")
                || name.eq_ignore_ascii_case("sha256sums")
                || name.eq_ignore_ascii_case("checksums.txt")
            {
                sha_url = Some(dl.to_string());
            }
        }

        if let (Some(tn), Some(tu)) = (tar_name, tar_url) {
            parsed.push(SingBoxReleaseInfo {
                tag: tag.to_string(),
                semver,
                tarball_name: tn,
                tarball_url: tu,
                sha256_url: sha_url,
            });
        }
    }

    if parsed.is_empty() {
        bail!(
            "No stable sing-box release found for {}",
            target_singbox_arch()
        );
    }

    parsed.sort_by(|a, b| b.semver.cmp(&a.semver));
    Ok(parsed.remove(0))
}

fn verify_singbox_tar_sha256(tar_bytes: &[u8], tar_name: &str, checksum_txt: &str) -> Result<()> {
    let expected = checksum_txt.lines().find_map(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if (parts.len() >= 2 && parts[1].ends_with(tar_name))
            || (parts.len() == 1 && parts[0].len() == 64)
        {
            Some(parts[0].trim().to_ascii_lowercase())
        } else {
            None
        }
    });

    if let Some(exp) = expected {
        let mut hasher = Sha256::new();
        hasher.update(tar_bytes);
        let actual = format!("{:x}", hasher.finalize());
        if actual != exp {
            bail!("sing-box SHA256 mismatch: expected {exp}, got {actual}");
        }
        info!("sing-box SHA256 checksum verified: {actual}");
    }
    Ok(())
}

pub fn switch_singbox_symlink(version_tag: &str) -> Result<()> {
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
    Ok(())
}

pub fn install_singbox(target: Option<SingBoxReleaseInfo>) -> Result<String> {
    let rel = match target {
        Some(r) => r,
        None => fetch_latest_singbox_release(None)?,
    };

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

    if let Some(ref sha_url) = rel.sha256_url {
        if let Ok(chk_bytes) = curl_fetch_bytes(sha_url, 20, &[]) {
            let chk_str = String::from_utf8_lossy(&chk_bytes);
            verify_singbox_tar_sha256(&tar_bytes, &rel.tarball_name, &chk_str)?;
        }
    }

    let tmp_dir = base_dir.join(format!(".tmp_sb_{}_{}", rel.tag, std::process::id()));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    fs::create_dir_all(&tmp_dir)?;

    let tmp_tar = tmp_dir.join(&rel.tarball_name);
    fs::write(&tmp_tar, &tar_bytes)?;

    let status = Command::new("tar")
        .args([
            "-xzf",
            &tmp_tar.to_string_lossy(),
            "-C",
            &tmp_dir.to_string_lossy(),
        ])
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

fn sync_managed_bin_copy(src: &Path) -> Result<()> {
    let dst = crate::privilege::managed_singbox_path();
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
        fix_file_ownership(parent);
    }
    fs::copy(src, &dst)?;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
    fix_file_ownership(&dst);
    Ok(())
}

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
        if entry.path().is_dir() {
            if let Some(v) = SemVer::parse(&name) {
                versions.push(v);
            }
        }
    }
    if versions.len() < 2 {
        bail!("Cannot rollback: fewer than two managed sing-box versions installed");
    }
    versions.sort_by(|a, b| b.cmp(a));
    let current = resolve_installed_singbox_version().unwrap_or_default();
    let prev = versions
        .iter()
        .find(|v| v.raw != current)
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
                let tmp = dir.join(format!(".{filename}.tmp.{}", std::process::id()));
                fs::write(&tmp, &bytes)?;
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
                fix_file_ownership(&tmp);
                fs::rename(&tmp, &dst)?;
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
    fn test_verify_singbox_tar_sha256() {
        let payload = b"vortex sing-box tarball bytes";
        let mut hasher = Sha256::new();
        hasher.update(payload);
        let hex = format!("{:x}", hasher.finalize());
        let txt = format!("{hex}  sing-box-1.14.6-linux-amd64.tar.gz\n");
        assert!(
            verify_singbox_tar_sha256(payload, "sing-box-1.14.6-linux-amd64.tar.gz", &txt).is_ok()
        );
        assert!(
            verify_singbox_tar_sha256(b"bad", "sing-box-1.14.6-linux-amd64.tar.gz", &txt).is_err()
        );
    }
}
