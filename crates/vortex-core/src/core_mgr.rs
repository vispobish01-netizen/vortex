use crate::core_install::{
    self, SemVer, active_symlink_version, core_data_dir, fetch_github_releases,
    parse_github_sha256_digest, rollback_core, verify_sha256_hex,
};
use crate::crypto::{atomic_write_mode, fix_file_ownership, user_data_dir};
use crate::error::{Result, ResultExt, VortexError};
use crate::http;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tracing::{info, warn};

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
    core_data_dir("sing-box")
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
    if p.is_file() && fs::metadata(&p).is_ok_and(|m| m.len() > 32) {
        Some(p)
    } else {
        None
    }
}

pub fn target_singbox_arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("linux-amd64"),
        "aarch64" => Ok("linux-arm64"),
        other => Err(VortexError::Backend(format!(
            "Unsupported CPU architecture for sing-box download: {other}"
        ))),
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
    http::fetch_bytes(url, Duration::from_secs(timeout_secs), headers)
}

pub fn fetch_latest_singbox_release(api_url: Option<&str>) -> Result<SingBoxReleaseInfo> {
    let url = api_url.unwrap_or(SINGBOX_RELEASES_API);
    let array = fetch_github_releases(url, Duration::from_secs(20))?;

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
        return Err(VortexError::Backend(format!(
            "No stable sing-box release found for {arch}"
        )));
    }

    parsed.sort_by(|a, b| b.semver.cmp(&a.semver));
    Ok(parsed.remove(0))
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
        return Err(VortexError::Backend(format!(
            "Checksum manifest did not contain an entry for '{tar_name}'"
        )));
    };
    verify_sha256_hex(tar_bytes, &exp)
}

pub fn switch_singbox_symlink(version_tag: &str) -> Result<()> {
    core_install::switch_current_symlink(&singbox_data_dir(), version_tag, "sing-box")
}

pub fn install_singbox(target: Option<SingBoxReleaseInfo>) -> Result<String> {
    let rel = match target {
        Some(r) => r,
        None => fetch_latest_singbox_release(None)?,
    };

    if SemVer::parse(&rel.tag).is_none() {
        return Err(VortexError::Backend(format!(
            "Invalid sing-box release tag '{}'",
            rel.tag
        )));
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
        let chk_bytes = curl_fetch_bytes(sha_url, 20, &[]).err_ctx(
            VortexError::Backend,
            "Failed to download sing-box SHA256 checksum file",
        )?;
        let chk_str = String::from_utf8_lossy(&chk_bytes);
        verify_singbox_tar_sha256(&tar_bytes, &rel.tarball_name, &chk_str)?;
    } else if std::env::var("VORTEX_ALLOW_UNVERIFIED_SINGBOX").as_deref() == Ok("1") {
        warn!(
            "Installing sing-box {} without SHA256 verification (VORTEX_ALLOW_UNVERIFIED_SINGBOX=1)",
            rel.tag
        );
    } else {
        return Err(VortexError::Backend(format!(
            "Upstream sing-box release {} provides no SHA256 digest or checksum asset. \
             Install sing-box via your OS package manager (e.g. `sudo pacman -S sing-box`), \
             or set VORTEX_ALLOW_UNVERIFIED_SINGBOX=1 to override.",
            rel.tag
        )));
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
        .err_ctx(VortexError::Backend, "Failed to execute `tar`")?;
    let _ = fs::remove_file(&tmp_tar);

    if !status.success() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(VortexError::Backend(format!(
            "Failed to extract sing-box tarball (status: {status})"
        )));
    }

    let extracted_bin = find_extracted_singbox(&tmp_dir).ok_or_else(|| {
        let _ = fs::remove_dir_all(&tmp_dir);
        VortexError::Backend("Extracted archive did not contain 'sing-box' binary".to_string())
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
    if crate::net::is_root() {
        return Ok(());
    }
    let dst = crate::privilege::managed_singbox_path();
    let Some(parent) = dst.parent() else {
        return Err(VortexError::Backend(
            "Invalid managed sing-box destination path".to_string(),
        ));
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

pub fn rollback_singbox() -> Result<String> {
    let prev = rollback_core(&singbox_data_dir(), "sing-box")?;
    sync_managed_bin_copy(&managed_singbox_release_binary())?;
    Ok(prev)
}

pub fn resolve_installed_singbox_version() -> Option<String> {
    active_symlink_version(&singbox_data_dir())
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
        return Err(VortexError::Backend(
            "Failed to update any .srs rule-sets (check internet/proxy connectivity)".to_string(),
        ));
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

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
