//! Shared lifecycle installer for managed upstream cores (`sing-box` and `Xray-core`).

use crate::crypto::{fix_file_ownership, user_data_dir};
use crate::error::{Result, VortexError};
use crate::http;
use sha2::{Digest, Sha256, Sha512};
use std::cmp::Ordering;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Parsed semantic version representation used for ordering and safe directory naming.
#[derive(Debug, Clone)]
pub struct SemVer {
    pub raw: String,
    pub numbers: Vec<u64>,
    pub is_pre: bool,
}

impl PartialEq for SemVer {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for SemVer {}

impl SemVer {
    pub fn parse(tag: &str) -> Option<Self> {
        let trimmed = tag.trim();
        if trimmed.is_empty() || trimmed.len() > 64 || trimmed.contains("..") {
            return None;
        }
        let clean = trimmed.strip_prefix('v').unwrap_or(trimmed);
        let (num_part, pre_part) = clean.split_once('-').unwrap_or((clean, ""));
        if !pre_part.is_empty()
            && !pre_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return None;
        }
        let numbers: std::result::Result<Vec<u64>, _> =
            num_part.split('.').map(str::parse::<u64>).collect();
        let nums = numbers.ok()?;
        if nums.is_empty() {
            return None;
        }
        Some(Self {
            raw: trimmed.to_string(),
            numbers: nums,
            is_pre: !pre_part.is_empty(),
        })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        let max_len = self.numbers.len().max(other.numbers.len());
        for i in 0..max_len {
            let a = self.numbers.get(i).copied().unwrap_or(0);
            let b = other.numbers.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        match (self.is_pre, other.is_pre) {
            (false, true) => Ordering::Greater,
            (true, false) => Ordering::Less,
            _ => Ordering::Equal,
        }
    }
}

/// Fetches a JSON releases array from a GitHub releases API endpoint.
pub fn fetch_github_releases(api_url: &str, timeout: Duration) -> Result<Vec<serde_json::Value>> {
    let raw = http::fetch_bytes(
        api_url,
        timeout,
        &["Accept: application/vnd.github.v3+json"],
    )?;
    let val: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| VortexError::Backend(format!("invalid GitHub releases JSON: {e}")))?;
    val.as_array()
        .cloned()
        .ok_or_else(|| VortexError::Backend("GitHub API did not return a releases array".into()))
}

/// Extracts a verified lowercase 64-hex SHA-256 digest from a GitHub asset's `digest` field.
pub fn parse_github_sha256_digest(asset: &serde_json::Value) -> Option<String> {
    let raw = asset.get("digest")?.as_str()?.trim();
    let hex = raw.strip_prefix("sha256:").unwrap_or(raw).trim();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}

/// Verifies bytes against an expected lowercase hex SHA-256 digest (constant-length compare).
pub fn verify_sha256_hex(bytes: &[u8], expected_hex: &str) -> Result<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VortexError::Backend(
            "invalid expected SHA-256 digest".into(),
        ));
    }
    let actual = format!("{:x}", Sha256::digest(bytes));
    if actual != expected {
        return Err(VortexError::Backend(format!(
            "SHA-256 mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

/// Verifies bytes against an expected lowercase hex SHA-512 digest.
pub fn verify_sha512_hex(bytes: &[u8], expected_hex: &str) -> Result<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 128 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VortexError::Backend(
            "invalid expected SHA-512 digest".into(),
        ));
    }
    let actual = format!("{:x}", Sha512::digest(bytes));
    if actual != expected {
        return Err(VortexError::Backend(format!(
            "SHA-512 mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

/// Returns the root directory for a managed core (`name` = `"sing-box"` or `"xray"`).
pub fn core_data_dir(name: &str) -> PathBuf {
    // SAFETY: `geteuid` has no preconditions and is thread-safe.
    if crate::net::is_root() {
        return PathBuf::from("/var/lib/vortex/cores").join(name);
    }
    user_data_dir().join(name)
}

/// Atomically updates `<base_dir>/current` symlink to point at `<base_dir>/<version_tag>`.
pub fn switch_current_symlink(base_dir: &Path, version_tag: &str, label: &str) -> Result<()> {
    if SemVer::parse(version_tag).is_none() {
        return Err(VortexError::Backend(format!(
            "invalid {label} version tag '{version_tag}'"
        )));
    }
    let target = base_dir.join(version_tag);
    if !target.exists() {
        return Err(VortexError::Backend(format!(
            "{label} version directory {} does not exist",
            target.display()
        )));
    }
    let current = base_dir.join("current");
    let suffix = crate::crypto::generate_secure_token()?;
    let tmp = base_dir.join(format!(".current_tmp_{}", &suffix[..12]));
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(&target, &tmp)?;
    if let Err(e) = fs::rename(&tmp, &current) {
        let _ = fs::remove_file(&tmp);
        return Err(VortexError::Io(e));
    }
    fix_file_ownership(&current);
    Ok(())
}

/// Lists installed version tags in `base_dir` sorted descending by `SemVer`.
pub fn list_installed_versions(base_dir: &Path) -> Vec<SemVer> {
    let Ok(entries) = fs::read_dir(base_dir) else {
        return Vec::new();
    };
    let mut versions: Vec<SemVer> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| SemVer::parse(&e.file_name().to_string_lossy()))
        .collect();
    versions.sort_by(|a, b| b.cmp(a));
    versions
}

/// Rolls back `base_dir/current` to the previous installed version.
pub fn rollback_core(base_dir: &Path, label: &str) -> Result<String> {
    let current = fs::read_link(base_dir.join("current"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()));
    let versions = list_installed_versions(base_dir);
    let target = versions
        .into_iter()
        .find(|v| current.as_deref() != Some(v.raw.as_str()))
        .ok_or_else(|| {
            VortexError::Backend(format!("no older {label} version found to roll back to"))
        })?;
    switch_current_symlink(base_dir, &target.raw, label)?;
    Ok(target.raw)
}

/// Resolves the active version tag from `base_dir/current`, falling back to `version_probe`.
pub fn active_symlink_version(base_dir: &Path) -> Option<String> {
    fs::read_link(base_dir.join("current"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
}

pub fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
}

/// Searches `PATH` and standard system prefixes for an executable without shelling out to `which`.
pub fn which_in_path(bin: &str) -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(bin);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    for standard in ["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        let candidate = Path::new(standard).join(bin);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}
