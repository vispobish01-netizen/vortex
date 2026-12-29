use crate::core_install::{
    self, active_symlink_version, core_data_dir, rollback_core, verify_sha256_hex,
    verify_sha512_hex,
};
pub use crate::core_install::{SemVer, is_executable_file, which_in_path};
use crate::error::{Result, ResultExt, VortexError};
use crate::http;
use crate::privilege::is_root_owned_safe_binary;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tracing::{info, warn};

pub const XRAY_RELEASES_API: &str = "https://api.github.com/repos/XTLS/Xray-core/releases";
pub const GEOIP_URL: &str = "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat";
pub const GEOSITE_URL: &str =
    "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat";

/// Information about an Xray release asset.
#[derive(Debug, Clone)]
pub struct XrayReleaseInfo {
    pub tag: String,
    pub semver: SemVer,
    pub zip_name: String,
    pub zip_url: String,
    pub dgst_url: String,
}

/// Target architecture asset names.
pub fn target_asset_names() -> Result<(&'static str, &'static str)> {
    match std::env::consts::ARCH {
        "x86_64" => Ok(("Xray-linux-64.zip", "Xray-linux-64.zip.dgst")),
        "aarch64" => Ok(("Xray-linux-arm64-v8a.zip", "Xray-linux-arm64-v8a.zip.dgst")),
        other => Err(VortexError::Backend(format!(
            "Unsupported CPU architecture for Xray-core download: {other}"
        ))),
    }
}

/// Root data directory for managed Xray installations.
/// When running as root, uses root-owned `/var/lib/vortex/cores/xray`.
pub fn xray_data_dir() -> PathBuf {
    core_data_dir("xray")
}

fn curl_fetch_xray_bytes(url: &str, timeout_secs: u64, headers: &[&str]) -> Result<Vec<u8>> {
    http::fetch_bytes(url, Duration::from_secs(timeout_secs), headers)
}

/// Symlink path to active managed Xray.
pub fn current_symlink_path() -> PathBuf {
    xray_data_dir().join("current")
}

/// Path to the managed xray binary.
pub fn managed_xray_binary() -> PathBuf {
    current_symlink_path().join("xray")
}

/// Resolves a directory containing BOTH `geoip.dat` and `geosite.dat` databases.
pub fn geo_assets_dir() -> Option<PathBuf> {
    let search_dirs = [
        current_symlink_path(),
        xray_data_dir(),
        PathBuf::from("/var/lib/vortex/cores/xray"),
        PathBuf::from("/usr/share/xray"),
        PathBuf::from("/usr/local/share/xray"),
        PathBuf::from("/var/lib/xray"),
        PathBuf::from("/usr/share/v2ray"),
    ];
    search_dirs
        .into_iter()
        .find(|d| d.join("geoip.dat").is_file() && d.join("geosite.dat").is_file())
}

/// Queries all releases from XTLS/Xray-core and determines the highest non-draft release.
pub fn fetch_latest_release_info(api_url: Option<&str>) -> Result<XrayReleaseInfo> {
    let url = api_url.unwrap_or(XRAY_RELEASES_API);
    let stdout = curl_fetch_xray_bytes(
        url,
        30,
        &[
            "User-Agent: vortex-proxy-manager",
            "Accept: application/vnd.github.v3+json",
        ],
    )
    .err_ctx(VortexError::Backend, "Failed to fetch Xray releases")?;

    let releases: serde_json::Value = serde_json::from_slice(&stdout).err_ctx(
        VortexError::Backend,
        "Failed to parse GitHub releases response as JSON",
    )?;

    let array = releases.as_array().ok_or_else(|| {
        VortexError::Backend("GitHub API did not return an array of releases".to_string())
    })?;

    let (target_zip, target_dgst) = target_asset_names()?;

    let mut parsed_releases = Vec::new();
    for rel in array {
        if rel["draft"].as_bool() == Some(true) {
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

        let mut zip_url = None;
        let mut dgst_url = None;

        for asset in assets {
            let name = asset["name"].as_str().unwrap_or("");
            let download_url = asset["browser_download_url"].as_str().unwrap_or("");
            if name == target_zip {
                zip_url = Some(download_url.to_string());
            } else if name == target_dgst {
                dgst_url = Some(download_url.to_string());
            }
        }

        if let (Some(zu), Some(du)) = (zip_url, dgst_url) {
            parsed_releases.push(XrayReleaseInfo {
                tag: tag.to_string(),
                semver,
                zip_name: target_zip.to_string(),
                zip_url: zu,
                dgst_url: du,
            });
        }
    }

    if parsed_releases.is_empty() {
        return Err(VortexError::Backend(
            "No matching Xray-core releases found with required assets".to_string(),
        ));
    }

    // Sort by semver descending
    parsed_releases.sort_by(|a, b| b.semver.cmp(&a.semver));

    Ok(parsed_releases.remove(0))
}

/// Parses expected checksums from a `.dgst` file content.
pub fn parse_dgst(content: &str) -> (Option<String>, Option<String>) {
    let mut sha256 = None;
    let mut sha512 = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SHA2-256=") {
            sha256 = Some(rest.trim().to_ascii_lowercase());
        } else if let Some(rest) = trimmed.strip_prefix("SHA256=") {
            sha256 = Some(rest.trim().to_ascii_lowercase());
        } else if let Some(rest) = trimmed.strip_prefix("SHA2-512=") {
            sha512 = Some(rest.trim().to_ascii_lowercase());
        } else if let Some(rest) = trimmed.strip_prefix("SHA512=") {
            sha512 = Some(rest.trim().to_ascii_lowercase());
        }
    }

    (sha256, sha512)
}

/// Verifies bytes against SHA256 and/or SHA512 digests from the `.dgst` file.
pub fn verify_checksum(bytes: &[u8], dgst_content: &str) -> Result<()> {
    let (exp_sha256, exp_sha512) = parse_dgst(dgst_content);
    if exp_sha256.is_none() && exp_sha512.is_none() {
        return Err(VortexError::Backend(
            "no SHA256 or SHA512 hash found in .dgst checksum file".into(),
        ));
    }
    if let Some(expected_256) = exp_sha256 {
        verify_sha256_hex(bytes, &expected_256)?;
    }
    if let Some(expected_512) = exp_sha512 {
        verify_sha512_hex(bytes, &expected_512)?;
    }
    Ok(())
}

/// Downloads and installs Xray-core with verified SHA256/SHA512 checksum and atomic symlink switch.
pub fn install_xray(target_release: Option<XrayReleaseInfo>) -> Result<String> {
    let rel = match target_release {
        Some(r) => r,
        None => fetch_latest_release_info(None)?,
    };

    if SemVer::parse(&rel.tag).is_none() {
        return Err(VortexError::Backend(format!(
            "Invalid Xray release version tag: {}",
            rel.tag
        )));
    }

    let base_dir = xray_data_dir();
    fs::create_dir_all(&base_dir)
        .err_ctx(VortexError::Backend, "Failed to create Xray data directory")?;
    crate::crypto::fix_file_ownership(&base_dir);

    let version_dir = base_dir.join(&rel.tag);
    if version_dir.join("xray").is_file() {
        info!("Version {} already installed at {:?}", rel.tag, version_dir);
        switch_current_symlink(&rel.tag)?;
        return Ok(rel.tag);
    }

    info!("Downloading Xray-core {} from {}", rel.tag, rel.zip_url);

    let zip_bytes = curl_fetch_xray_bytes(&rel.zip_url, 60, &[])
        .err_ctx(VortexError::Backend, "Failed to download Xray-core zip")?;

    let dgst_bytes = curl_fetch_xray_bytes(&rel.dgst_url, 30, &[])
        .err_ctx(VortexError::Backend, "Failed to download Xray-core .dgst")?;
    let dgst_content = String::from_utf8_lossy(&dgst_bytes);

    verify_checksum(&zip_bytes, &dgst_content).err_ctx(
        VortexError::Backend,
        "Aborting installation due to checksum verification failure",
    )?;

    let tmp_extract_dir = base_dir.join(format!(".tmp_extract_{}_{}", rel.tag, std::process::id()));
    if tmp_extract_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_extract_dir);
    }
    fs::create_dir_all(&tmp_extract_dir)?;

    let tmp_zip_path = tmp_extract_dir.join("xray.zip");
    fs::write(&tmp_zip_path, &zip_bytes)?;

    let unzip_status = Command::new("unzip")
        .args(["-q", "-o"])
        .arg(&tmp_zip_path)
        .arg("-d")
        .arg(&tmp_extract_dir)
        .status()
        .err_ctx(
            VortexError::Backend,
            "Failed to execute `unzip` (install unzip package)",
        )?;

    let _ = fs::remove_file(&tmp_zip_path);

    if !unzip_status.success() {
        let _ = fs::remove_dir_all(&tmp_extract_dir);
        return Err(VortexError::Backend(format!(
            "`unzip` failed to unpack Xray archive (status: {unzip_status})"
        )));
    }

    let xray_bin = tmp_extract_dir.join("xray");
    if !xray_bin.exists() {
        let _ = fs::remove_dir_all(&tmp_extract_dir);
        return Err(VortexError::Backend(
            "Extracted archive does not contain 'xray' binary".to_string(),
        ));
    }
    let mut perms = fs::metadata(&xray_bin)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&xray_bin, perms)?;

    if version_dir.exists() {
        let _ = fs::remove_dir_all(&version_dir);
    }
    fs::rename(&tmp_extract_dir, &version_dir).err_ctx(
        VortexError::Backend,
        "Failed to move extracted Xray to target version directory",
    )?;
    crate::crypto::fix_file_ownership(&version_dir);
    crate::crypto::fix_file_ownership(&version_dir.join("xray"));

    switch_current_symlink(&rel.tag)?;

    info!(
        "Successfully installed Xray-core {} to {:?}",
        rel.tag, version_dir
    );
    Ok(rel.tag)
}

pub fn switch_current_symlink(version_tag: &str) -> Result<()> {
    core_install::switch_current_symlink(&xray_data_dir(), version_tag, "Xray")
}

/// Atomically refreshes `geoip.dat` and `geosite.dat` databases, returning an error if any download fails.
pub fn refresh_geo_databases() -> Result<()> {
    let target_dir = if current_symlink_path().exists() {
        current_symlink_path()
    } else {
        xray_data_dir()
    };

    if !target_dir.exists() {
        fs::create_dir_all(&target_dir)?;
    }
    crate::crypto::fix_file_ownership(&target_dir);

    info!("Refreshing geoip.dat and geosite.dat in {:?}", target_dir);

    let mut errors = Vec::new();
    for (filename, url) in [("geoip.dat", GEOIP_URL), ("geosite.dat", GEOSITE_URL)] {
        let dest = target_dir.join(filename);
        match curl_fetch_xray_bytes(url, 45, &[]) {
            Ok(bytes) if bytes.len() > 1024 => {
                crate::crypto::atomic_write_mode(&dest, &bytes, 0o644)?;
                crate::crypto::fix_file_ownership(&dest);
            }
            Ok(_) => {
                let msg = format!("Empty or truncated response refreshing {filename}");
                warn!("{msg}");
                errors.push(msg);
            }
            Err(e) => {
                let msg = format!("Failed to refresh {filename}: {e}");
                warn!("{msg}");
                errors.push(msg);
            }
        }
    }

    if !errors.is_empty() {
        return Err(VortexError::Backend(errors.join("; ").clone()));
    }

    Ok(())
}

pub fn rollback_xray() -> Result<String> {
    let prev = rollback_core(&xray_data_dir(), "Xray")?;
    info!("Rolled back active Xray version to {prev}");
    Ok(prev)
}

/// Resolves version from an xray binary by running `xray version`.
pub fn get_binary_version(bin_path: &Path) -> Option<String> {
    let out = Command::new(bin_path).args(["version"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if line.starts_with("Xray ") {
            let part = line.split_whitespace().nth(1)?;
            return Some(format!("v{}", part.trim_start_matches('v')));
        }
    }
    None
}

pub fn resolve_installed_version() -> Option<String> {
    if let Some(tag) = active_symlink_version(&xray_data_dir()) {
        return Some(tag);
    }
    let bin = managed_xray_binary();
    if bin.exists() {
        return get_binary_version(&bin);
    }
    None
}

/// Resolves which Xray binary to use:
/// - When running as root (`geteuid() == 0`), ONLY trusts root-owned non-group/world-writable
///   binaries (`/var/lib/vortex/cores/xray/current/xray` or system `PATH`), preventing local privilege escalation.
/// - When unprivileged, prefers the newer of system `xray` on `PATH` and user-managed `~/.local/share/vortex/xray/current/xray`.
pub fn resolve_xray_binary() -> Result<PathBuf> {
    let is_root = crate::net::is_root();
    let managed = managed_xray_binary();
    let managed_ok = if is_root {
        is_root_owned_safe_binary(&managed)
    } else {
        is_executable_file(&managed)
    };

    let sys_path = which_in_path("xray").filter(|p| !is_root || is_root_owned_safe_binary(p));

    match (sys_path, managed_ok) {
        (Some(sys), true) => {
            let sys_ver = get_binary_version(&sys).and_then(|v| SemVer::parse(&v));
            let man_ver = resolve_installed_version().and_then(|v| SemVer::parse(&v));
            match (sys_ver, man_ver) {
                (Some(sv), Some(mv)) if sv >= mv => Ok(sys),
                (Some(_), Some(_)) => Ok(managed),
                (Some(_), None) => Ok(sys),
                (None, Some(_) | None) => Ok(managed),
            }
        }
        (Some(sys), false) => Ok(sys),
        (None, true) => Ok(managed),
        (None, false) => Err(VortexError::Backend(
            "Xray-core binary not found. Run `vortex xray install` to install it.".to_string(),
        )),
    }
}

/// Returns the version string of the active Xray binary.
pub fn active_xray_version() -> Option<String> {
    if let Ok(bin) = resolve_xray_binary()
        && let Some(ver) = get_binary_version(&bin)
    {
        return Some(ver);
    }
    resolve_installed_version()
}

/// Health report returned by `vortex xray doctor`.
#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub binary_path: Option<PathBuf>,
    pub binary_version: Option<String>,
    pub is_system_binary: bool,
    pub binary_executable: bool,
    pub geoip_found: bool,
    pub geosite_found: bool,
    pub tun_device_available: bool,
    pub nftables_available: bool,
    pub issues: Vec<String>,
}

impl DoctorReport {
    pub fn is_healthy(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Diagnostic health check for the Xray subsystem.
pub fn run_xray_doctor() -> DoctorReport {
    let mut issues = Vec::new();
    let mut bin_path = None;
    let mut bin_ver = None;
    let mut is_system = false;
    let mut is_exec = false;

    match resolve_xray_binary() {
        Ok(path) => {
            bin_ver = get_binary_version(&path);
            is_system = !path.starts_with(xray_data_dir());
            is_exec = is_executable_file(&path);
            if !is_exec {
                issues.push(format!("Binary {path:?} is not executable"));
            }
            bin_path = Some(path);
        }
        Err(e) => {
            issues.push(format!("Xray binary missing: {e}"));
        }
    }

    let search_dirs = [
        current_symlink_path(),
        xray_data_dir(),
        PathBuf::from("/var/lib/vortex/cores/xray"),
        PathBuf::from("/usr/share/xray"),
        PathBuf::from("/usr/local/share/xray"),
        PathBuf::from("/var/lib/xray"),
        PathBuf::from("/usr/share/v2ray"),
    ];

    let geoip_found = search_dirs.iter().any(|d| d.join("geoip.dat").is_file());
    let geosite_found = search_dirs.iter().any(|d| d.join("geosite.dat").is_file());

    if !geoip_found {
        issues.push("geoip.dat not found (run `vortex xray update` to fetch)".into());
    }
    if !geosite_found {
        issues.push("geosite.dat not found (run `vortex xray update` to fetch)".into());
    }

    let tun_device_available = Path::new("/dev/net/tun").exists();
    if !tun_device_available {
        issues.push("Linux TUN device /dev/net/tun is not present".into());
    }

    let nftables_available = crate::shield::is_nftables_active() || which_in_path("nft").is_some();
    if !nftables_available {
        issues.push("nftables binary (`nft`) not found in PATH".into());
    }

    DoctorReport {
        binary_path: bin_path,
        binary_version: bin_ver,
        is_system_binary: is_system,
        binary_executable: is_exec,
        geoip_found,
        geosite_found,
        tun_device_available,
        nftables_available,
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn test_semver_parsing_ordering_and_validation() {
        let v1 = SemVer::parse("v26.7.28").unwrap();
        let v2 = SemVer::parse("v26.9.30").unwrap();
        let v3 = SemVer::parse("26.9.30").unwrap();
        let v4 = SemVer::parse("v27.0.0-beta1").unwrap();
        let v5 = SemVer::parse("v1.0").unwrap();
        let v6 = SemVer::parse("v1.0.0").unwrap();

        assert_eq!(v2.numbers, vec![26, 9, 30]);
        assert_eq!(v3.numbers, vec![26, 9, 30]);
        assert!(v2 > v1);
        assert_eq!(v2, v3);
        assert_eq!(v5, v6);
        assert!(v4 > v2);

        // Reject path traversal in prerelease suffix
        assert!(SemVer::parse("v1.0.0-../../etc").is_none());
        assert!(SemVer::parse("v1.0.0-foo/bar").is_none());
    }

    #[test]
    fn test_dgst_parsing() {
        let sample = "\
MD5= 32de8b213cf5e6a80b3b09e8da26005b
SHA1= 16b59f3317bc4d7757c4d50fd390b7d1b396ab0c
SHA2-256= f851110beaff16e78d643f0ccfd9524b4a44dfd59bae3e34bb52bba378f7690e
SHA2-512= 459cbb3644eb706488a6244f7c228c625868e01c2fef9d37a0ab49bc6112b6c4e582377a00a4c23f384314a8f2d2d717180d1ec71a18dac55bb46a83bfc2a9da
";
        let (sha256, sha512) = parse_dgst(sample);
        assert_eq!(
            sha256.as_deref(),
            Some("f851110beaff16e78d643f0ccfd9524b4a44dfd59bae3e34bb52bba378f7690e")
        );
        assert_eq!(
            sha512.as_deref(),
            Some(
                "459cbb3644eb706488a6244f7c228c625868e01c2fef9d37a0ab49bc6112b6c4e582377a00a4c23f384314a8f2d2d717180d1ec71a18dac55bb46a83bfc2a9da"
            )
        );
    }

    #[test]
    fn test_verify_checksum_success_and_failure() {
        let payload = b"hello vortex xray test payload";
        let mut hasher = Sha256::new();
        hasher.update(payload);
        let actual_hash = format!("{:x}", hasher.finalize());

        let good_dgst = format!("SHA2-256= {actual_hash}\n");
        assert!(verify_checksum(payload, &good_dgst).is_ok());

        let bad_dgst =
            "SHA2-256= 0000000000000000000000000000000000000000000000000000000000000000\n";
        assert!(verify_checksum(payload, bad_dgst).is_err());
    }
}
