use crate::error::{Result, VortexError};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tracing::info;

pub const MANAGED_SINGBOX_BIN: &str = "sing-box";
pub const POLKIT_RESOLVED_RULE_PATH: &str = "/etc/polkit-1/rules.d/50-vortex-resolved.rules";

/// Linux `CAP_NET_ADMIN` bit index in `/proc/self/status` `CapEff`.
const CAP_NET_ADMIN: u64 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivilegeStrategy {
    /// Already running as effective UID 0 (root)
    DirectRoot,
    /// Binary has effective+permitted file capabilities (`cap_net_admin`, etc.)
    FileCapabilities,
    /// Cached or passwordless sudo available (`sudo -n`)
    SudoPasswordless,
    /// Sudo available but requires interactive password prompt
    SudoInteractive,
    /// Polkit pkexec available
    Pkexec,
    /// No privilege escalation mechanism found
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub is_root: bool,
    pub has_process_caps: bool,
    pub tun_device_exists: bool,
    pub tun_accessible: bool,
    pub singbox_found: bool,
    pub singbox_path: Option<PathBuf>,
    pub is_managed_binary: bool,
    pub singbox_has_caps: bool,
    pub singbox_missing_caps: Vec<String>,
    #[serde(default)]
    pub xray_found: bool,
    #[serde(default)]
    pub xray_path: Option<PathBuf>,
    #[serde(default)]
    pub xray_has_caps: bool,
    #[serde(default)]
    pub xray_missing_caps: Vec<String>,
    pub can_sudo_passwordless: bool,
    pub has_pkexec: bool,
    pub strategy: PrivilegeStrategy,
    pub ready_for_tun: bool,
    pub issues: Vec<String>,
    pub recommendation: Option<String>,
}

/// Returns the path to the Vortex-managed sing-box binary (`~/.local/share/vortex/bin/sing-box`).
pub fn managed_singbox_path() -> PathBuf {
    crate::crypto::user_data_dir()
        .join("bin")
        .join(MANAGED_SINGBOX_BIN)
}

/// Checks if a sing-box binary can actually load and execute `sing-box version`.
/// Guards against stale dynamically-linked copies after distro library upgrades.
pub fn is_singbox_runnable(binary: &Path) -> bool {
    if !binary.is_file() {
        return false;
    }
    Command::new(binary)
        .arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn get_singbox_version(binary: &Path) -> Option<String> {
    let out = Command::new(binary).arg("version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    s.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(2))
        .map(|v| format!("v{}", v.trim_start_matches('v')))
}

/// Returns true when the given sing-box binary was compiled with the `with_gvisor` tag.
pub fn singbox_supports_gvisor(binary: &Path) -> bool {
    let Ok(out) = Command::new(binary).arg("version").output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    String::from_utf8_lossy(&out.stdout).contains("with_gvisor")
}

pub(crate) fn is_root_owned_safe_binary(path: &Path) -> bool {
    let Ok(canon) = path.canonicalize() else {
        return false;
    };
    let Ok(meta) = fs::metadata(&canon) else {
        return false;
    };
    meta.is_file()
        && (meta.permissions().mode() & 0o111 != 0)
        && meta.uid() == 0
        && (meta.permissions().mode() & 0o022 == 0)
}

/// Resolves the preferred sing-box binary:
/// - When running as root (`geteuid() == 0`), NEVER executes a user-writable `$HOME` binary
///   (prevents local privilege escalation). Uses only root-owned system or `/var/lib/vortex` binaries.
/// - When unprivileged, prefers a runnable managed binary when it has capabilities (or system is absent/older),
///   otherwise prefers a runnable system sing-box in `PATH`.
pub fn resolve_singbox_binary() -> Option<PathBuf> {
    let is_root = crate::net::is_root();
    let sys_bin = crate::xray::install::which_in_path("sing-box")
        .filter(|p| (!is_root || is_root_owned_safe_binary(p)) && is_singbox_runnable(p));

    if is_root {
        let root_managed = PathBuf::from("/var/lib/vortex/cores/sing-box/current/sing-box");
        let root_cand = (is_root_owned_safe_binary(&root_managed)
            && is_singbox_runnable(&root_managed))
        .then_some(root_managed);
        return match (root_cand, sys_bin) {
            (Some(man), Some(sys)) => {
                let man_ver =
                    get_singbox_version(&man).and_then(|v| crate::xray::install::SemVer::parse(&v));
                let sys_ver =
                    get_singbox_version(&sys).and_then(|v| crate::xray::install::SemVer::parse(&v));
                match (man_ver, sys_ver) {
                    (Some(mv), Some(sv)) if mv > sv => Some(man),
                    _ => Some(sys),
                }
            }
            (Some(man), None) => Some(man),
            (None, Some(sys)) => Some(sys),
            (None, None) => None,
        };
    }

    let managed = managed_singbox_path();
    let release_bin = crate::core_mgr::managed_singbox_release_binary();

    let managed_candidate = if is_singbox_runnable(&managed) {
        Some(managed)
    } else if is_singbox_runnable(&release_bin) {
        Some(release_bin)
    } else {
        None
    };

    match (managed_candidate, sys_bin) {
        (Some(man), Some(sys)) => {
            let man_caps = check_file_caps(&man).0;
            let sys_caps = check_file_caps(&sys).0;
            let man_ver =
                get_singbox_version(&man).and_then(|v| crate::xray::install::SemVer::parse(&v));
            let sys_ver =
                get_singbox_version(&sys).and_then(|v| crate::xray::install::SemVer::parse(&v));
            let man_not_older = match (man_ver, sys_ver) {
                (Some(mv), Some(sv)) => mv >= sv,
                _ => true,
            };
            if man_caps && (!sys_caps || man_not_older) {
                Some(man)
            } else if sys_caps || !man_not_older {
                Some(sys)
            } else {
                Some(man)
            }
        }
        (Some(man), None) => Some(man),
        (None, Some(sys)) => Some(sys),
        (None, None) => None,
    }
}

/// Checks effective process capabilities via `/proc/self/status`.
pub fn check_process_caps() -> bool {
    if crate::net::is_root() {
        return true;
    }

    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };

    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            let hex = rest.trim();
            if let Ok(mask) = u64::from_str_radix(hex, 16) {
                return (mask & (1 << CAP_NET_ADMIN)) != 0;
            }
        }
    }

    false
}

/// Parses `getcap` stdout and returns the set of capabilities with BOTH effective (`e`)
/// and permitted (`p`) flags assigned (`=ep`, `+ep`, `=eip`, `+eip`, etc.).
fn parse_getcap_effective_caps(output: &str) -> HashSet<String> {
    let mut active = HashSet::new();
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        for token in lower.split_whitespace() {
            // Skip path and standalone "=" separator
            if token == "=" || token.starts_with('/') {
                continue;
            }
            // Clauses look like `cap_net_admin,cap_net_raw=ep` or `cap_net_admin+ep`
            let split = token.split_once('=').or_else(|| token.split_once('+'));
            if let Some((caps_part, flags_part)) = split {
                // Stop before any `-` removal modifier if chained
                let assigned_flags = flags_part.split('-').next().unwrap_or(flags_part);
                if assigned_flags.contains('e') && assigned_flags.contains('p') {
                    for cap in caps_part.split(',') {
                        let c = cap.trim();
                        if c.starts_with("cap_") {
                            active.insert(c.to_string());
                        }
                    }
                }
            }
        }
    }
    active
}

fn run_getcap(canonical: &Path) -> Option<HashSet<String>> {
    if !canonical.is_absolute() || !canonical.is_file() {
        return None;
    }
    let getcap_bin = crate::xray::install::which_in_path("getcap")?;
    let out = Command::new(getcap_bin).arg(canonical).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_getcap_effective_caps(&String::from_utf8_lossy(
        &out.stdout,
    )))
}

/// Checks whether a binary has the necessary effective+permitted file capabilities:
/// `cap_net_admin`, `cap_net_raw`, `cap_net_bind_service`.
/// Returns `(has_cap_net_admin_ep, missing_caps)`.
pub fn check_file_caps(binary: &Path) -> (bool, Vec<String>) {
    let mut missing = Vec::new();
    let canonical = match binary.canonicalize() {
        Ok(c) if c.is_file() => c,
        _ => return (false, vec!["file not found".into()]),
    };

    let Some(active) = run_getcap(&canonical) else {
        return (false, vec!["unable to run getcap".into()]);
    };

    let has_admin = active.contains("cap_net_admin");
    let has_raw = active.contains("cap_net_raw");
    let has_bind = active.contains("cap_net_bind_service");

    if !has_admin {
        missing.push("cap_net_admin".into());
    }
    if !has_raw {
        missing.push("cap_net_raw".into());
    }
    if !has_bind {
        missing.push("cap_net_bind_service".into());
    }

    (has_admin, missing)
}

/// Returns true if the process runs as root or `binary` holds `cap_net_raw+ep`
/// (required for `SO_BINDTODEVICE` / Xray `sockopt.interface` loop protection).
pub fn check_file_cap_raw(binary: &Path) -> bool {
    if crate::net::is_root() {
        return true;
    }
    let Ok(canonical) = binary.canonicalize() else {
        return false;
    };
    run_getcap(&canonical).is_some_and(|caps| caps.contains("cap_net_raw"))
}

/// Checks whether `/dev/net/tun` exists and is accessible.
pub fn check_tun_device() -> (bool, bool) {
    let path = Path::new("/dev/net/tun");
    let exists = path.exists();
    if !exists {
        return (false, false);
    }

    let accessible = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .is_ok();

    (exists, accessible)
}

/// Checks if passwordless sudo (`sudo -n true`) succeeds.
pub fn check_sudo_passwordless() -> bool {
    Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Checks if `pkexec` is available.
pub fn check_pkexec() -> bool {
    crate::xray::install::which_in_path("pkexec").is_some()
}

/// Runs a comprehensive preflight privilege audit for system-wide TUN tunneling.
pub fn run_preflight_check() -> PreflightReport {
    let is_root = crate::net::is_root();
    let has_process_caps = check_process_caps();
    let (tun_device_exists, tun_accessible) = check_tun_device();

    let singbox_path = resolve_singbox_binary();
    let singbox_found = singbox_path.is_some();
    let managed_path = managed_singbox_path();
    let is_managed = singbox_path.as_deref() == Some(&managed_path);

    let (singbox_has_caps, singbox_missing_caps) = if let Some(ref p) = singbox_path {
        check_file_caps(p)
    } else {
        (false, vec!["sing-box not found".into()])
    };

    let xray_path = crate::xray::install::resolve_xray_binary().ok();
    let xray_found = xray_path.is_some();
    let (xray_has_caps, xray_missing_caps) = if let Some(ref p) = xray_path {
        check_file_caps(p)
    } else {
        (false, vec!["xray not found".into()])
    };

    let has_effective_caps = singbox_has_caps || (!singbox_found && xray_has_caps);
    let can_sudo_passwordless = if is_root || has_effective_caps {
        false
    } else {
        check_sudo_passwordless()
    };
    let has_pkexec = check_pkexec();

    let mut issues = Vec::new();
    let any_core_found = singbox_found || xray_found;

    if !any_core_found {
        issues.push("neither sing-box nor Xray-core binary is installed".into());
    }

    if !tun_device_exists {
        issues.push("/dev/net/tun device node does not exist (module 'tun' not loaded)".into());
    } else if !tun_accessible && !is_root {
        issues.push("/dev/net/tun cannot be opened with read/write permissions".into());
    }

    let strategy = if is_root {
        PrivilegeStrategy::DirectRoot
    } else if has_effective_caps {
        PrivilegeStrategy::FileCapabilities
    } else if can_sudo_passwordless {
        PrivilegeStrategy::SudoPasswordless
    } else if has_pkexec
        && (std::env::var("DISPLAY").is_ok() || std::env::var("WAYLAND_DISPLAY").is_ok())
    {
        PrivilegeStrategy::Pkexec
    } else if crate::xray::install::which_in_path("sudo").is_some() {
        PrivilegeStrategy::SudoInteractive
    } else {
        PrivilegeStrategy::Unavailable
    };

    let ready_for_tun = any_core_found
        && tun_device_exists
        && (is_root
            || has_effective_caps
            || can_sudo_passwordless
            || strategy == PrivilegeStrategy::SudoInteractive
            || strategy == PrivilegeStrategy::Pkexec);

    let recommendation = if !tun_device_exists {
        Some("Run `sudo modprobe tun` to load the Linux virtual network TUN driver.".into())
    } else if !any_core_found {
        Some("Install sing-box (`sudo pacman -S sing-box`) or Xray (`vortex xray install`).".into())
    } else if is_root || has_effective_caps || can_sudo_passwordless {
        None
    } else {
        Some("Run `vortex setup` to grant network capabilities to sing-box / Xray binaries for passwordless tunneling, or authenticate via sudo.".into())
    };

    PreflightReport {
        is_root,
        has_process_caps,
        tun_device_exists,
        tun_accessible,
        singbox_found,
        singbox_path,
        is_managed_binary: is_managed,
        singbox_has_caps,
        singbox_missing_caps,
        xray_found,
        xray_path,
        xray_has_caps,
        xray_missing_caps,
        can_sudo_passwordless,
        has_pkexec,
        strategy,
        ready_for_tun,
        issues,
        recommendation,
    }
}

/// Applies required network capabilities to a binary via direct root, sudo, or pkexec.
pub fn apply_caps_to_binary(binary: &Path) -> Result<()> {
    let canonical = binary.canonicalize()?;
    if !canonical.is_absolute() || !canonical.is_file() {
        return Err(VortexError::Privilege(format!(
            "Target binary {binary:?} is not a regular file"
        )));
    }
    let setcap_bin = crate::xray::install::which_in_path("setcap").ok_or_else(|| {
        VortexError::Privilege("`setcap` binary not found in PATH (install libcap)".to_string())
    })?;
    let cap_spec = "cap_net_admin,cap_net_bind_service,cap_net_raw+ep";

    let status = if crate::net::is_root() {
        Command::new(&setcap_bin)
            .arg(cap_spec)
            .arg(&canonical)
            .status()?
    } else if check_sudo_passwordless() {
        Command::new("sudo")
            .arg("-n")
            .arg(&setcap_bin)
            .arg(cap_spec)
            .arg(&canonical)
            .status()?
    } else if crate::xray::install::which_in_path("sudo").is_some() {
        info!("Requesting sudo to assign capabilities to {:?}", canonical);
        Command::new("sudo")
            .arg(&setcap_bin)
            .arg(cap_spec)
            .arg(&canonical)
            .status()?
    } else if check_pkexec() {
        Command::new("pkexec")
            .arg(&setcap_bin)
            .arg(cap_spec)
            .arg(&canonical)
            .status()?
    } else {
        return Err(VortexError::Privilege(
            "Neither sudo nor pkexec found to run setcap".to_string(),
        ));
    };

    if !status.success() {
        return Err(VortexError::Privilege(format!(
            "setcap command failed to set capabilities on {canonical:?}"
        )));
    }

    let (ok, missing) = check_file_caps(&canonical);
    if !ok {
        return Err(VortexError::Privilege(format!(
            "Verification failed: missing capabilities on {canonical:?}: {missing:?}"
        )));
    }

    Ok(())
}

fn atomic_copy_executable(src: &Path, dst: &Path) -> Result<()> {
    let Some(parent) = dst.parent() else {
        return Err(VortexError::Privilege(format!(
            "Invalid destination path {dst:?}"
        )));
    };
    fs::create_dir_all(parent)?;
    crate::crypto::fix_file_ownership(parent);
    let rand_suffix = crate::crypto::generate_secure_token()?;
    let tmp = parent.join(format!(".bin.tmp.{}", &rand_suffix[..16]));
    struct RemoveOnDrop(PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _guard = RemoveOnDrop(tmp.clone());
    let mut dst_f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&tmp)?;
    let mut src_f = fs::File::open(src)?;
    std::io::copy(&mut src_f, &mut dst_f)?;
    drop(dst_f);
    crate::crypto::fix_file_ownership(&tmp);
    fs::rename(&tmp, dst)?;
    crate::crypto::fix_file_ownership(dst);
    Ok(())
}

fn resolve_target_username() -> Option<String> {
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        let u = sudo_user.trim();
        if !u.is_empty() && u != "root" {
            return Some(u.to_string());
        }
    }
    if let Ok(user) = std::env::var("USER") {
        let u = user.trim();
        if !u.is_empty() && u != "root" {
            return Some(u.to_string());
        }
    }
    None
}

/// Builds a strictly scoped Polkit rule mirroring Arch Linux's `/usr/share/polkit-1/rules.d/sing-box.rules`
/// so rootless `vortexd` / `sing-box` can configure `systemd-resolved` DNS on `vx0` without root prompts.
pub fn build_resolved_polkit_rule(username: &str) -> Result<String> {
    let u = username.trim();
    let valid = !u.is_empty()
        && u.len() <= 32
        && u.as_bytes()[0].is_ascii_lowercase()
        && u.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if !valid {
        return Err(VortexError::Privilege(format!(
            "Invalid Linux username for Polkit rule: '{u}'"
        )));
    }
    Ok(format!(
        "// Managed by `vortex setup` — extends /usr/share/polkit-1/rules.d/sing-box.rules\n\
         // Allows rootless Vortex TUN (`vx0`) to configure systemd-resolved without Polkit prompts.\n\
         polkit.addRule(function(action, subject) {{\n\
             if ((action.id == \"org.freedesktop.resolve1.set-domains\" ||\n\
                  action.id == \"org.freedesktop.resolve1.set-default-route\" ||\n\
                  action.id == \"org.freedesktop.resolve1.set-dns-servers\" ||\n\
                  action.id == \"org.freedesktop.resolve1.set-dns-over-tls\" ||\n\
                  action.id == \"org.freedesktop.resolve1.set-dnssec\" ||\n\
                  action.id == \"org.freedesktop.resolve1.set-llmnr\" ||\n\
                  action.id == \"org.freedesktop.resolve1.set-mdns\" ||\n\
                  action.id == \"org.freedesktop.resolve1.revert\" ||\n\
                  action.id == \"org.freedesktop.resolve1.flush-caches\") &&\n\
                 subject.user == \"{u}\") {{\n\
                 return polkit.Result.YES;\n\
             }}\n\
         }});\n"
    ))
}

/// Installs `/etc/polkit-1/rules.d/50-vortex-resolved.rules` so `sing-box` and `resolvectl`
/// can configure `vx0` DNS on `systemd-resolved` systems without root or Polkit popups.
pub fn install_resolved_polkit_rule() -> Result<Option<PathBuf>> {
    if !Path::new("/etc/polkit-1").exists() {
        return Ok(None);
    }
    let Some(username) = resolve_target_username() else {
        return Ok(None);
    };
    let rule = build_resolved_polkit_rule(&username)?;
    let rand_suffix = crate::crypto::generate_secure_token()?;
    let tmp = std::env::temp_dir().join(format!("vortex-resolved-{}.rules", &rand_suffix[..16]));
    struct RemoveOnDrop(PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _guard = RemoveOnDrop(tmp.clone());
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        std::io::Write::write_all(&mut f, rule.as_bytes())?;
    }
    let dst = PathBuf::from(POLKIT_RESOLVED_RULE_PATH);
    let status = if crate::net::is_root() {
        Command::new("install")
            .args(["-Dm644"])
            .arg(&tmp)
            .arg(&dst)
            .status()?
    } else if check_sudo_passwordless() {
        Command::new("sudo")
            .args(["-n", "install", "-Dm644"])
            .arg(&tmp)
            .arg(&dst)
            .status()?
    } else if crate::xray::install::which_in_path("sudo").is_some() {
        Command::new("sudo")
            .args(["install", "-Dm644"])
            .arg(&tmp)
            .arg(&dst)
            .status()?
    } else if check_pkexec() {
        Command::new("pkexec")
            .args(["install", "-Dm644"])
            .arg(&tmp)
            .arg(&dst)
            .status()?
    } else {
        let _ = fs::remove_file(&tmp);
        return Ok(None);
    };
    let _ = fs::remove_file(&tmp);
    if !status.success() {
        return Err(VortexError::Privilege(format!(
            "Failed to install Polkit rule to {}",
            dst.display()
        )));
    }
    Ok(Some(dst))
}

/// Sets up dedicated copies of sing-box and/or Xray binaries owned by Vortex and sets capabilities on them.
pub fn setup_managed_caps() -> Result<Vec<PathBuf>> {
    let mut configured = Vec::new();

    // 1. sing-box setup: prefer static managed release if installed, else sync runnable system sing-box
    let target_path = managed_singbox_path();
    let static_rel = crate::core_mgr::managed_singbox_release_binary();
    if is_singbox_runnable(&static_rel) {
        if atomic_copy_executable(&static_rel, &target_path).is_ok()
            && apply_caps_to_binary(&target_path).is_ok()
        {
            configured.push(target_path);
        }
    } else if let Some(system_bin) = crate::xray::install::which_in_path("sing-box") {
        if atomic_copy_executable(&system_bin, &target_path).is_ok()
            && apply_caps_to_binary(&target_path).is_ok()
        {
            configured.push(target_path);
        }
    } else if is_singbox_runnable(&target_path) && apply_caps_to_binary(&target_path).is_ok() {
        configured.push(target_path);
    }

    // 2. Xray setup
    if let Ok(xray_path) = crate::xray::install::resolve_xray_binary() {
        let canonical_xray = xray_path.canonicalize().unwrap_or(xray_path);
        if apply_caps_to_binary(&canonical_xray).is_ok() {
            configured.push(canonical_xray);
        }
    }

    // 3. vortexd daemon setup
    let vortexd_candidates = [
        PathBuf::from("/usr/local/bin/vortexd"),
        PathBuf::from("/usr/bin/vortexd"),
        crate::crypto::user_home_dir().join(".local/bin/vortexd"),
    ];
    for vd in &vortexd_candidates {
        if vd.is_file() {
            if apply_caps_to_binary(vd).is_ok() {
                configured.push(vd.clone());
            }
            break;
        }
    }

    if configured.is_empty() {
        return Err(VortexError::Privilege("Could not configure capabilities: neither sing-box nor Xray binaries found. Install sing-box or run `vortex xray install`.".to_string()));
    }

    // 4. systemd-resolved Polkit rule (mirrors Arch's /usr/share/polkit-1/rules.d/sing-box.rules)
    if let Ok(Some(rule_path)) = install_resolved_polkit_rule() {
        configured.push(rule_path);
    }

    Ok(configured)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_managed_singbox_path_structure() {
        let path = managed_singbox_path();
        assert!(
            path.to_string_lossy()
                .contains(".local/share/vortex/bin/sing-box")
        );
    }

    #[test]
    fn test_preflight_check_runs_without_panic() {
        let rep = run_preflight_check();
        assert!(rep.strategy != PrivilegeStrategy::Unavailable || !rep.ready_for_tun);
        if !rep.singbox_found && !rep.xray_found {
            assert!(!rep.ready_for_tun);
        }
    }

    #[test]
    fn test_parse_getcap_effective_caps() {
        let modern = "/usr/bin/sing-box cap_net_admin,cap_net_raw=ep\n";
        let caps = parse_getcap_effective_caps(modern);
        assert!(caps.contains("cap_net_admin"));
        assert!(caps.contains("cap_net_raw"));
        assert!(!caps.contains("cap_net_bind_service"));

        let legacy = "/usr/bin/sing-box = cap_net_admin,cap_net_bind_service+eip\n";
        let caps2 = parse_getcap_effective_caps(legacy);
        assert!(caps2.contains("cap_net_admin"));
        assert!(caps2.contains("cap_net_bind_service"));

        // Inheritable-only capability must NOT pass as effective+permitted!
        let inh_only = "/usr/bin/sing-box cap_net_admin=i\n";
        let caps3 = parse_getcap_effective_caps(inh_only);
        assert!(!caps3.contains("cap_net_admin"));
    }

    #[test]
    fn test_build_resolved_polkit_rule_validates_username() {
        let ok = build_resolved_polkit_rule("alice_01").unwrap();
        assert!(ok.contains("subject.user == \"alice_01\""));
        assert!(ok.contains("org.freedesktop.resolve1.set-dns-servers"));
        assert!(ok.contains("org.freedesktop.resolve1.set-dns-over-tls"));
        assert!(build_resolved_polkit_rule("bad\"; evil(); //").is_err());
        assert!(build_resolved_polkit_rule("").is_err());
    }
}
