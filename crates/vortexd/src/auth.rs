#![expect(
    unsafe_code,
    reason = "POSIX reentrant getgrnam_r/getpwuid_r, getgrouplist, umask, and chown"
)]
use anyhow::{Context, Result, bail};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tokio::net::{UnixListener, UnixStream};
use tracing::{info, warn};

pub(crate) fn lookup_vortex_gid() -> Option<u32> {
    let grp_name = CString::new("vortex").ok()?;
    let mut grp = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::group = std::ptr::null_mut();
    // SAFETY: `grp_name` is a valid NUL-terminated string, `grp` and `buf` are valid writable
    // buffers for the call, and `getgrnam_r` is thread-safe.
    let rc = unsafe {
        libc::getgrnam_r(
            grp_name.as_ptr(),
            grp.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return None;
    }
    // SAFETY: `rc == 0` and `result != null` guarantees `grp` is initialized.
    Some(unsafe { grp.assume_init() }.gr_gid)
}

pub(crate) fn user_in_group(uid: u32, target_gid: u32) -> bool {
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `pwd` and `buf` are valid writable buffers; `getpwuid_r` is thread-safe.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return false;
    }
    // SAFETY: `rc == 0` and `result != null` guarantees `pwd` is initialized and `pw_name`
    // points into `buf` (still alive) if non-null.
    let pw = unsafe { pwd.assume_init() };
    if pw.pw_gid == target_gid {
        return true;
    }
    if pw.pw_name.is_null() {
        return false;
    }
    let mut ngroups: libc::c_int = 32;
    let mut groups = vec![0 as libc::gid_t; ngroups as usize];
    // SAFETY: `pw.pw_name` points into live `buf`; `groups` has capacity `ngroups`.
    let ret =
        unsafe { libc::getgrouplist(pw.pw_name, pw.pw_gid, groups.as_mut_ptr(), &raw mut ngroups) };
    if ret == -1 && ngroups > 0 {
        groups.resize(ngroups as usize, 0);
        // SAFETY: resized `groups` to the required `ngroups` capacity.
        let ret2 = unsafe {
            libc::getgrouplist(pw.pw_name, pw.pw_gid, groups.as_mut_ptr(), &raw mut ngroups)
        };
        if ret2 == -1 {
            return false;
        }
    }
    let count = ngroups.max(0) as usize;
    groups.truncate(count.min(groups.len()));
    groups.contains(&target_gid)
}

pub(crate) fn authorize_peer_ids(
    my_euid: u32,
    peer_uid: u32,
    peer_gid: u32,
    vortex_gid: Option<u32>,
) -> bool {
    if peer_uid == my_euid || peer_uid == 0 {
        return true;
    }
    if my_euid == 0
        && let Some(vgid) = vortex_gid
        && (peer_gid == vgid || user_in_group(peer_uid, vgid))
    {
        return true;
    }
    false
}

pub(crate) fn authorize_peer(stream: &UnixStream, vortex_gid: Option<u32>) -> bool {
    let Ok(cred) = stream.peer_cred() else {
        return false;
    };
    let my_euid = vortex_core::net::effective_uid();
    authorize_peer_ids(my_euid, cred.uid(), cred.gid(), vortex_gid)
}

struct UmaskGuard(libc::mode_t);
impl UmaskGuard {
    fn set(mask: libc::mode_t) -> Self {
        // SAFETY: Called only during single-threaded startup before spawning Tokio worker tasks.
        let prev = unsafe { libc::umask(mask) };
        Self(prev)
    }
}
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the previous process umask saved by `UmaskGuard::set`.
        unsafe {
            libc::umask(self.0);
        }
    }
}

/// Safely binds the Unix socket without TOCTOU permission gaps or hijacking an active daemon.
pub(crate) fn bind_socket_safely(
    sock_path: &Path,
    vortex_gid: Option<u32>,
) -> Result<UnixListener> {
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create socket directory {parent:?}"))?;
    }

    if sock_path.exists() {
        // Probe first: if a live vortexd responds, refuse to steal its socket!
        if std::os::unix::net::UnixStream::connect(sock_path).is_ok() {
            bail!(
                "Another vortexd instance is already listening on {sock_path:?}; refusing to overwrite live socket"
            );
        }
        std::fs::remove_file(sock_path)
            .with_context(|| format!("Failed to remove stale socket {sock_path:?}"))?;
    }

    let is_root = vortex_core::net::is_root();
    let allow_group = is_root && vortex_gid.is_some();
    let bind_umask = if allow_group { 0o117 } else { 0o177 };
    let perm_mode = if allow_group { 0o660 } else { 0o600 };

    let listener = {
        let _umask = UmaskGuard::set(bind_umask);
        UnixListener::bind(sock_path)
            .with_context(|| format!("Failed to bind Unix domain socket at {sock_path:?}"))?
    };

    if let Err(e) = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(perm_mode))
    {
        warn!("Could not set socket permissions to {:o}: {e}", perm_mode);
    }

    if let (true, Some(gid)) = (is_root, vortex_gid)
        && let Ok(cpath) = CString::new(sock_path.as_os_str().as_bytes())
    {
        // SAFETY: `cpath` is a valid NUL-terminated path; `uid_t::MAX` preserves existing owner.
        unsafe {
            let _ = libc::chown(cpath.as_ptr(), libc::uid_t::MAX, gid);
        }
        info!("Set socket group ownership to 'vortex' (gid {gid})");
    }

    Ok(listener)
}
