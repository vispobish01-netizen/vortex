#![expect(
    unsafe_code,
    reason = "POSIX reentrant getpwnam_r/getpwuid_r and lchown"
)]
use crate::error::VortexError;
use age::secrecy::{ExposeSecret, SecretString};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::{Zeroize, Zeroizing};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn lookup_passwd_home(username: &str) -> Option<PathBuf> {
    if username.is_empty()
        || username == "root"
        || username.contains('/')
        || username.contains('\0')
        || username.contains("..")
    {
        return None;
    }
    let c_user = CString::new(username).ok()?;
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `c_user` is a valid NUL-terminated string, `pwd` and `buf` are valid writable
    // buffers for the duration of the call, and `getpwnam_r` is thread-safe.
    let rc = unsafe {
        libc::getpwnam_r(
            c_user.as_ptr(),
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return None;
    }
    // SAFETY: `rc == 0` and `result != null` guarantees `pwd` is initialized and `pw_dir`
    // points into `buf` (still alive) if non-null.
    let pw = unsafe { pwd.assume_init() };
    if pw.pw_dir.is_null() {
        return None;
    }
    // SAFETY: `pw.pw_dir` is a non-null NUL-terminated string inside `buf`, which stays live here.
    let dir = unsafe { CStr::from_ptr(pw.pw_dir) };
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes()));
    (path.is_absolute() && path != Path::new("/")).then_some(path)
}

fn lookup_uid_home(uid: u32) -> Option<PathBuf> {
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
        return None;
    }
    // SAFETY: `rc == 0` and `result != null` guarantees `pwd` is initialized and `pw_dir`
    // points into `buf` (still alive) if non-null.
    let pw = unsafe { pwd.assume_init() };
    if pw.pw_dir.is_null() {
        return None;
    }
    // SAFETY: `pw.pw_dir` is a non-null NUL-terminated string inside `buf`, which stays live here.
    let dir = unsafe { CStr::from_ptr(pw.pw_dir) };
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes()));
    (path.is_absolute() && path != Path::new("/")).then_some(path)
}

pub fn user_home_dir() -> PathBuf {
    let euid = crate::net::effective_uid();
    if euid == 0
        && let Ok(u) = std::env::var("SUDO_USER")
        && let Some(home) = lookup_passwd_home(&u)
    {
        return home;
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home);
    }
    if let Some(home) = lookup_uid_home(euid) {
        return home;
    }
    PathBuf::from("/root")
}

pub fn user_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("VORTEX_DATA_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    if crate::net::is_root()
        && let Ok(u) = std::env::var("SUDO_USER")
        && let Some(home) = lookup_passwd_home(&u)
    {
        return home.join(".local/share/vortex");
    }
    if let Ok(data_home) = std::env::var("XDG_DATA_HOME")
        && !data_home.is_empty()
    {
        return PathBuf::from(data_home).join("vortex");
    }
    user_home_dir().join(".local/share/vortex")
}

pub fn user_config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("VORTEX_CONFIG_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    let candidate = user_home_dir().join(".config").join("vortex");
    if candidate.exists() || user_home_dir().as_path() != Path::new("/root") {
        return candidate;
    }
    PathBuf::from("/etc/vortex")
}

fn is_protected_system_path(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some(
            "/" | "/tmp"
                | "/var"
                | "/var/tmp"
                | "/etc"
                | "/usr"
                | "/run"
                | "/run/user"
                | "/home"
                | "/root"
        )
    )
}

fn resolve_sudo_uid_gid() -> Option<(u32, u32)> {
    let uid = std::env::var("SUDO_UID").ok()?.parse::<u32>().ok()?;
    if uid == 0 {
        return None;
    }
    let gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|g| g.parse::<u32>().ok())
        .unwrap_or(uid);
    Some((uid, gid))
}

/// Safely restores user UID/GID on files created while running as root inside a user's home
/// or user runtime tree. Never follows symlinks (`lchown`) and never touches system root dirs
/// such as `/tmp`, `/etc`, `/run`, or `/`.
pub fn fix_file_ownership(path: &Path) {
    if !crate::net::is_root() || is_protected_system_path(path) {
        return;
    }

    // Never follow symlinks: check lstat first
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }

    let home = user_home_dir();
    let allowed_by_home = home != Path::new("/root") && path.starts_with(&home);
    let allowed_by_run = resolve_sudo_uid_gid()
        .is_some_and(|(uid, _)| path.starts_with(PathBuf::from(format!("/run/user/{uid}"))));

    if !allowed_by_home && !allowed_by_run {
        return;
    }

    let mut target_uid_gid = resolve_sudo_uid_gid();
    if target_uid_gid.is_none() {
        let mut cur = path.parent();
        while let Some(anc) = cur {
            if is_protected_system_path(anc) {
                break;
            }
            if let Ok(m) = fs::symlink_metadata(anc)
                && !m.file_type().is_symlink()
                && m.uid() != 0
            {
                target_uid_gid = Some((m.uid(), m.gid()));
                break;
            }
            cur = anc.parent();
        }
    }

    if let Some((uid, gid)) = target_uid_gid
        && let Ok(c_str) = CString::new(path.as_os_str().as_bytes())
    {
        // SAFETY: `c_str` is a valid NUL-terminated path; `lchown` does not follow symlinks.
        unsafe {
            libc::lchown(c_str.as_ptr(), uid, gid);
        }
    }
}

/// Repairs root-owned non-symlink files inside a user-owned config/data directory (up to depth 2)
/// so unprivileged `vortex` / `vortexd` are never locked out after `sudo vortex` runs.
/// Strictly refuses to follow symlinks or escape the user's home directory.
pub fn repair_user_tree_ownership(dir: &Path) {
    if !crate::net::is_root() {
        return;
    }
    let Ok(canon_home) = fs::canonicalize(user_home_dir()) else {
        return;
    };
    if canon_home == Path::new("/root") {
        return;
    }
    let Ok(canon_dir) = fs::canonicalize(dir) else {
        return;
    };
    if !canon_dir.starts_with(&canon_home) || !canon_dir.is_dir() {
        return;
    }
    fix_file_ownership(&canon_dir);

    let Ok(entries) = fs::read_dir(&canon_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.uid() == 0 {
            fix_file_ownership(&p);
        }
        if meta.file_type().is_dir()
            && let Ok(sub) = fs::read_dir(&p)
        {
            for sub_entry in sub.flatten() {
                let sp = sub_entry.path();
                if let Ok(sm) = fs::symlink_metadata(&sp)
                    && !sm.file_type().is_symlink()
                    && sm.uid() == 0
                {
                    fix_file_ownership(&sp);
                }
            }
        }
    }
}

/// Validates a safe single-segment identifier for filenames (profiles, subscriptions).
pub fn validate_safe_id(id: &str) -> Result<(), VortexError> {
    if id.is_empty()
        || id.len() > 128
        || id.starts_with('.')
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(VortexError::Config(format!(
            "Invalid identifier '{id}': only ASCII alphanumeric, '-', and '_' are allowed"
        )));
    }
    Ok(())
}

/// Atomically writes `content` to `path` with the exact Unix `mode` from creation (no TOCTOU
/// world-readable window), fsyncs before rename, and removes temp file on failure.
pub fn atomic_write_mode(path: &Path, content: &[u8], mode: u32) -> Result<(), VortexError> {
    let parent = path
        .parent()
        .ok_or_else(|| VortexError::Config(format!("Path has no parent directory: {path:?}")))?;
    if !parent.exists() {
        fs::create_dir_all(parent)?;
        if !is_protected_system_path(parent) && mode == 0o600 {
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        fix_file_ownership(parent);
    }

    let base_name = path
        .file_name()
        .map_or_else(|| "vortex".into(), |n| n.to_string_lossy().into_owned());

    let mut attempt = 0u32;
    let (mut file, tmp_path) = loop {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{base_name}.tmp.{}.{seq}", std::process::id());
        let candidate = parent.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&candidate)
        {
            Ok(f) => break (f, candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 16 => {
                attempt += 1;
            }
            Err(e) => return Err(VortexError::Io(e)),
        }
    };

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(VortexError::Io(e));
    }
    drop(file);

    // Explicitly enforce mode regardless of process umask
    if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VortexError::Io(e));
    }
    fix_file_ownership(&tmp_path);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VortexError::Io(e));
    }
    fix_file_ownership(path);
    Ok(())
}

/// RAII advisory exclusive file lock protecting concurrent read-modify-write ops.
pub struct FileLock {
    _file: File,
}

pub fn acquire_file_lock(lock_path: &Path) -> Result<FileLock, VortexError> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
        fix_file_ownership(parent);
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(lock_path)?;
    fix_file_ownership(lock_path);
    file.lock()?;
    Ok(FileLock { _file: file })
}

/// Generates a 256-bit cryptographically random hex token from `/dev/urandom` (fails closed).
pub fn generate_secure_token() -> Result<Zeroizing<String>, VortexError> {
    let mut bytes = [0u8; 32];
    let mut f = File::open("/dev/urandom")
        .map_err(|e| VortexError::Crypto(format!("Failed to open /dev/urandom: {e}")))?;
    f.read_exact(&mut bytes)
        .map_err(|e| VortexError::Crypto(format!("Failed to read random entropy: {e}")))?;
    let mut hex = Zeroizing::new(String::with_capacity(64));
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut *hex, "{b:02x}");
    }
    bytes.zeroize();
    Ok(hex)
}

fn read_legacy_master_key() -> Result<Zeroizing<String>, VortexError> {
    let key_file = user_config_dir().join(".key");
    let key = fs::read_to_string(&key_file).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            VortexError::Crypto(format!(
                "Legacy master key at {} is unreadable (owned by root?): {e}",
                key_file.display()
            ))
        } else {
            VortexError::Crypto(format!(
                "Legacy master key not found at {}: {e}",
                key_file.display()
            ))
        }
    })?;
    let trimmed = key.trim().to_string();
    if trimmed.is_empty() {
        return Err(VortexError::Crypto(
            "Legacy master key file is empty".into(),
        ));
    }
    Ok(Zeroizing::new(trimmed))
}

fn parse_identity_content(raw: &str, path: &Path) -> Result<age::x25519::Identity, VortexError> {
    let line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| {
            VortexError::Crypto(format!(
                "Identity file {} contains no key line (refusing to overwrite)",
                path.display()
            ))
        })?;
    age::x25519::Identity::from_str(line).map_err(|e| {
        VortexError::Crypto(format!(
            "Identity file {} is malformed (refusing to overwrite): {e}",
            path.display()
        ))
    })
}

/// Fast age x25519 identity at `~/.config/vortex/.identity` (zero KDF overhead per profile).
/// Created atomically with `O_CREAT | O_EXCL | 0o600`; refuses to overwrite an existing
/// unreadable or corrupted identity file so encrypted profiles are never orphaned.
pub fn get_or_create_x25519_identity() -> Result<age::x25519::Identity, VortexError> {
    let id_file = user_config_dir().join(".identity");

    match fs::read_to_string(&id_file) {
        Ok(raw) => return parse_identity_content(&raw, &id_file),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(VortexError::Crypto(format!(
                "Cannot read identity file {}: {e}",
                id_file.display()
            )));
        }
    }

    if let Some(parent) = id_file.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        fix_file_ownership(parent);
    }

    let id = age::x25519::Identity::generate();
    let content = Zeroizing::new(format!(
        "# public key: {}\n{}\n",
        id.to_public(),
        id.to_string().expose_secret()
    ));

    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&id_file)
    {
        Ok(mut f) => {
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            drop(f);
            let _ = fs::set_permissions(&id_file, fs::Permissions::from_mode(0o600));
            fix_file_ownership(&id_file);
            Ok(id)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let raw = fs::read_to_string(&id_file)?;
            parse_identity_content(&raw, &id_file)
        }
        Err(e) => Err(VortexError::Io(e)),
    }
}

pub fn encrypt_fast(plaintext: &str) -> Result<Vec<u8>, VortexError> {
    let id = get_or_create_x25519_identity()?;
    let pubkey = id.to_public();
    age::encrypt(&pubkey, plaintext.as_bytes())
        .map_err(|e| VortexError::Crypto(format!("Failed to encrypt with age x25519: {e}")))
}

pub fn decrypt_auto(ciphertext: &[u8]) -> Result<String, VortexError> {
    // Parse the age header via the real decryptor rather than raw byte substring matching.
    if let Ok(decryptor) = age::Decryptor::new_buffered(ciphertext)
        && let Ok(id) = get_or_create_x25519_identity()
        && let Ok(mut reader) = decryptor.decrypt(std::iter::once(&id as &dyn age::Identity))
    {
        let mut plaintext = String::new();
        reader.read_to_string(&mut plaintext)?;
        return Ok(plaintext);
    }
    let key = read_legacy_master_key()?;
    decrypt_secret(ciphertext, &key)
}

pub fn decrypt_secret(ciphertext: &[u8], passphrase: &str) -> Result<String, VortexError> {
    let decryptor = age::Decryptor::new_buffered(ciphertext)
        .map_err(|e| VortexError::Crypto(format!("Invalid age header format: {e}")))?;
    let identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_string()));
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|e| VortexError::Crypto(format!("Passphrase decryption failed: {e}")))?;
    let mut plaintext = String::new();
    reader.read_to_string(&mut plaintext)?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secure_token_entropy() {
        let t1 = generate_secure_token().unwrap();
        let t2 = generate_secure_token().unwrap();
        assert_eq!(t1.len(), 64);
        assert_ne!(&*t1, &*t2);
    }

    #[test]
    fn test_x25519_direct_roundtrip() {
        let id = age::x25519::Identity::generate();
        let pubkey = id.to_public();
        let secret = b"vless://secret@example.com:443?security=reality";
        let enc = age::encrypt(&pubkey, secret).unwrap();
        let dec = age::decrypt(&id, &enc).unwrap();
        assert_eq!(dec, secret);
    }

    #[test]
    fn test_legacy_scrypt_decrypt_roundtrip() {
        let secret = "vless://b6a03649-61f4-41aa-a51b-402c3cc6c547@example.com:443?type=grpc";
        let passphrase = "test_secure_passphrase_123!";
        let encryptor =
            age::Encryptor::with_user_passphrase(SecretString::from(passphrase.to_string()));
        let mut encrypted = vec![];
        let mut writer = encryptor.wrap_output(&mut encrypted).unwrap();
        writer.write_all(secret.as_bytes()).unwrap();
        writer.finish().unwrap();

        let decrypted = decrypt_secret(&encrypted, passphrase).unwrap();
        assert_eq!(decrypted, secret);
        assert!(decrypt_secret(&encrypted, "wrong_pass").is_err());
    }

    #[test]
    fn test_validate_safe_id_blocks_traversal() {
        assert!(validate_safe_id("my-node_01").is_ok());
        assert!(validate_safe_id("../etc/passwd").is_err());
        assert!(validate_safe_id("foo/bar").is_err());
        assert!(validate_safe_id(".hidden").is_err());
        assert!(validate_safe_id("").is_err());
    }

    #[test]
    fn test_atomic_write_mode_0600() {
        let dir = std::env::temp_dir().join(format!("vortex_crypto_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("secret.txt");
        atomic_write_mode(&p, b"top-secret", 0o600).unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_to_string(&p).unwrap(), "top-secret");
        let _ = fs::remove_dir_all(&dir);
    }
}
