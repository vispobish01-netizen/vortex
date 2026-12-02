use crate::error::VortexError;
use age::secrecy::{ExposeSecret, SecretString};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub fn user_home_dir() -> PathBuf {
    if let Ok(u) = std::env::var("SUDO_USER") {
        if !u.is_empty() && u != "root" {
            return PathBuf::from("/home").join(u);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home);
        }
    }
    PathBuf::from("/root")
}

pub fn user_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("VORTEX_DATA_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    if unsafe { libc::geteuid() == 0 } {
        if let Ok(u) = std::env::var("SUDO_USER") {
            if !u.is_empty() && u != "root" {
                return PathBuf::from("/home").join(u).join(".local/share/vortex");
            }
        }
    }
    if let Ok(data_home) = std::env::var("XDG_DATA_HOME") {
        if !data_home.is_empty() {
            return PathBuf::from(data_home).join("vortex");
        }
    }
    user_home_dir().join(".local/share/vortex")
}

pub fn user_config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("VORTEX_CONFIG_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    let candidate = user_home_dir().join(".config").join("vortex");
    if candidate.exists() || user_home_dir().as_path() != Path::new("/root") {
        return candidate;
    }
    PathBuf::from("/etc/vortex")
}

/// Ensures files created while running as root inside a user's home/config tree
/// retain the real user's UID/GID instead of locking out unprivileged tools/daemons.
pub fn fix_file_ownership(path: &Path) {
    if unsafe { libc::geteuid() != 0 } {
        return;
    }

    let mut target_uid_gid: Option<(u32, u32)> = None;
    if let Ok(uid_str) = std::env::var("SUDO_UID") {
        if let Ok(uid) = uid_str.parse::<u32>() {
            if uid != 0 {
                let gid = std::env::var("SUDO_GID")
                    .ok()
                    .and_then(|g| g.parse::<u32>().ok())
                    .unwrap_or(uid);
                target_uid_gid = Some((uid, gid));
            }
        }
    }

    if target_uid_gid.is_none() {
        let mut cur = path.parent();
        while let Some(anc) = cur {
            if anc == Path::new("/") || anc == Path::new("/home") || anc == Path::new("/etc") {
                break;
            }
            if let Ok(meta) = fs::metadata(anc) {
                if meta.uid() != 0 {
                    target_uid_gid = Some((meta.uid(), meta.gid()));
                    break;
                }
            }
            cur = anc.parent();
        }
    }

    if let Some((uid, gid)) = target_uid_gid {
        if let Ok(c_str) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
            unsafe {
                libc::chown(c_str.as_ptr(), uid, gid);
            }
        }
    }
}

/// Repairs root-owned files inside a user-owned config/data directory (up to depth 2)
/// so unprivileged `vortex` / `vortexd` are never locked out after `sudo vortex` runs.
pub fn repair_user_tree_ownership(dir: &Path) {
    if unsafe { libc::geteuid() != 0 } || !dir.is_dir() {
        return;
    }
    let home = user_home_dir();
    if home == Path::new("/root") || !dir.starts_with(&home) {
        return;
    }
    fix_file_ownership(dir);
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if fs::symlink_metadata(&p)
                .map(|m| m.uid() == 0)
                .unwrap_or(false)
            {
                fix_file_ownership(&p);
            }
            if p.is_dir() {
                if let Ok(sub) = fs::read_dir(&p) {
                    for sub_entry in sub.flatten() {
                        let sp = sub_entry.path();
                        if fs::symlink_metadata(&sp)
                            .map(|m| m.uid() == 0)
                            .unwrap_or(false)
                        {
                            fix_file_ownership(&sp);
                        }
                    }
                }
            }
        }
    }
}

pub fn generate_secure_token() -> String {
    let mut bytes = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut bytes);
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1337);
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = ((now >> (i % 16)) ^ (i as u128)) as u8;
        }
    }
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

pub fn get_or_create_master_key() -> Result<String, VortexError> {
    let service = "vortex";
    let user = "master_key";
    let key_file = user_config_dir().join(".key");

    // 1. Check local key file first so root (sudo) and unprivileged user daemon always share the same key
    if key_file.exists() {
        match fs::read_to_string(&key_file) {
            Ok(key) => {
                let key = key.trim().to_string();
                if !key.is_empty() {
                    return Ok(key);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(VortexError::Crypto(format!(
                    "Master key at {} is unreadable (owned by root? Run `sudo vortex` once to repair file ownership): {e}",
                    key_file.display()
                )));
            }
            Err(_) => {}
        }
    }

    // 2. Check OS keyring (only reliable for non-root user session)
    if unsafe { libc::geteuid() != 0 } {
        if let Ok(entry) = keyring::Entry::new(service, user) {
            if let Ok(password) = entry.get_password() {
                if !password.is_empty() {
                    if let Some(parent) = key_file.parent() {
                        let _ = fs::create_dir_all(parent);
                        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                    }
                    let _ = fs::write(&key_file, &password);
                    let _ = fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600));
                    return Ok(password);
                }
            }
        }
    }

    // 3. Generate new secure key and persist locally with 0600 + user ownership
    let new_key = generate_secure_token();
    if let Some(parent) = key_file.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        fix_file_ownership(parent);
    }
    fs::write(&key_file, &new_key)?;
    let _ = fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600));
    fix_file_ownership(&key_file);

    if unsafe { libc::geteuid() != 0 } {
        if let Ok(entry) = keyring::Entry::new(service, user) {
            let _ = entry.set_password(&new_key);
        }
    }

    Ok(new_key)
}

/// Fast age x25519 identity cached at ~/.config/vortex/.identity (zero KDF overhead per profile).
pub fn get_or_create_x25519_identity() -> Result<age::x25519::Identity, VortexError> {
    let id_file = user_config_dir().join(".identity");
    if id_file.exists() {
        if let Ok(raw) = fs::read_to_string(&id_file) {
            let line = raw
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'));
            if let Some(key_str) = line {
                if let Ok(id) = age::x25519::Identity::from_str(key_str) {
                    return Ok(id);
                }
            }
        }
    }

    let id = age::x25519::Identity::generate();
    if let Some(parent) = id_file.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        fix_file_ownership(parent);
    }
    let content = format!(
        "# public key: {}\n{}\n",
        id.to_public(),
        id.to_string().expose_secret()
    );
    fs::write(&id_file, content)?;
    let _ = fs::set_permissions(&id_file, fs::Permissions::from_mode(0o600));
    fix_file_ownership(&id_file);
    Ok(id)
}

pub fn encrypt_fast(plaintext: &str) -> Result<Vec<u8>, VortexError> {
    let id = get_or_create_x25519_identity()?;
    let pubkey = id.to_public();
    age::encrypt(&pubkey, plaintext.as_bytes())
        .map_err(|e| VortexError::Crypto(format!("Failed to encrypt with age x25519: {e}")))
}

pub fn decrypt_auto(ciphertext: &[u8]) -> Result<String, VortexError> {
    // Check ASCII age recipient stanza bytes without failing on trailing binary payload bytes
    let header_slice = &ciphertext[..ciphertext.len().min(512)];
    if header_slice.windows(9).any(|w| w == b"-> X25519") {
        let id = get_or_create_x25519_identity()?;
        let plain = age::decrypt(&id, ciphertext)
            .map_err(|e| VortexError::Crypto(format!("x25519 decryption failed: {e}")))?;
        return String::from_utf8(plain)
            .map_err(|e| VortexError::Crypto(format!("Decrypted payload is not UTF-8: {e}")));
    }
    let key = get_or_create_master_key()?;
    decrypt_secret(ciphertext, &key)
}

pub fn encrypt_secret(plaintext: &str, passphrase: &str) -> Result<Vec<u8>, VortexError> {
    let encryptor =
        age::Encryptor::with_user_passphrase(SecretString::from(passphrase.to_string()));
    let mut ciphertext = vec![];
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(|e| VortexError::Crypto(format!("Failed to wrap age encryptor output: {e}")))?;
    writer.write_all(plaintext.as_bytes())?;
    writer
        .finish()
        .map_err(|e| VortexError::Crypto(format!("Failed to finish age encryption: {e}")))?;
    Ok(ciphertext)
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
    fn test_age_encryption_roundtrip() {
        let secret = "vless://b6a03649-61f4-41aa-a51b-402c3cc6c547@example.com:443?type=grpc";
        let passphrase = "test_secure_passphrase_123!";
        let encrypted = encrypt_secret(secret, passphrase).unwrap();
        assert!(!encrypted.is_empty());
        assert_ne!(encrypted, secret.as_bytes());

        let decrypted = decrypt_secret(&encrypted, passphrase).unwrap();
        assert_eq!(decrypted, secret);
    }

    #[test]
    fn test_age_decryption_wrong_passphrase_fails() {
        let secret = "top_secret_credentials";
        let encrypted = encrypt_secret(secret, "correct_pass").unwrap();
        let res = decrypt_secret(&encrypted, "wrong_pass");
        assert!(res.is_err());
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
}
