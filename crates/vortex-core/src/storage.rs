use crate::crypto::{
    acquire_file_lock, atomic_write_mode, decrypt_auto, encrypt_fast, user_config_dir,
    validate_safe_id,
};
use crate::error::VortexError;
use crate::model::{Kind, OperationalMode, Profile, Subscription};
use crate::parser::{parse_any, parse_any_str};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

type CachedProfileEntry = (Option<SystemTime>, u64, Profile);
static SUB_HDR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn profile_cache() -> &'static Mutex<HashMap<PathBuf, CachedProfileEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedProfileEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn invalidate_profile_cache(path: &Path) {
    if let Ok(mut guard) = profile_cache().lock() {
        guard.remove(path);
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn config_dir() -> PathBuf {
    user_config_dir()
}

pub fn profiles_dir() -> PathBuf {
    config_dir().join("profiles")
}

pub fn subs_file() -> PathBuf {
    config_dir().join("subscriptions.json")
}

pub fn last_file() -> PathBuf {
    config_dir().join("last")
}

pub fn mode_file() -> PathBuf {
    config_dir().join("mode")
}

fn store_lock_path() -> PathBuf {
    config_dir().join(".store.lock")
}

pub fn get_mode_preference() -> OperationalMode {
    if let Ok(m) = std::env::var("VORTEX_MODE") {
        let m = m.trim().to_ascii_lowercase();
        if m == "proxy" || m == "socks" || m == "http" {
            return OperationalMode::Proxy;
        }
        if m == "tunnel" || m == "tun" || m == "vpn" {
            return OperationalMode::Tunnel;
        }
    }
    let user_path = mode_file();
    if let Ok(content) = fs::read_to_string(&user_path) {
        let m = content.trim().to_ascii_lowercase();
        if m == "proxy" || m == "socks" || m == "http" {
            return OperationalMode::Proxy;
        }
        if m == "tunnel" || m == "tun" || m == "vpn" {
            return OperationalMode::Tunnel;
        }
    }
    let sys_path = Path::new("/etc/vortex/mode");
    if let Ok(content) = fs::read_to_string(sys_path) {
        let m = content.trim().to_ascii_lowercase();
        if m == "proxy" || m == "socks" || m == "http" {
            return OperationalMode::Proxy;
        }
    }
    OperationalMode::Tunnel
}

pub fn set_mode_preference(mode: OperationalMode) -> Result<(), VortexError> {
    let _ = ensure_dirs();
    let path = mode_file();
    atomic_write(&path, mode.as_str().as_bytes())?;
    Ok(())
}

pub fn ensure_dirs() -> Result<(), VortexError> {
    let cfg = config_dir();
    fs::create_dir_all(&cfg)?;
    let _ = fs::set_permissions(&cfg, fs::Permissions::from_mode(0o700));
    crate::crypto::fix_file_ownership(&cfg);

    let prof = profiles_dir();
    fs::create_dir_all(&prof)?;
    let _ = fs::set_permissions(&prof, fs::Permissions::from_mode(0o700));
    crate::crypto::fix_file_ownership(&prof);

    Ok(())
}

/// Performs an atomic file write with strict 0600 permissions from creation (no TOCTOU window).
pub fn atomic_write(path: &Path, content: &[u8]) -> Result<(), VortexError> {
    atomic_write_mode(path, content, 0o600)
}

/// Stored representation of a Profile on disk (sensitive data encrypted via age X25519).
#[derive(Serialize, Deserialize, Clone, Debug)]
struct StoredProfile {
    pub id: String,
    pub name: String,
    pub kind: Kind,
    pub server: String,
    pub encrypted_data: Option<String>,
    pub plaintext_data: Option<String>,
    pub sub_id: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub group: Option<String>,
    pub created_at: Option<u64>,
    pub updated_at: Option<u64>,
    #[serde(default)]
    pub engine: crate::model::CoreEngine,
    #[serde(default)]
    pub payload_kind: crate::model::ProfilePayloadKind,
}

#[derive(Serialize, Deserialize)]
struct EncryptedSubsEnvelope {
    encrypted_subs: String,
}

pub fn save_profile_to_dir(p: &Profile, dir: &Path) -> Result<(), VortexError> {
    validate_safe_id(&p.id)?;
    fs::create_dir_all(dir)?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    crate::crypto::fix_file_ownership(dir);

    let enc_bytes = encrypt_fast(&p.data)?;
    let enc_b64 = base64::engine::general_purpose::STANDARD.encode(enc_bytes);

    let stored = StoredProfile {
        id: p.id.clone(),
        name: p.name.clone(),
        kind: p.kind,
        server: p.server.clone(),
        encrypted_data: Some(enc_b64),
        plaintext_data: None,
        sub_id: p.sub_id.clone(),
        tags: p.tags.clone(),
        group: p.group.clone(),
        created_at: p.created_at.or(Some(now_secs())),
        updated_at: Some(now_secs()),
        engine: p.engine,
        payload_kind: p.payload_kind,
    };

    let json = serde_json::to_string_pretty(&stored)?;
    let path = dir.join(format!("{}.json", p.id));
    atomic_write(&path, json.as_bytes())?;
    invalidate_profile_cache(&path);
    Ok(())
}

pub fn save_profile(p: &Profile) -> Result<(), VortexError> {
    ensure_dirs()?;
    save_profile_to_dir(p, &profiles_dir())
}

pub fn load_profile_from_path(path: &Path) -> Result<Profile, VortexError> {
    let meta = fs::metadata(path).ok();
    let mtime = meta.as_ref().and_then(|m| m.modified().ok());
    let size = meta.as_ref().map_or(0, std::fs::Metadata::len);

    if let Ok(guard) = profile_cache().lock()
        && let Some((c_mtime, c_size, c_prof)) = guard.get(path)
        && *c_mtime == mtime
        && *c_size == size
    {
        return Ok(c_prof.clone());
    }

    let content = fs::read_to_string(path)?;

    if let Ok(stored) = serde_json::from_str::<StoredProfile>(&content) {
        let data_opt = if let Some(enc_b64) = stored.encrypted_data {
            let enc_bytes = base64::engine::general_purpose::STANDARD
                .decode(enc_b64)
                .map_err(|e| {
                    VortexError::Crypto(format!("Invalid base64 in encrypted data: {e}"))
                })?;
            Some(decrypt_auto(&enc_bytes)?)
        } else {
            stored.plaintext_data
        };

        if let Some(data) = data_opt {
            let mut p = Profile::new(stored.id, stored.name, stored.kind, stored.server, data);
            p.sub_id = stored.sub_id;
            p.tags = stored.tags;
            p.group = stored.group;
            p.created_at = stored.created_at;
            p.updated_at = stored.updated_at;
            p.engine = stored.engine;
            p.payload_kind = stored.payload_kind;
            p.populate_metadata();
            if let Ok(mut guard) = profile_cache().lock() {
                guard.insert(path.to_path_buf(), (mtime, size, p.clone()));
            }
            return Ok(p);
        }
    }

    let mut legacy: Profile = serde_json::from_str(&content)?;
    legacy.populate_metadata();
    if let Ok(mut guard) = profile_cache().lock() {
        guard.insert(path.to_path_buf(), (mtime, size, legacy.clone()));
    }
    Ok(legacy)
}

pub fn load_all() -> Vec<Profile> {
    let _ = ensure_dirs();
    let mut profiles = vec![];
    let mut seen_ids = HashSet::new();
    let mut live_paths = HashSet::new();

    let user_dir = profiles_dir();
    if let Ok(entries) = fs::read_dir(&user_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|x| x.to_str()) == Some("json") {
                live_paths.insert(path.clone());
                match load_profile_from_path(&path) {
                    Ok(p) => {
                        if seen_ids.insert(p.id.clone()) {
                            profiles.push(p);
                        }
                    }
                    Err(e) => {
                        tracing::warn!("Skipping unreadable profile {}: {e}", path.display());
                    }
                }
            }
        }
    }

    // Prune deleted paths from in-memory cache
    if let Ok(mut guard) = profile_cache().lock() {
        guard.retain(|k, _| live_paths.contains(k));
    }

    profiles.sort_by(|a, b| {
        a.name
            .bytes()
            .map(|c| c.to_ascii_lowercase())
            .cmp(b.name.bytes().map(|c| c.to_ascii_lowercase()))
    });
    profiles
}

pub fn remove(id: &str) -> Result<(), VortexError> {
    validate_safe_id(id)?;
    let _lock = acquire_file_lock(&store_lock_path())?;
    let path = profiles_dir().join(format!("{id}.json"));
    invalidate_profile_cache(&path);
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

pub fn load_by_id(id: &str) -> Result<Profile, VortexError> {
    validate_safe_id(id)?;
    let direct = profiles_dir().join(format!("{id}.json"));
    if direct.is_file() {
        return load_profile_from_path(&direct);
    }
    load_all()
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| VortexError::NotFound(format!("Profile '{id}' not found")))
}

pub fn rename(id: &str, new_name: &str) -> Result<(), VortexError> {
    validate_safe_id(id)?;
    let new_name = new_name.trim();
    if new_name.is_empty() {
        return Err(VortexError::Config("Profile name cannot be empty".into()));
    }
    let _lock = acquire_file_lock(&store_lock_path())?;
    let mut p = load_by_id(id)?;
    p.name = new_name.to_string();
    p.updated_at = Some(now_secs());
    save_profile(&p)?;
    Ok(())
}

/// Inserts a validated custom profile with a unique slug ID and returns the persisted profile.
pub fn import_custom_profile(mut p: Profile) -> Result<Profile, VortexError> {
    let _lock = acquire_file_lock(&store_lock_path())?;
    ensure_dirs()?;
    let existing = load_all();
    let ids: HashSet<String> = existing.iter().map(|x| x.id.clone()).collect();
    let base_id = slug(&p.name);
    let mut id = base_id.clone();
    let mut idx = 2;
    while ids.contains(&id) || profiles_dir().join(format!("{id}.json")).exists() {
        id = format!("{base_id}-{idx}");
        idx += 1;
    }
    if idx > 2 {
        p.name = format!("{} {}", p.name, idx - 1);
    }
    p.id = id;
    p.created_at = Some(now_secs());
    p.updated_at = Some(now_secs());
    save_profile(&p)?;
    Ok(p)
}

/// Updates an existing profile's payload in place, preserving its `id`, `sub_id`, `tags`, and `group`.
pub fn update_profile_payload(
    id: &str,
    new_name: Option<&str>,
    engine_hint: Option<crate::model::CoreEngine>,
    raw_payload: &str,
) -> Result<Profile, VortexError> {
    validate_safe_id(id)?;
    let _lock = acquire_file_lock(&store_lock_path())?;
    let existing = load_by_id(id)?;
    let trimmed = raw_payload.trim();
    if trimmed.is_empty() {
        return Err(VortexError::Config(
            "Profile payload cannot be empty".into(),
        ));
    }

    let mut updated = if trimmed.starts_with('{') {
        let (prof, _) = crate::custom::parse_and_validate_custom(
            trimmed,
            new_name.or(Some(&existing.name)),
            engine_hint,
        )?;
        prof
    } else {
        let mut list = parse_any_str(trimmed)?;
        if list.is_empty() {
            return Err(VortexError::Parse("No valid profile found".into()));
        }
        let mut prof = list.remove(0);
        if let Some(n) = new_name.map(str::trim).filter(|s| !s.is_empty()) {
            prof.name = n.to_string();
        }
        if let Some(eng) = engine_hint {
            prof.engine = eng;
        }
        prof
    };

    updated.id = existing.id.clone();
    updated.created_at = existing.created_at.or(Some(now_secs()));
    updated.updated_at = Some(now_secs());
    updated.sub_id = existing.sub_id.clone();
    updated.tags = existing.tags.clone();
    updated.group = existing.group.clone();
    if new_name.is_none() && updated.name.trim().is_empty() {
        updated.name = existing.name.clone();
    }
    updated.populate_metadata();
    save_profile(&updated)?;
    Ok(updated)
}

pub fn set_last(id: &str) {
    if validate_safe_id(id).is_ok() {
        let _ = atomic_write(&last_file(), id.as_bytes());
    }
}

pub fn last() -> Option<String> {
    if let Ok(s) = fs::read_to_string(last_file()) {
        let t = s.trim().to_string();
        if !t.is_empty() && validate_safe_id(&t).is_ok() {
            return Some(t);
        }
    }
    None
}

// ───────────────────────── Subscriptions ─────────────────────────

pub fn load_subs() -> Vec<Subscription> {
    let Ok(raw) = fs::read_to_string(subs_file()) else {
        return Vec::new();
    };
    if let Ok(env) = serde_json::from_str::<EncryptedSubsEnvelope>(&raw)
        && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&env.encrypted_subs)
        && let Ok(plain) = decrypt_auto(&bytes)
        && let Ok(subs) = serde_json::from_str::<Vec<Subscription>>(&plain)
    {
        return subs;
    }
    serde_json::from_str::<Vec<Subscription>>(&raw).unwrap_or_default()
}

pub fn save_subs(subs: &[Subscription]) -> Result<(), VortexError> {
    ensure_dirs()?;
    let path = subs_file();
    let plain_json = serde_json::to_string_pretty(subs)?;
    let enc_bytes = encrypt_fast(&plain_json)?;
    let envelope = EncryptedSubsEnvelope {
        encrypted_subs: base64::engine::general_purpose::STANDARD.encode(enc_bytes),
    };
    let json = serde_json::to_string_pretty(&envelope)?;
    atomic_write(&path, json.as_bytes())?;
    Ok(())
}

pub fn slug(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let mut out = s
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if out.is_empty() {
        out = "node".into();
    }
    out.truncate(32);
    out = out.trim_matches('-').to_string();
    if out.is_empty() { "node".into() } else { out }
}

pub fn sub_name_from_url(url_str: &str) -> (String, String) {
    let parsed = url::Url::parse(url_str).ok();
    let fragment = parsed
        .as_ref()
        .and_then(|u| u.fragment())
        .map(|s| {
            percent_encoding::percent_decode_str(s)
                .decode_utf8_lossy()
                .to_string()
        })
        .filter(|s| !s.trim().is_empty());
    let host = parsed
        .as_ref()
        .and_then(|u| u.host_str())
        .map_or_else(|| "subscription".into(), String::from);
    let name = fragment.unwrap_or_else(|| host.clone());
    let mut base_id = slug(&name);
    if base_id.is_empty() {
        base_id = slug(&host);
    }
    (base_id, name)
}

/// Validates a remote subscription URL strictly (HTTP/HTTPS only, rejects option injection
/// and local SSRF targets unless `VORTEX_ALLOW_LOCAL_SUB=1` is explicitly set).
pub fn validate_subscription_url(raw_url: &str) -> Result<url::Url, VortexError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(VortexError::Config(
            "Invalid subscription URL (must start with http:// or https://)".into(),
        ));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| VortexError::Config(format!("Invalid subscription URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(VortexError::Config(format!(
            "Unsupported subscription URL scheme '{}' (only http/https allowed)",
            parsed.scheme()
        )));
    }
    let allow_local = std::env::var("VORTEX_ALLOW_LOCAL_SUB")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if !allow_local {
        if let Some(host) = parsed.host_str() {
            let hl = host
                .trim_matches(|c| c == '[' || c == ']')
                .to_ascii_lowercase();
            if hl == "localhost" || hl.ends_with(".localhost") {
                return Err(VortexError::Config(
                    "Refusing loopback subscription URL (set VORTEX_ALLOW_LOCAL_SUB=1 to override)"
                        .into(),
                ));
            }
            if let Ok(ip) = hl.parse::<IpAddr>() {
                let is_blocked = match ip {
                    IpAddr::V4(v4) => {
                        v4.is_loopback()
                            || v4.is_private()
                            || v4.is_link_local()
                            || v4.is_unspecified()
                            || matches!(v4.octets(), [100, 64..=127, _, _])
                    }
                    IpAddr::V6(v6) => {
                        if let Some(mapped) = v6.to_ipv4_mapped() {
                            mapped.is_loopback()
                                || mapped.is_private()
                                || mapped.is_link_local()
                                || mapped.is_unspecified()
                                || matches!(mapped.octets(), [100, 64..=127, _, _])
                        } else {
                            v6.is_loopback()
                                || v6.is_unicast_link_local()
                                || v6.is_unspecified()
                                || (v6.segments()[0] & 0xfe00) == 0xfc00
                        }
                    }
                };
                if is_blocked {
                    return Err(VortexError::Config(format!(
                        "Refusing private/local subscription host '{host}'"
                    )));
                }
            }
        } else {
            return Err(VortexError::Config("Subscription URL has no host".into()));
        }
    }
    Ok(parsed)
}

fn import_profiles_locked(imported: Vec<Profile>) -> Result<usize, VortexError> {
    if imported.is_empty() {
        return Ok(0);
    }
    let _lock = acquire_file_lock(&store_lock_path())?;
    let existing = load_all();
    let mut ids: HashSet<String> = existing.iter().map(|p| p.id.clone()).collect();
    let mut data_set: HashSet<String> = existing.iter().map(|p| p.data.clone()).collect();
    let mut count = 0;

    for mut p in imported {
        if data_set.contains(&p.data) {
            continue;
        }
        let base_id = slug(&p.name);
        let mut id = base_id.clone();
        let mut idx = 2;
        while ids.contains(&id) || profiles_dir().join(format!("{id}.json")).exists() {
            id = format!("{base_id}-{idx}");
            idx += 1;
        }
        if idx > 2 {
            p.name = format!("{} {}", p.name, idx - 1);
        }
        p.id = id.clone();
        p.created_at = Some(now_secs());
        p.updated_at = Some(now_secs());
        save_profile(&p)?;
        ids.insert(id);
        data_set.insert(p.data.clone());
        count += 1;
    }

    Ok(count)
}

/// Imports profiles from raw text / share links / proxy URIs / subscription URL **without reading arbitrary
/// local filesystem paths** (safe for IPC `vortexd` handlers).
pub fn import_str(raw: &str) -> Result<usize, VortexError> {
    let trimmed = raw.trim();
    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && !crate::parser::is_telegram_socks_url(trimmed)
        && !crate::parser::is_http_proxy_uri(trimmed)
    {
        let (_, count) = add_sub(trimmed, None)?;
        return Ok(count);
    }
    let imported = parse_any_str(trimmed)?;
    import_profiles_locked(imported)
}

/// Local CLI/TUI import supporting share links, proxy URIs, subscription URLs, JSON/YAML files, or QR images.
pub fn import(raw: &str) -> Result<usize, VortexError> {
    let trimmed = raw.trim();
    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && !crate::parser::is_telegram_socks_url(trimmed)
        && !crate::parser::is_http_proxy_uri(trimmed)
    {
        let (_, count) = add_sub(trimmed, None)?;
        return Ok(count);
    }
    let imported = parse_any(trimmed)?;
    import_profiles_locked(imported)
}

#[derive(Default, Debug, Clone)]
struct SubFetchMeta {
    upload_bytes: Option<u64>,
    download_bytes: Option<u64>,
    total_bytes: Option<u64>,
    expire_at: Option<u64>,
    title: Option<String>,
}

fn parse_subscription_headers(raw_headers: &str) -> SubFetchMeta {
    let mut meta = SubFetchMeta::default();
    for line in raw_headers.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if key == "subscription-userinfo" {
            for part in val.split(';') {
                if let Some((pk, pv)) = part.trim().split_once('=') {
                    let num = pv.trim().parse::<u64>().ok();
                    match pk.trim().to_ascii_lowercase().as_str() {
                        "upload" => meta.upload_bytes = num,
                        "download" => meta.download_bytes = num,
                        "total" => meta.total_bytes = num,
                        "expire" => meta.expire_at = num,
                        _ => {}
                    }
                }
            }
        } else if key == "profile-title" && meta.title.is_none() {
            if let Some(b64) = val.strip_prefix("base64:") {
                if let Ok(decoded) = crate::parser::decode_base64_flexible(b64.trim())
                    && let Ok(s) = String::from_utf8(decoded)
                {
                    let t = s.trim().to_string();
                    if !t.is_empty() {
                        meta.title = Some(t);
                    }
                }
            } else if !val.is_empty() {
                meta.title = Some(val.to_string());
            }
        }
    }
    meta
}

fn fetch_subscription_nodes(url: &str) -> Result<(Vec<Profile>, SubFetchMeta), VortexError> {
    let validated = validate_subscription_url(url)?;
    let url_str = validated.as_str();

    struct TempFileGuard(PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    let seq = SUB_HDR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let hdr_path =
        std::env::temp_dir().join(format!("vortex_sub_hdr_{}_{seq}.txt", std::process::id()));
    let _hdr_guard = TempFileGuard(hdr_path.clone());
    let _ = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&hdr_path);
    let hdr_str = hdr_path.to_string_lossy().to_string();

    let dump_args = ["--dump-header", hdr_str.as_str()];
    let run_fetch = |proxy: Option<&str>| {
        let mut req = crate::http::HttpRequest::get(url_str);
        req.timeout = std::time::Duration::from_secs(20);
        req.max_filesize = Some(16_777_216);
        req.proxy = proxy;
        req.extra_args = &dump_args;
        req.send()
    };

    let mut output = run_fetch(None)
        .map_err(|e| VortexError::Network(format!("Failed to fetch subscription: {e}")))?;

    if !output.status.success() && crate::tunnel::is_local_proxy_listening() {
        let proxy_url = format!("socks5h://127.0.0.1:{}", crate::tunnel::PROXY_PORT);
        if let Ok(retry_out) = run_fetch(Some(&proxy_url))
            && retry_out.status.success()
        {
            output = retry_out;
        }
    }

    let raw_hdr = fs::read_to_string(&hdr_path).unwrap_or_default();

    if !output.status.success() {
        let err_msg = format!(
            "HTTP error: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        return Err(VortexError::Network(err_msg));
    }

    let meta = parse_subscription_headers(&raw_hdr);
    let body = String::from_utf8_lossy(&output.stdout).to_string();
    // Never treat remote subscription body as local filesystem paths!
    let nodes = parse_any_str(&body)?;
    Ok((nodes, meta))
}

fn replace_sub_profiles_locked(sub_id: &str, nodes: Vec<Profile>) -> Result<usize, VortexError> {
    let existing = load_all();
    let active_id = crate::tunnel::load_session().map(|s| s.id);

    let mut old_sub_profiles: Vec<Profile> = Vec::new();
    let mut ids: HashSet<String> = HashSet::new();
    let mut other_data: HashSet<String> = HashSet::new();

    for p in existing {
        if p.sub_id.as_deref() == Some(sub_id) {
            old_sub_profiles.push(p);
        } else {
            ids.insert(p.id.clone());
            other_data.insert(p.data.clone());
        }
    }

    let mut seen_data: HashSet<String> = other_data;
    let mut kept_ids: HashSet<String> = HashSet::new();
    let mut imported_count = 0;

    for mut p in nodes {
        if seen_data.contains(&p.data) {
            continue;
        }
        p.sub_id = Some(sub_id.to_string());

        let matched_pos = old_sub_profiles
            .iter()
            .position(|old| !kept_ids.contains(&old.id) && old.data == p.data)
            .or_else(|| {
                old_sub_profiles.iter().position(|old| {
                    !kept_ids.contains(&old.id)
                        && old.server == p.server
                        && old.kind == p.kind
                        && old.name == p.name
                })
            });

        if let Some(pos) = matched_pos {
            let old = &old_sub_profiles[pos];
            p.id = old.id.clone();
            p.created_at = old.created_at.or(Some(now_secs()));
            p.updated_at = Some(now_secs());
            if p.tags.is_empty() {
                p.tags = old.tags.clone();
            }
            if p.group.is_none() {
                p.group = old.group.clone();
            }
            if p.engine == crate::model::CoreEngine::Auto
                && old.engine != crate::model::CoreEngine::Auto
            {
                p.engine = old.engine;
            }
            kept_ids.insert(p.id.clone());
            ids.insert(p.id.clone());
        } else {
            let base_id = format!("{sub_id}-{}", slug(&p.name));
            let mut id = base_id.clone();
            let mut idx = 2;
            while ids.contains(&id)
                || old_sub_profiles.iter().any(|o| {
                    !kept_ids.contains(&o.id)
                        && o.id == id
                        && active_id.as_deref() == Some(id.as_str())
                })
                || (profiles_dir().join(format!("{id}.json")).exists()
                    && !old_sub_profiles
                        .iter()
                        .any(|o| o.id == id && !kept_ids.contains(&o.id)))
            {
                id = format!("{base_id}-{idx}");
                idx += 1;
            }
            if idx > 2 {
                p.name = format!("{} {}", p.name, idx - 1);
            }
            p.id = id.clone();
            p.created_at = Some(now_secs());
            p.updated_at = Some(now_secs());
            kept_ids.insert(id.clone());
            ids.insert(id);
        }

        save_profile(&p)?;
        seen_data.insert(p.data.clone());
        imported_count += 1;
    }

    for old in old_sub_profiles {
        if !kept_ids.contains(&old.id) && active_id.as_deref() != Some(&old.id) {
            let path = profiles_dir().join(format!("{}.json", old.id));
            invalidate_profile_cache(&path);
            let _ = fs::remove_file(path);
        }
    }

    Ok(imported_count)
}

pub fn add_sub(url: &str, name: Option<&str>) -> Result<(Subscription, usize), VortexError> {
    validate_subscription_url(url)?;
    let (nodes, meta) = match fetch_subscription_nodes(url) {
        Ok(n) => n,
        Err(e) => {
            let _lock = acquire_file_lock(&store_lock_path())?;
            let mut subs = load_subs();
            if let Some(pos) = subs.iter().position(|s| s.url == url) {
                subs[pos].updated = Some(now_secs());
                subs[pos].error = Some(e.to_string());
                let _ = save_subs(&subs);
            } else {
                let (mut id, mut sub_name) = sub_name_from_url(url);
                if let Some(h) = name.filter(|s| !s.trim().is_empty()) {
                    sub_name = h.trim().to_string();
                    id = slug(&sub_name);
                }
                let base = id.clone();
                let mut idx = 2;
                while subs.iter().any(|s| s.id == id) {
                    id = format!("{base}-{idx}");
                    idx += 1;
                }
                let mut failed = Subscription::new(id, sub_name, url.to_string());
                failed.updated = Some(now_secs());
                failed.error = Some(e.to_string());
                subs.push(failed);
                let _ = save_subs(&subs);
            }
            return Err(e);
        }
    };

    let _lock = acquire_file_lock(&store_lock_path())?;
    let mut subs = load_subs();
    let (mut id, mut sub_name) = sub_name_from_url(url);
    if let Some(h) = name.filter(|s| !s.trim().is_empty()) {
        sub_name = h.trim().to_string();
        id = slug(&sub_name);
    } else if let Some(title) = meta.title {
        sub_name = title;
    }

    let existing_pos = subs.iter().position(|s| s.url == url);
    let sub_id = if let Some(pos) = existing_pos {
        subs[pos].id.clone()
    } else {
        let base = id.clone();
        let mut idx = 2;
        while subs.iter().any(|s| s.id == id) {
            id = format!("{base}-{idx}");
            idx += 1;
        }
        id
    };

    let imported_count = replace_sub_profiles_locked(&sub_id, nodes)?;

    let mut sub = Subscription::new(sub_id, sub_name, url.to_string());
    sub.count = imported_count;
    sub.updated = Some(now_secs());
    sub.upload_bytes = meta.upload_bytes;
    sub.download_bytes = meta.download_bytes;
    sub.total_bytes = meta.total_bytes;
    sub.expire_at = meta.expire_at;

    if let Some(pos) = subs.iter().position(|s| s.id == sub.id) {
        sub.auto_update_hours = subs[pos].auto_update_hours;
        subs[pos] = sub.clone();
    } else {
        subs.push(sub.clone());
    }
    save_subs(&subs)?;

    Ok((sub, imported_count))
}

pub fn update_sub(id_or_url: &str) -> Result<(Subscription, usize), VortexError> {
    let subs = load_subs();
    let sub = subs
        .iter()
        .find(|s| s.id == id_or_url || s.url == id_or_url)
        .cloned()
        .ok_or_else(|| VortexError::NotFound(format!("subscription '{id_or_url}' not found")))?;

    let (nodes, meta) = match fetch_subscription_nodes(&sub.url) {
        Ok(res) => res,
        Err(e) => {
            let _lock = acquire_file_lock(&store_lock_path())?;
            let mut all_subs = load_subs();
            if let Some(pos) = all_subs.iter().position(|s| s.id == sub.id) {
                all_subs[pos].updated = Some(now_secs());
                all_subs[pos].error = Some(e.to_string());
                let _ = save_subs(&all_subs);
            }
            return Err(e);
        }
    };

    let _lock = acquire_file_lock(&store_lock_path())?;
    let count = replace_sub_profiles_locked(&sub.id, nodes)?;

    let mut subs = load_subs();
    let mut updated_sub = sub;
    updated_sub.count = count;
    updated_sub.updated = Some(now_secs());
    updated_sub.error = None;
    if meta.upload_bytes.is_some() {
        updated_sub.upload_bytes = meta.upload_bytes;
    }
    if meta.download_bytes.is_some() {
        updated_sub.download_bytes = meta.download_bytes;
    }
    if meta.total_bytes.is_some() {
        updated_sub.total_bytes = meta.total_bytes;
    }
    if meta.expire_at.is_some() {
        updated_sub.expire_at = meta.expire_at;
    }
    if let Some(pos) = subs.iter().position(|s| s.id == updated_sub.id) {
        subs[pos] = updated_sub.clone();
    }
    save_subs(&subs)?;
    Ok((updated_sub, count))
}

pub type SubUpdateResults = Vec<(String, Result<usize, VortexError>)>;

pub fn update_all_subs() -> Result<SubUpdateResults, VortexError> {
    let subs = load_subs();
    if subs.is_empty() {
        return Err(VortexError::NotFound(
            "no subscriptions configured — use `vortex sub add <url>`".into(),
        ));
    }
    let mut results = Vec::new();
    for sub in subs {
        let name = sub.name.clone();
        match update_sub(&sub.id) {
            Ok((_, count)) => results.push((name, Ok(count))),
            Err(e) => results.push((name, Err(e))),
        }
    }
    Ok(results)
}

pub fn remove_sub(id_or_url: &str, cleanup_nodes: bool) -> Result<usize, VortexError> {
    let _lock = acquire_file_lock(&store_lock_path())?;
    let mut subs = load_subs();
    let pos = subs
        .iter()
        .position(|s| s.id == id_or_url || s.url == id_or_url)
        .ok_or_else(|| VortexError::NotFound(format!("subscription '{id_or_url}' not found")))?;
    let sub = subs.remove(pos);
    save_subs(&subs)?;

    let mut removed_count = 0;
    if cleanup_nodes {
        let active_id = crate::tunnel::load_session().map(|s| s.id);
        for p in load_all() {
            if p.sub_id.as_deref() == Some(&sub.id) {
                if active_id.as_deref() == Some(&p.id) {
                    continue;
                }
                let path = profiles_dir().join(format!("{}.json", p.id));
                invalidate_profile_cache(&path);
                let _ = fs::remove_file(path);
                removed_count += 1;
            }
        }
    }
    Ok(removed_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_subscription_url_security() {
        assert!(validate_subscription_url("https://sub.example.com/feed?t=1").is_ok());
        assert!(validate_subscription_url("-K/etc/passwd").is_err());
        assert!(validate_subscription_url("file:///etc/shadow").is_err());
        assert!(validate_subscription_url("http://127.0.0.1:9090/connections").is_err());
        assert!(validate_subscription_url("http://169.254.169.254/latest/meta-data").is_err());
    }

    #[test]
    fn test_secure_storage_dir_roundtrip() {
        let temp_dir = std::env::temp_dir().join(format!(
            "vortex_test_storage_{}_{}",
            std::process::id(),
            now_secs()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let mut p = Profile::new(
            "test-secure-node",
            "Secure Node",
            Kind::Vless,
            "1.2.3.4:443",
            "vless://secret-uuid@1.2.3.4:443?type=xhttp&security=reality",
        );
        p.populate_metadata();

        save_profile_to_dir(&p, &temp_dir).unwrap();
        let file = temp_dir.join("test-secure-node.json");
        let loaded = load_profile_from_path(&file).unwrap();
        assert_eq!(loaded.id, p.id);
        assert_eq!(loaded.data, p.data);
        assert_eq!(loaded.engine, crate::model::CoreEngine::Xray);

        let raw_disk = fs::read_to_string(&file).unwrap();
        assert!(!raw_disk.contains("secret-uuid"));
        assert!(raw_disk.contains("encrypted_data"));

        // Path traversal rejected
        let mut bad = p.clone();
        bad.id = "../escape".into();
        assert!(save_profile_to_dir(&bad, &temp_dir).is_err());
        assert!(remove("../escape").is_err());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_parse_subscription_headers_userinfo() {
        let raw = "HTTP/2 200\r\ncontent-type: text/plain\r\nsubscription-userinfo: upload=1024; download=2048000; total=10737418240; expire=1790000000\r\nprofile-title: base64:Vm9ydGV4IFZJUA==\r\n\r\n";
        let meta = parse_subscription_headers(raw);
        assert_eq!(meta.upload_bytes, Some(1024));
        assert_eq!(meta.download_bytes, Some(2048000));
        assert_eq!(meta.total_bytes, Some(10737418240));
        assert_eq!(meta.expire_at, Some(1790000000));
        assert_eq!(meta.title.as_deref(), Some("Vortex VIP"));
    }
}
