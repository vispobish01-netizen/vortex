use anyhow::{Result, bail};
use std::path::PathBuf;
use vortex_core::ipc::{IpcRequest, IpcResponse};
use vortex_core::model::Profile;
use vortex_core::{storage, tunnel};

use super::get_ipc;
use super::status::{detect_country_flag, trunc_str};

pub fn load_profiles() -> Vec<Profile> {
    if let Some(client) = get_ipc()
        && let Ok(IpcResponse::Profiles(profiles)) = client.request_sync(&IpcRequest::GetProfiles)
        && !profiles.is_empty()
    {
        return profiles;
    }
    storage::load_all()
}

pub fn find_in(all: &[Profile], q: &str, last_id: Option<&str>) -> Result<Profile> {
    let q = q.trim().to_lowercase();
    if q.is_empty() {
        let id = last_id.ok_or_else(|| anyhow::anyhow!("no profile given and none used before"))?;
        return all
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("last used profile no longer exists"));
    }
    if let Ok(n) = q.parse::<usize>()
        && n >= 1
        && n <= all.len()
    {
        return Ok(all[n - 1].clone());
    }
    let hits: Vec<&Profile> = all
        .iter()
        .filter(|p| p.id == q || p.name.to_lowercase().contains(&q))
        .collect();
    match hits.as_slice() {
        [p] => Ok((*p).clone()),
        [] => bail!("no such profile — see `vortex list`"),
        many => {
            let exact_matches: Vec<_> = many
                .iter()
                .filter(|p| p.id == q || p.name.to_lowercase() == q)
                .collect();
            if exact_matches.len() == 1 {
                return Ok((**exact_matches[0]).clone());
            } else if exact_matches.len() > 1 {
                eprintln!(
                    "\x1b[1;33mAmbiguous profile name '{q}' matches multiple profiles:\x1b[0m"
                );
                for (idx, p) in all.iter().enumerate() {
                    if p.name.to_lowercase() == q || p.id == q {
                        let flag = detect_country_flag(&p.name);
                        eprintln!(
                            "  {:>2}  {flag} [{:<5}] {:<25} {}",
                            idx + 1,
                            p.kind.tag(),
                            p.name,
                            p.server
                        );
                    }
                }
                bail!(
                    "Please specify the profile by its number (e.g. `vortex up [number]`) or full ID"
                );
            }
            bail!(
                "'{q}' matches {} profiles — be more specific or use its number",
                many.len()
            )
        }
    }
}

pub fn find(q: &str) -> Result<Profile> {
    let all = load_profiles();
    let last_id = storage::last();
    find_in(&all, q, last_id.as_deref())
}

pub fn handle_list(args: &[String]) -> Result<()> {
    let json_mode = args.iter().any(|a| a == "--json" || a == "-j");
    let active = if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::GetStatus) {
            Ok(IpcResponse::Status(st)) => st.active_profile.map(|p| p.id.clone()),
            _ => tunnel::load_session().map(|s| s.id),
        }
    } else {
        tunnel::load_session().map(|s| s.id)
    };
    let all = load_profiles();
    if json_mode {
        // Redact raw VPN secrets before printing machine-readable JSON
        let redacted: Vec<Profile> = all.iter().map(Profile::redacted).collect();
        println!("{}", serde_json::to_string_pretty(&redacted)?);
        return Ok(());
    }
    if all.is_empty() {
        println!("no profiles found — use `vortex add <link|file>`");
        return Ok(());
    }
    for (i, p) in all.iter().enumerate() {
        let mark = if active.as_deref() == Some(p.id.as_str()) {
            "●"
        } else {
            " "
        };
        let flag = detect_country_flag(&p.name);
        println!(
            "{mark} {:>2}  {flag} [{:<5}] {:<28} {}",
            i + 1,
            p.kind.tag(),
            p.name,
            p.server
        );
    }
    Ok(())
}

pub fn load_local_profile(id: &str) -> Result<Profile> {
    storage::load_by_id(id).map_err(|_| {
        anyhow::anyhow!(
            "profile '{id}' not found in local encrypted storage (IPC only exposes redacted profiles)"
        )
    })
}

pub fn handle_qr(args: &[String]) -> Result<()> {
    let q = args.get(1).map_or("", String::as_str);
    let p_meta = find(q)?;
    let p = load_local_profile(&p_meta.id)?;
    match crate::share::generate_qr(&p.data) {
        Ok(code) => {
            let flag = detect_country_flag(&p.name);
            println!("\x1b[1;36m{flag} {} ({})\x1b[0m", p.name, p.kind.tag());
            println!("{code}");
            println!("\x1b[1;32mEndpoint:\x1b[0m {}", p.server);
            println!(
                "\x1b[2mScan with your mobile client (v2rayNG, Streisand, sing-box, Shadowrocket, Hiddify)\x1b[0m"
            );
        }
        Err(e) => bail!("could not generate QR code: {e}"),
    }
    Ok(())
}

pub fn handle_conf(args: &[String]) -> Result<()> {
    let mut copy = false;
    let mut export = false;
    let mut query = vec![];
    for a in &args[1..] {
        if a == "--copy" || a == "-c" {
            copy = true;
        } else if a == "--export" || a == "-e" {
            export = true;
        } else {
            query.push(a.as_str());
        }
    }
    let p_meta = find(&query.join(" "))?;
    let p = load_local_profile(&p_meta.id)?;
    if copy {
        crate::share::copy_to_clipboard(&p.data)?;
        println!("copied configuration for '{}' to clipboard", p.name);
        return Ok(());
    }
    if export {
        let path = crate::share::export_to_file(&p)?;
        println!("exported configuration to {}", path.display());
        return Ok(());
    }
    println!(
        "\x1b[1;36m# Configuration for {} ({})\x1b[0m",
        p.name,
        p.kind.tag()
    );
    println!("{}", p.data);
    if p.effective_engine() == vortex_core::model::CoreEngine::Xray {
        if let Ok(ob) = vortex_core::xray::config::generate_xray_outbound(&p) {
            println!("\n\x1b[1;36m# Xray Outbound JSON (Bridged behind sing-box):\x1b[0m");
            println!("{}", serde_json::to_string_pretty(&ob)?);
        }
    } else if let Ok((_, ob, _, _)) = vortex_core::parser::singbox_outbound_from_str(&p.data) {
        println!("\n\x1b[1;36m# sing-box Outbound JSON:\x1b[0m");
        println!("{}", serde_json::to_string_pretty(&ob)?);
    }
    Ok(())
}

fn format_quota(s: &vortex_core::model::Subscription) -> String {
    match s.total_bytes {
        Some(total) if total > 0 => {
            let used = s
                .upload_bytes
                .unwrap_or(0)
                .saturating_add(s.download_bytes.unwrap_or(0));
            let used_gb = used as f64 / 1_073_741_824.0;
            let total_gb = total as f64 / 1_073_741_824.0;
            format!("{used_gb:.1}/{total_gb:.1}G")
        }
        _ => "--".into(),
    }
}

pub fn handle_sub(args: &[String]) -> Result<()> {
    let subcmd = args.get(1).map_or("list", String::as_str);
    match subcmd {
        "list" | "ls" => {
            let subs = if let Some(client) = get_ipc() {
                match client.request_sync(&IpcRequest::GetSubs) {
                    Ok(IpcResponse::Subs(s)) => s,
                    _ => storage::load_subs(),
                }
            } else {
                storage::load_subs()
            };
            if subs.is_empty() {
                println!("no subscriptions configured — use `vortex sub add <url>`");
                return Ok(());
            }
            println!(
                "{:<3} {:<16} {:<22} {:<6} {:<12} {:<10} URL",
                "#", "ID", "NAME", "NODES", "QUOTA", "UPDATED"
            );
            for (i, s) in subs.iter().enumerate() {
                let updated = s.updated.map_or_else(
                    || "never".into(),
                    |ts| {
                        let diff = tunnel::now().saturating_sub(ts);
                        if diff < 60 {
                            format!("{diff}s ago")
                        } else if diff < 3600 {
                            format!("{}m ago", diff / 60)
                        } else if diff < 86400 {
                            format!("{}h ago", diff / 3600)
                        } else {
                            format!("{}d ago", diff / 86400)
                        }
                    },
                );
                println!(
                    "{:>2}  {:<16} {:<22} {:<6} {:<12} {:<10} {}",
                    i + 1,
                    s.id,
                    trunc_str(&s.name, 22),
                    s.count,
                    format_quota(s),
                    updated,
                    s.url
                );
                if let Some(ref err) = s.error {
                    println!("      \x1b[1;33m! last error:\x1b[0m {err}");
                }
            }
            Ok(())
        }
        "add" => {
            let url = args
                .get(2)
                .ok_or_else(|| anyhow::anyhow!("usage: vortex sub add <url> [name]"))?;
            let name = args.get(3).map(String::as_str);
            if let Some(client) = get_ipc() {
                match client.request_sync(&IpcRequest::AddSub {
                    url: url.clone(),
                    name: name.map(str::to_string),
                })? {
                    IpcResponse::SubAdded { sub, count } => {
                        println!(
                            "added subscription '{}' ({}) with {} node(s)",
                            sub.name, sub.id, count
                        );
                        return Ok(());
                    }
                    IpcResponse::Error(e) => bail!("Add subscription error: {e}"),
                    _ => {}
                }
            }
            let (sub, count) = storage::add_sub(url, name)?;
            println!(
                "added subscription '{}' ({}) with {} node(s)",
                sub.name, sub.id, count
            );
            Ok(())
        }
        "update" | "up" | "sync" => {
            let target = args.get(2).map_or("all", String::as_str);
            if let Some(client) = get_ipc() {
                match client.request_sync(&IpcRequest::UpdateSubscriptions {
                    target: if target == "all" {
                        None
                    } else {
                        Some(target.to_string())
                    },
                })? {
                    IpcResponse::SubUpdated {
                        synced_nodes,
                        errors,
                    } => {
                        println!("✔ updated ({synced_nodes} nodes synchronized)");
                        for err in &errors {
                            eprintln!("✗ {err}");
                        }
                        if synced_nodes == 0 && !errors.is_empty() {
                            bail!("all subscription updates failed");
                        }
                        return Ok(());
                    }
                    IpcResponse::Error(e) => bail!("Update subscription error: {e}"),
                    _ => {}
                }
            }
            if target == "all" {
                let results = storage::update_all_subs()?;
                for (name, r) in results {
                    match r {
                        Ok(n) => println!("✔ {name}: updated ({n} nodes)"),
                        Err(e) => eprintln!("✕ {name}: failed ({e})"),
                    }
                }
            } else {
                let (sub, count) = storage::update_sub(target)?;
                println!("✔ {}: updated ({count} nodes)", sub.name);
            }
            Ok(())
        }
        "rm" | "remove" | "del" => {
            let keep_nodes = args.iter().any(|a| a == "--keep-nodes");
            let target = args[2..]
                .iter()
                .find(|a| !a.starts_with('-'))
                .ok_or_else(|| anyhow::anyhow!("usage: vortex sub rm <id> [--keep-nodes]"))?;
            let cleanup = !keep_nodes;
            if let Some(client) = get_ipc() {
                match client.request_sync(&IpcRequest::RemoveSub {
                    id: target.clone(),
                    cleanup,
                })? {
                    IpcResponse::SubRemoved { removed_profiles } => {
                        println!("removed subscription (cleaned up {removed_profiles} profile(s))");
                        return Ok(());
                    }
                    IpcResponse::Error(e) => bail!("Remove subscription error: {e}"),
                    _ => {}
                }
            }
            let removed = storage::remove_sub(target, cleanup)?;
            println!("removed subscription (cleaned up {removed} profile(s))");
            Ok(())
        }
        other => {
            bail!("unknown subscription command '{other}' — try list, add, update, rm")
        }
    }
}

/// Resolves local files (text, JSON, Clash YAML, or QR image) client-side before sending raw
/// payload to `vortexd`, because the daemon intentionally refuses local filesystem reads.
pub(crate) fn resolve_client_import_payload(input: &str) -> Result<String> {
    let trimmed = input.trim().trim_matches(|c| c == '"' || c == '\'');
    let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
        vortex_core::crypto::user_home_dir().join(rest)
    } else {
        PathBuf::from(trimmed)
    };
    if expanded.exists() && expanded.is_file() {
        let ext = expanded
            .extension()
            .and_then(|x| x.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if matches!(
            ext.as_str(),
            "png" | "jpg" | "jpeg" | "webp" | "bmp" | "gif" | "tiff"
        ) {
            let profs = crate::share::parse_qr_image(&expanded)?;
            let lines: Vec<String> = profs.iter().map(|p| p.data.clone()).collect();
            return Ok(lines.join("\n"));
        }
        return Ok(std::fs::read_to_string(&expanded)?);
    }
    Ok(trimmed.to_string())
}

/// Parses `--engine <auto|sing-box|xray>` flag values.
pub(crate) fn parse_engine_flag(raw: &str) -> Result<vortex_core::model::CoreEngine> {
    use vortex_core::model::CoreEngine;
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(CoreEngine::Auto),
        "sing-box" | "singbox" | "sb" => Ok(CoreEngine::SingBox),
        "xray" | "v2ray" | "xr" => Ok(CoreEngine::Xray),
        other => bail!("unknown engine '{other}' — choices: auto, sing-box, xray"),
    }
}

/// Private `0600` temp file whose contents are zeroed before unlink on drop.
pub(crate) struct SecretTempFile {
    pub path: PathBuf,
}

impl SecretTempFile {
    pub fn create(prefix: &str, ext: &str, content: &str) -> Result<Self> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let base_dir = std::env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = base_dir.join(format!("{prefix}_{}_{nonce}.{ext}", std::process::id()));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        f.write_all(content.as_bytes())?;
        f.flush()?;
        Ok(Self { path })
    }
}

impl Drop for SecretTempFile {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::metadata(&self.path) {
            let len = meta.len().min(4 * 1024 * 1024) as usize;
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&self.path) {
                use std::io::Write as _;
                let zeros = vec![0u8; len.min(8192)];
                let mut left = len;
                while left > 0 {
                    let n = left.min(zeros.len());
                    if f.write_all(&zeros[..n]).is_err() {
                        break;
                    }
                    left -= n;
                }
            }
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

fn resolve_editor() -> Vec<String> {
    for var in ["VISUAL", "EDITOR"] {
        if let Ok(val) = std::env::var(var) {
            let parts: Vec<String> = val.split_whitespace().map(String::from).collect();
            if !parts.is_empty() {
                return parts;
            }
        }
    }
    for bin in ["nvim", "vim", "nano", "vi"] {
        if vortex_core::xray::which_in_path(bin).is_some() {
            return vec![bin.to_string()];
        }
    }
    vec!["vi".to_string()]
}

pub(crate) fn launch_editor_on_file(path: &std::path::Path) -> Result<()> {
    let editor = resolve_editor();
    let status = std::process::Command::new(&editor[0])
        .args(&editor[1..])
        .arg(path)
        .status()?;
    if !status.success() {
        bail!("editor '{}' exited with {status}", editor[0]);
    }
    Ok(())
}

pub(crate) fn prompt_edit_retry(err_msg: &str) -> bool {
    use std::io::{BufRead as _, Write as _};
    let mut tty = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    {
        Ok(f) => f,
        Err(_) => return false,
    };
    let _ = writeln!(tty, "\n\x1b[1;31m✗ Validation failed:\x1b[0m {err_msg}");
    let _ = write!(tty, "\x1b[1m[E]dit again or [A]bort? (E/a): \x1b[0m");
    let _ = tty.flush();
    let mut reader = std::io::BufReader::new(tty);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return false;
    }
    let ch = line.trim().to_ascii_lowercase();
    ch.is_empty() || ch.starts_with('e') || ch.starts_with('y')
}

pub(crate) fn persist_custom_config(
    raw: &str,
    name: Option<&str>,
    engine: Option<vortex_core::model::CoreEngine>,
) -> Result<(Profile, String)> {
    let (prof, status) = vortex_core::custom::parse_and_validate_custom(raw, name, engine)?;
    if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::AddCustomProfile {
            name: name.map(str::to_string),
            engine,
            raw: raw.to_string(),
        })? {
            IpcResponse::ProfileUpdated(saved) => return Ok((*saved, status)),
            IpcResponse::Error(e) => bail!("{e}"),
            _ => {}
        }
    }
    let saved = storage::import_custom_profile(prof)?;
    Ok((saved, status))
}

pub(crate) fn persist_updated_profile(
    id: &str,
    name: Option<&str>,
    engine: Option<vortex_core::model::CoreEngine>,
    raw: &str,
) -> Result<(Profile, String)> {
    let status = if raw.trim().starts_with('{') {
        let (_, st) = vortex_core::custom::parse_and_validate_custom(raw, name, engine)?;
        st
    } else {
        vortex_core::parser::parse_any_str(raw)?;
        "validated URI".to_string()
    };
    if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::UpdateProfile {
            id: id.to_string(),
            name: name.map(str::to_string),
            engine,
            raw: raw.to_string(),
        })? {
            IpcResponse::ProfileUpdated(saved) => return Ok((*saved, status)),
            IpcResponse::Error(e) => bail!("{e}"),
            _ => {}
        }
    }
    let saved = storage::update_profile_payload(id, name, engine, raw)?;
    Ok((saved, status))
}

pub(crate) fn interactive_new_custom_editor(
    engine: vortex_core::model::CoreEngine,
    name: Option<&str>,
) -> Result<Option<(Profile, String)>> {
    let tpl = vortex_core::custom::template_for_engine(engine, name.unwrap_or(""));
    let tmp = SecretTempFile::create("vortex_custom", "json", &tpl)?;
    loop {
        launch_editor_on_file(&tmp.path)?;
        let raw = std::fs::read_to_string(&tmp.path)?;
        if raw.trim().is_empty() {
            return Ok(None);
        }
        match persist_custom_config(&raw, name, Some(engine)) {
            Ok((prof, status)) => return Ok(Some((prof, status))),
            Err(e) => {
                if !prompt_edit_retry(&format!("{e:#}")) {
                    return Ok(None);
                }
            }
        }
    }
}

pub(crate) fn interactive_edit_profile_editor(
    id: &str,
    convert_json: bool,
    engine_hint: Option<vortex_core::model::CoreEngine>,
) -> Result<Option<(Profile, String)>> {
    let prof = load_local_profile(id)?;
    let initial = vortex_core::custom::editable_document_for_profile(&prof, convert_json)?;
    let ext = if initial.trim().starts_with('{') {
        "json"
    } else {
        "txt"
    };
    let tmp = SecretTempFile::create("vortex_edit", ext, &initial)?;
    loop {
        launch_editor_on_file(&tmp.path)?;
        let raw = std::fs::read_to_string(&tmp.path)?;
        if raw.trim() == initial.trim() {
            return Ok(None);
        }
        match persist_updated_profile(id, None, engine_hint, &raw) {
            Ok((saved, status)) => return Ok(Some((saved, status))),
            Err(e) => {
                if !prompt_edit_retry(&format!("{e:#}")) {
                    return Ok(None);
                }
            }
        }
    }
}

fn read_stdin_payload() -> Result<String> {
    use std::io::Read;
    let mut buf = String::new();
    std::io::stdin()
        .take(2 * 1024 * 1024)
        .read_to_string(&mut buf)?;
    Ok(buf)
}

pub fn handle_add(args: &[String]) -> Result<()> {
    let mut name_opt: Option<String> = None;
    let mut engine_opt: Option<vortex_core::model::CoreEngine> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--name" | "-n" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--name requires a value"))?;
                name_opt = Some(v.clone());
                i += 2;
            }
            "--engine" | "-e" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--engine requires auto|sing-box|xray"))?;
                engine_opt = Some(parse_engine_flag(v)?);
                i += 2;
            }
            other => {
                positional.push(other.to_string());
                i += 1;
            }
        }
    }

    let raw_arg = if positional.len() == 2 && positional[1].parse::<u16>().is_ok() {
        format!("{}:{}", positional[0], positional[1])
    } else {
        positional.join(" ")
    };
    let trimmed = raw_arg.trim();
    let input = if trimmed == "-" || trimmed == "--stdin" {
        read_stdin_payload()?
    } else {
        raw_arg
    };
    if input.trim().is_empty() {
        bail!(
            "usage: vortex add [--name NAME] [--engine auto|sing-box|xray] <link|host:port|file|url|->"
        );
    }

    let mut payload = resolve_client_import_payload(&input)?;
    if payload.trim().starts_with('{') && (name_opt.is_some() || engine_opt.is_some()) {
        let (prof, status) = persist_custom_config(&payload, name_opt.as_deref(), engine_opt)?;
        println!(
            "\x1b[1;32m✔\x1b[0m Added custom config '{}' [{}] ({status})",
            prof.name,
            prof.effective_engine().as_str()
        );
        return Ok(());
    }
    if let Some(ref custom_name) = name_opt
        && !payload.contains('#')
        && !payload.contains('\n')
        && !payload.trim().starts_with('{')
    {
        use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
        let encoded = utf8_percent_encode(custom_name.trim(), NON_ALPHANUMERIC);
        let t = payload.trim();
        if t.contains("://") {
            payload = format!("{t}#{encoded}");
        } else if let Ok(p) = vortex_core::parser::parse_bare_proxy(t) {
            let base = p.data.split('#').next().unwrap_or(&p.data);
            payload = format!("{base}#{encoded}");
        }
    }

    if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::AddProfile {
            raw: payload.clone(),
        })? {
            IpcResponse::ProfileAdded { count } => {
                println!("added {count} profile(s)");
                return Ok(());
            }
            IpcResponse::Error(e) => bail!("Add profile error: {e}"),
            _ => {}
        }
    }
    storage::ensure_dirs()?;
    let n = storage::import(&payload)?;
    println!("added {n} profile(s)");
    Ok(())
}

pub fn handle_custom(args: &[String]) -> Result<()> {
    use vortex_core::model::CoreEngine;
    let sub = args.get(1).map_or("new", String::as_str);
    let mut engine = CoreEngine::Xray;
    let mut engine_explicit = false;
    let mut name: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 2usize;
    while i < args.len() {
        match args[i].as_str() {
            "--engine" | "-e" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--engine requires sing-box|xray"))?;
                engine = parse_engine_flag(v)?;
                engine_explicit = true;
                i += 2;
            }
            "--name" | "-n" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--name requires a value"))?;
                name = Some(v.clone());
                i += 2;
            }
            other => {
                positional.push(other.to_string());
                i += 1;
            }
        }
    }

    match sub {
        "template" | "tpl" => {
            println!(
                "{}",
                vortex_core::custom::template_for_engine(engine, name.as_deref().unwrap_or(""))
            );
            Ok(())
        }
        "new" | "create" => {
            if let Some((prof, status)) = interactive_new_custom_editor(engine, name.as_deref())? {
                println!(
                    "\x1b[1;32m✔\x1b[0m Saved custom config '{}' ({}, {status})",
                    prof.name, prof.id
                );
            } else {
                println!("aborted — no profile created");
            }
            Ok(())
        }
        "import" | "add" => {
            let src = positional.join(" ");
            let trimmed = src.trim();
            if trimmed.is_empty() {
                bail!(
                    "usage: vortex custom import <file.json|-> [--engine sing-box|xray] [--name NAME]"
                );
            }
            let raw = if trimmed == "-" || trimmed == "--stdin" {
                read_stdin_payload()?
            } else {
                resolve_client_import_payload(trimmed)?
            };
            let hint = engine_explicit.then_some(engine);
            let (prof, status) = persist_custom_config(&raw, name.as_deref(), hint)?;
            println!(
                "\x1b[1;32m✔\x1b[0m Imported custom config '{}' [{}] ({status})",
                prof.name,
                prof.effective_engine().as_str()
            );
            Ok(())
        }
        "check" | "validate" => {
            let target = positional.join(" ");
            let trimmed = target.trim();
            if trimmed.is_empty() {
                bail!("usage: vortex custom check <file.json|profile>");
            }
            let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
                vortex_core::crypto::user_home_dir().join(rest)
            } else {
                PathBuf::from(trimmed)
            };
            let raw = if expanded.is_file() {
                std::fs::read_to_string(&expanded)?
            } else {
                let p_meta = find(trimmed)?;
                load_local_profile(&p_meta.id)?.data.clone()
            };
            let hint = engine_explicit.then_some(engine);
            let (prof, status) =
                vortex_core::custom::parse_and_validate_custom(&raw, name.as_deref(), hint)?;
            println!(
                "\x1b[1;32m✔\x1b[0m '{}' [{} · {}] — {status}",
                prof.name,
                prof.effective_engine().as_str(),
                prof.payload_kind.label()
            );
            Ok(())
        }
        other => {
            bail!("unknown custom subcommand '{other}' — choices: new, import, template, check")
        }
    }
}

pub fn handle_edit(args: &[String]) -> Result<()> {
    let mut convert_json = false;
    let mut engine_hint: Option<vortex_core::model::CoreEngine> = None;
    let mut query: Vec<String> = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--json" | "-j" => {
                convert_json = true;
                i += 1;
            }
            "--engine" | "-e" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--engine requires auto|sing-box|xray"))?;
                engine_hint = Some(parse_engine_flag(v)?);
                i += 2;
            }
            other => {
                query.push(other.to_string());
                i += 1;
            }
        }
    }
    let p_meta = find(&query.join(" "))?;
    if let Some((saved, status)) =
        interactive_edit_profile_editor(&p_meta.id, convert_json, engine_hint)?
    {
        println!(
            "\x1b[1;32m✔\x1b[0m Updated '{}' [{} · {}] ({status})",
            saved.name,
            saved.effective_engine().as_str(),
            saved.payload_kind.label()
        );
    } else {
        println!("no changes saved");
    }
    Ok(())
}

pub fn handle_rm(args: &[String]) -> Result<()> {
    if args.len() < 2 {
        bail!("usage: vortex rm <profile>");
    }
    let p = find(&args[1..].join(" "))?;
    if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::RemoveProfile { id: p.id.clone() })? {
            IpcResponse::Ok => {
                println!("deleted {}", p.name);
                return Ok(());
            }
            IpcResponse::Error(e) => bail!("Delete error: {e}"),
            _ => {}
        }
    }
    storage::remove(&p.id)?;
    println!("deleted {}", p.name);
    Ok(())
}

pub fn handle_rename(args: &[String]) -> Result<()> {
    if args.len() < 3 {
        bail!("usage: vortex rename <profile> <new-name>");
    }
    let (p, new_name) = if let Ok(found) = find(&args[1]) {
        (found, args[2..].join(" "))
    } else if args.len() >= 3 {
        let split_at = args.len() - 1;
        let found = find(&args[1..split_at].join(" "))?;
        (found, args[split_at].clone())
    } else {
        bail!("usage: vortex rename <profile> <new-name>");
    };
    let new_name = new_name.trim().to_string();
    if new_name.is_empty() {
        bail!("new profile name cannot be empty");
    }
    if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::RenameProfile {
            id: p.id.clone(),
            new_name: new_name.clone(),
        })? {
            IpcResponse::Ok => {
                println!("renamed '{}' -> '{}'", p.name, new_name);
                return Ok(());
            }
            IpcResponse::Error(e) => bail!("Rename error: {e}"),
            _ => {}
        }
    }
    storage::rename(&p.id, &new_name)?;
    println!("renamed '{}' -> '{}'", p.name, new_name);
    Ok(())
}

pub fn handle_update() -> Result<()> {
    if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::UpdateSubscriptions { target: None })? {
            IpcResponse::SubUpdated {
                synced_nodes,
                errors,
            } => {
                println!("✔ updated ({synced_nodes} nodes synchronized)");
                for err in &errors {
                    eprintln!("✗ {err}");
                }
                if synced_nodes == 0 && !errors.is_empty() {
                    bail!("all subscription updates failed");
                }
                return Ok(());
            }
            IpcResponse::Error(e) => bail!("Update error: {e}"),
            _ => {}
        }
    }
    let results = storage::update_all_subs()?;
    for (name, r) in results {
        match r {
            Ok(n) => println!("✔ {name}: {n} profiles"),
            Err(e) => eprintln!("✗ {name}: {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vortex_core::model::Kind;

    #[test]
    fn test_find_in_index_exact_partial_and_ambiguous() {
        let list = vec![
            Profile::new("id1", "DE-Frankfurt", Kind::Vless, "1.1.1.1:443", ""),
            Profile::new("id2", "DE-Berlin", Kind::Hy2, "2.2.2.2:443", ""),
            Profile::new("id3", "JP-Tokyo", Kind::Tuic, "3.3.3.3:443", ""),
        ];

        assert_eq!(find_in(&list, "2", None).unwrap().id, "id2");
        assert_eq!(find_in(&list, "tokyo", None).unwrap().id, "id3");
        assert_eq!(find_in(&list, "", Some("id1")).unwrap().id, "id1");
        assert!(find_in(&list, "de-", None).is_err());
        assert!(find_in(&list, "nonexistent", None).is_err());
    }
}
