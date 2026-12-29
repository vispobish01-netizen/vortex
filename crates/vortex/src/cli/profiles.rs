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
    storage::load_all()
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "profile '{id}' not found in local encrypted storage (IPC only exposes redacted profiles)"
            )
        })
}

pub fn handle_qr(args: &[String]) -> Result<()> {
    let q = args.get(1).map_or("", String::as_str);
    let p_meta = find(q)?;
    let p = load_local_profile(&p_meta.id)?;
    match crate::desktop::generate_qr(&p.data) {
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
        crate::desktop::copy_to_clipboard(&p.data)?;
        println!("copied configuration for '{}' to clipboard", p.name);
        return Ok(());
    }
    if export {
        let path = crate::desktop::export_to_file(&p)?;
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
            let profs = crate::desktop::parse_qr_image(&expanded)?;
            let lines: Vec<String> = profs.iter().map(|p| p.data.clone()).collect();
            return Ok(lines.join("\n"));
        }
        return Ok(std::fs::read_to_string(&expanded)?);
    }
    Ok(trimmed.to_string())
}

pub fn handle_add(args: &[String]) -> Result<()> {
    let raw_arg = args[1..].join(" ");
    let trimmed = raw_arg.trim();
    let input = if trimmed == "-" || trimmed == "--stdin" {
        use std::io::Read;
        let mut buf = String::new();
        std::io::stdin()
            .take(2 * 1024 * 1024)
            .read_to_string(&mut buf)?;
        buf
    } else {
        raw_arg
    };
    if input.trim().is_empty() {
        bail!("usage: vortex add <link|file|url|->");
    }
    if let Some(client) = get_ipc() {
        let payload = resolve_client_import_payload(&input)?;
        match client.request_sync(&IpcRequest::AddProfile { raw: payload })? {
            IpcResponse::ProfileAdded { count } => {
                println!("added {count} profile(s)");
                return Ok(());
            }
            IpcResponse::Error(e) => bail!("Add profile error: {e}"),
            _ => {}
        }
    }
    storage::ensure_dirs()?;
    let n = storage::import(&input)?;
    println!("added {n} profile(s)");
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
