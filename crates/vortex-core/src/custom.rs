//! First-class custom `sing-box` and `Xray-core` JSON config templates, parsing, and live validation.

use crate::backend::Backend as _;
use crate::backends::SingBoxBackend;
use crate::error::{Result, ResultExt, VortexError};
use crate::model::{CoreEngine, Profile, ProfilePayloadKind};
use crate::parser::{parse_singbox_json, parse_xray_json, singbox_outbound_from_str};
use crate::xray::XrayBackend;
use crate::xray::config::generate_xray_outbound;
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static VALIDATE_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Returns a clean, anti-censorship-ready JSON template for `$EDITOR` creation.
pub fn template_for_engine(engine: CoreEngine, name: &str) -> String {
    let remark = if name.trim().is_empty() {
        match engine {
            CoreEngine::Xray => "custom-xray",
            _ => "custom-singbox",
        }
    } else {
        name.trim()
    };

    let doc = match engine {
        CoreEngine::Xray => json!({
            "remarks": remark,
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "SERVER_HOST_OR_IP",
                            "port": 443,
                            "users": [{
                                "id": "00000000-0000-0000-0000-000000000000",
                                "encryption": "none",
                                "flow": "xtls-rprx-vision"
                            }]
                        }]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": "www.cloudflare.com",
                            "fingerprint": "chrome",
                            "show": false,
                            "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "shortId": "01234567"
                        },
                        "sockopt": {
                            "dialerProxy": "fragment",
                            "tcpKeepAliveInterval": 15,
                            "tcpNoDelay": true
                        }
                    }
                },
                {
                    "tag": "fragment",
                    "protocol": "freedom",
                    "settings": {
                        "fragment": {
                            "packets": "tlshello",
                            "length": "10-50",
                            "interval": "5-15"
                        },
                        "noises": [{
                            "type": "rand",
                            "packet": "10-30",
                            "delay": "10-16"
                        }]
                    },
                    "streamSettings": {
                        "sockopt": {
                            "domainStrategy": "UseIP",
                            "tcpKeepAliveInterval": 15,
                            "tcpNoDelay": true
                        }
                    }
                },
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "block", "protocol": "blackhole" }
            ]
        }),
        CoreEngine::SingBox | CoreEngine::Auto => json!({
            "outbounds": [
                {
                    "type": "vless",
                    "tag": remark,
                    "server": "SERVER_HOST_OR_IP",
                    "server_port": 443,
                    "uuid": "00000000-0000-0000-0000-000000000000",
                    "packet_encoding": "xudp",
                    "tls": {
                        "enabled": true,
                        "server_name": "www.cloudflare.com",
                        "fragment": true,
                        "record_fragment": true,
                        "utls": {
                            "enabled": true,
                            "fingerprint": "chrome"
                        }
                    }
                },
                {
                    "type": "direct",
                    "tag": "direct"
                }
            ]
        }),
    };

    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

fn detect_json_engine(val: &Value, hint: Option<CoreEngine>) -> CoreEngine {
    if let Some(h) = hint
        && h != CoreEngine::Auto
    {
        return h;
    }
    let is_xray = val.get("protocol").is_some()
        || val.get("streamSettings").is_some()
        || val.get("routing").is_some()
        || val.get("policy").is_some()
        || val["outbounds"].as_array().is_some_and(|a| {
            a.iter()
                .any(|o| o.get("protocol").is_some() || o.get("streamSettings").is_some())
        });
    if is_xray {
        CoreEngine::Xray
    } else {
        CoreEngine::SingBox
    }
}

/// Validates a rendered `sing-box` JSON config via `sing-box check -c <tmp>`.
fn validate_singbox_json(cfg: &Value) -> Result<()> {
    let Some(singbox_bin) = crate::privilege::resolve_singbox_binary() else {
        return Ok(());
    };
    let seq = VALIDATE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!("vortex_sb_val_{}_{seq}", std::process::id()));
    fs::create_dir_all(&tmp_dir)?;
    let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700));
    let _guard = TempDirGuard(tmp_dir.clone());
    let conf_path = tmp_dir.join("check.json");
    let body = serde_json::to_string_pretty(cfg)?;
    crate::crypto::atomic_write_mode(&conf_path, body.as_bytes(), 0o600)?;

    let out = Command::new(&singbox_bin)
        .args(["check", "-c"])
        .arg(&conf_path)
        .output()
        .err_ctx(VortexError::Config, "Failed to run sing-box check")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("sing-box rejected configuration");
        return Err(VortexError::Config(format!(
            "sing-box validation failed: {msg}"
        )));
    }
    Ok(())
}

/// Parses a custom `sing-box` or `Xray-core` JSON document and validates it against the core binary.
/// Returns `(parsed_profile, human_readable_validation_status)`.
pub fn parse_and_validate_custom(
    raw_json: &str,
    name_override: Option<&str>,
    engine_hint: Option<CoreEngine>,
) -> Result<(Profile, String)> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err(VortexError::Parse("Custom config JSON is empty".into()));
    }
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| VortexError::Parse(format!("Invalid JSON syntax: {e}")))?;
    if !val.is_object() {
        return Err(VortexError::Parse(
            "Custom config must be a JSON object ({ ... })".into(),
        ));
    }

    let engine = detect_json_engine(&val, engine_hint);
    let parsed = match engine {
        CoreEngine::Xray => parse_xray_json(trimmed)?,
        CoreEngine::SingBox | CoreEngine::Auto => parse_singbox_json(trimmed)?,
    };
    let mut profile = parsed
        .into_iter()
        .next()
        .ok_or_else(|| VortexError::Parse("No proxy outbound found in JSON config".into()))?;

    profile.engine = engine;
    if let Some(n) = name_override.map(str::trim).filter(|s| !s.is_empty()) {
        profile.name = n.to_string();
    } else if let Some(remark) = val["remarks"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        profile.name = remark.to_string();
    }
    profile.populate_metadata();

    let status = if profile.effective_engine() == CoreEngine::Xray {
        let cfg =
            crate::xray::config::generate_xray_bridge_config(&profile, 20808, 20809, None, None)?;
        if crate::xray::resolve_xray_binary().is_ok() {
            XrayBackend::new().validate_config(&serde_json::to_string_pretty(&cfg)?)?;
            "validated with xray -test".to_string()
        } else {
            "JSON schema valid (xray binary not installed)".to_string()
        }
    } else {
        let dummy_log = PathBuf::from("/dev/null");
        let secret = "vortex-validate";
        let cfg = if profile.payload_kind == ProfilePayloadKind::CustomConfig {
            SingBoxBackend::patch_custom_config_with_ports(
                val, &dummy_log, true, 20810, 20811, secret,
            )?
        } else {
            let (_, ob, _, _) = singbox_outbound_from_str(&profile.data)?;
            SingBoxBackend::build_config_with_outbound(ob, &[], &[], &dummy_log, true, secret)
        };
        if crate::privilege::resolve_singbox_binary().is_some() {
            validate_singbox_json(&cfg)?;
            "validated with sing-box check".to_string()
        } else {
            "JSON schema valid (sing-box binary not installed)".to_string()
        }
    };

    Ok((profile, status))
}

/// Formats a profile for interactive editing in `$EDITOR`.
/// Existing JSON configs are pretty-printed; link profiles can optionally be converted to JSON.
pub fn editable_document_for_profile(p: &Profile, convert_link_to_json: bool) -> Result<String> {
    let trimmed = p.data.trim();
    if trimmed.starts_with('{') {
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| VortexError::Parse(format!("Invalid JSON in profile: {e}")))?;
        return Ok(serde_json::to_string_pretty(&val)?);
    }
    if convert_link_to_json {
        if p.effective_engine() == CoreEngine::Xray {
            let ob = generate_xray_outbound(p)?;
            return Ok(serde_json::to_string_pretty(&ob)?);
        }
        let (_, ob, _, _) = singbox_outbound_from_str(trimmed)?;
        return Ok(serde_json::to_string_pretty(&ob)?);
    }
    Ok(p.data.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_templates_parse_and_validate() {
        let sb_tpl = template_for_engine(CoreEngine::SingBox, "Test-SB");
        let (sb_prof, sb_status) =
            parse_and_validate_custom(&sb_tpl, None, Some(CoreEngine::SingBox)).unwrap();
        assert_eq!(sb_prof.name, "Test-SB");
        assert_eq!(sb_prof.engine, CoreEngine::SingBox);
        assert_eq!(sb_prof.payload_kind, ProfilePayloadKind::CustomConfig);
        assert!(
            sb_status.contains("sing-box") || sb_status.contains("JSON"),
            "unexpected status: {sb_status}"
        );

        let xr_tpl = template_for_engine(CoreEngine::Xray, "Test-XR");
        let (xr_prof, xr_status) =
            parse_and_validate_custom(&xr_tpl, None, Some(CoreEngine::Xray)).unwrap();
        assert_eq!(xr_prof.name, "Test-XR");
        assert_eq!(xr_prof.engine, CoreEngine::Xray);
        assert_eq!(xr_prof.payload_kind, ProfilePayloadKind::CustomConfig);
        assert!(
            xr_status.contains("xray") || xr_status.contains("JSON"),
            "unexpected status: {xr_status}"
        );
    }

    #[test]
    fn test_invalid_json_rejected() {
        assert!(parse_and_validate_custom("{ bad json", None, None).is_err());
        assert!(parse_and_validate_custom("[]", None, None).is_err());
    }
}
