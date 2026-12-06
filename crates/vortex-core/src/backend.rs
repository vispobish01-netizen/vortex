use crate::backends::{SingBoxBackend, ThroneBridgeBackend};
use crate::model::{CoreEngine, Kind, Profile};
use crate::tunnel::Session;
use crate::xray::XrayBackend;
use anyhow::Result;
use std::path::Path;

/// Common abstraction for tunnel backends (`sing-box`, `sing-box+xray` bridge, standalone `xray`).
pub trait Backend: Send + Sync {
    /// Human-readable backend name (e.g. `"sing-box"`, `"sing-box+xray"`, `"xray"`).
    fn name(&self) -> &'static str;

    /// Checks if this backend's binary and dependencies are installed and available.
    fn is_available(&self) -> bool;

    /// Validates a raw or generated configuration before activation.
    fn validate_config(&self, config_content: &str) -> Result<()>;

    /// Starts a session using the given profile.
    fn start(&self, profile: &Profile, runtime_dir: &Path) -> Result<Session>;

    /// Stops an active session.
    fn stop(&self, session: &Session) -> Result<()>;
}

/// Resolves the appropriate backend implementation for a profile using its effective CoreEngine.
/// For Xray-backed profiles, prefers `ThroneBridgeBackend` (sing-box Master Router + Xray SOCKS5 bridge)
/// whenever both binaries are installed unless `VORTEX_XRAY_STANDALONE=1` is set.
pub fn resolve_backend(profile: &Profile) -> Box<dyn Backend> {
    match profile.effective_engine() {
        CoreEngine::SingBox | CoreEngine::Auto => Box::new(SingBoxBackend::new()),
        CoreEngine::Xray => {
            let force_standalone = std::env::var("VORTEX_XRAY_STANDALONE")
                .ok()
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            if !force_standalone && ThroneBridgeBackend::new().is_available() {
                Box::new(ThroneBridgeBackend::new())
            } else {
                Box::new(XrayBackend::new())
            }
        }
    }
}

/// Resolves the backend that owns an active `Session` (for clean stop).
pub fn resolve_backend_for_session(session: &Session) -> Box<dyn Backend> {
    if let Some(b) = session.backend.as_deref() {
        match b {
            "sing-box+xray" => return Box::new(ThroneBridgeBackend::new()),
            "sing-box" => return Box::new(SingBoxBackend::new()),
            "xray" | "xray-bridge" => return Box::new(XrayBackend::new()),
            _ => {}
        }
    }

    let conf_name = Path::new(&session.conf)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if conf_name == "singbox.json" {
        if session.sidecar_pid.is_some() {
            return Box::new(ThroneBridgeBackend::new());
        }
        return Box::new(SingBoxBackend::new());
    }
    if conf_name == "xray.json" || session.kind == Kind::Xray {
        return Box::new(XrayBackend::new());
    }

    Box::new(SingBoxBackend::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Security, Transport};

    #[test]
    fn test_resolve_backend_singbox_and_xray() {
        let mut hy2 = Profile::new(
            "hy2-1",
            "Hy2",
            Kind::Hy2,
            "1.2.3.4:443",
            "hy2://secret@1.2.3.4:443",
        );
        hy2.transport = Transport::Quic;
        hy2.security = Security::Tls;
        assert_eq!(resolve_backend(&hy2).name(), "sing-box");

        let s = Session {
            id: "n1".into(),
            name: "N1".into(),
            kind: Kind::Vless,
            server: "1.2.3.4:443".into(),
            iface: "vx0".into(),
            pid: Some(1234),
            sidecar_pid: None,
            backend: Some("sing-box".into()),
            since: 0,
            conf: "/tmp/xray-user-dir/singbox.json".into(),
        };
        assert_eq!(resolve_backend_for_session(&s).name(), "sing-box");
    }
}
