use std::process::{Command, Stdio};

pub fn which_exists(binary: &str) -> bool {
    vortex_core::xray::which_in_path(binary).is_some()
}

/// Sends a desktop notification non-blockingly so missing/slow notification daemons
/// never stall CLI commands or the TUI render loop.
pub fn send_notification(summary: &str, body: &str, icon: Option<&str>) {
    if !which_exists("notify-send") {
        return;
    }
    let mut cmd = Command::new("notify-send");
    cmd.args(["-a", "Vortex", "-t", "3000"]);
    if let Some(i) = icon {
        cmd.args(["-i", i]);
    }
    cmd.arg("--").arg(summary).arg(body);
    let _ = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}
