#![cfg_attr(test, allow(clippy::unwrap_used))]

use anyhow::Result;
use clap::{Parser, Subcommand};
use vortex_core::storage;

mod cli;
mod fmt;
mod keymap;
mod share;
mod ui;

use cli::{connect, network, ops, profiles, route, shield, status, xray};

#[derive(Parser)]
#[command(
    name = "vortex",
    version,
    about = "Terminal-native Linux VPN & anti-censorship proxy cockpit (sing-box + Xray-core)",
    long_about = None,
    arg_required_else_help = false
)]
struct Cli {
    /// TUI color theme preset (`auto`, `midnight`, `tokyo-night`, `catppuccin`, `terminal-ansi`)
    #[arg(long, global = true)]
    theme: Option<String>,
    /// Disable mouse capture in TUI for native terminal selection
    #[arg(long, global = true)]
    no_mouse: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect active tunnel, mode, and kill-switch status
    Status {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Inspect or set operational mode (tunnel|proxy|toggle)
    Mode {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Import share link, subscription URL, QR image, Clash YAML, or JSON (`-` for stdin)
    #[command(visible_alias = "import")]
    Add {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// List profiles (redacted in JSON output)
    #[command(visible_alias = "ls")]
    List {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Connect to a profile (index, name substring, or last used)
    #[command(visible_alias = "connect")]
    Up {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Disconnect active tunnel
    #[command(visible_alias = "disconnect")]
    Down,
    /// Toggle connection (disconnect if up, connect best/last if down)
    Toggle,
    /// Probe all servers and connect to the fastest
    Best,
    /// Measure latency of every profile
    #[command(visible_alias = "test")]
    Ping {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run a command through an isolated node SOCKS5/HTTP proxy
    Exec {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Interactive fuzzy node picker
    Pick {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Render a terminal QR code for a profile
    Qr {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Print, copy, or export a profile configuration
    #[command(visible_aliases = ["config", "export"])]
    Conf {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage local SOCKS5/HTTP proxy bridge environment
    Proxy {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage nftables kill-switch (on|off|toggle)
    #[command(visible_aliases = ["killswitch", "kill-switch"])]
    Shield {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Configure daemon failover policy (`manual|auto|fallback|load_balance`)
    Failover {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run IP, DNS, IPv6, and WebRTC/STUN leak checks
    #[command(visible_alias = "leak")]
    Leaks {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Inspect node ASN, `GeoIP`, TLS certificate, and jitter
    #[command(visible_alias = "inspect")]
    Recon {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Measure download, upload, and loaded latency
    #[command(visible_alias = "benchmark")]
    Speed {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Inspect or close active connections
    #[command(visible_aliases = ["net", "connections"])]
    Flows {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Tail or stream tunnel core logs
    #[command(visible_alias = "log")]
    Logs {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Stream real-time daemon events as JSONL
    Watch,
    /// Manage split-tunneling rules
    #[command(visible_aliases = ["routing", "routes"])]
    Route {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Inspect or export traffic accounting history
    #[command(visible_alias = "hist")]
    History {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage subscriptions
    #[command(visible_alias = "subs")]
    Sub {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Sync all subscriptions
    #[command(visible_alias = "sync")]
    Update,
    /// Rename a profile
    Rename {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Delete a profile
    #[command(visible_alias = "remove")]
    Rm {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Create, import, template, or validate custom `sing-box`/`Xray` JSON configs
    Custom {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Edit a profile or custom JSON config in `$VISUAL` / `$EDITOR`
    Edit {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage sing-box / Xray cores and rule-sets
    Core {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage Xray-core backend
    Xray {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Preflight audit of privileges, capabilities, and TUN device
    Check,
    /// Runtime environment health check
    Doctor {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Grant network capabilities to managed binaries
    Setup {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Generate shell completions (bash, zsh, fish, elvish, powershell)
    Completion { shell: String },
}

fn prepend_cmd(cmd: &str, rest: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(rest.len() + 1);
    out.push(cmd.to_string());
    out.extend(rest);
    out
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(ref t) = cli.theme {
        ui::theme::set_theme_preset(t);
    }
    if cli.no_mouse {
        #[expect(unsafe_code, reason = "set VORTEX_NO_MOUSE before TUI spawns threads")]
        // SAFETY: Called on main thread before spawning any threads.
        unsafe {
            std::env::set_var("VORTEX_NO_MOUSE", "1");
        }
    }
    let Some(command) = cli.command else {
        if !vortex_core::net::is_root()
            && !storage::get_mode_preference().is_proxy()
            && cli::get_ipc().is_none()
        {
            let preflight = vortex_core::privilege::run_preflight_check();
            let caps_ok =
                preflight.singbox_has_caps || (!preflight.singbox_found && preflight.xray_has_caps);
            if !caps_ok {
                return connect::reexec_sudo(&[], false);
            }
        }
        storage::ensure_dirs()?;
        return ui::run();
    };

    match command {
        Commands::Status { args } => status::handle_status(&prepend_cmd("status", args)),
        Commands::Mode { args } => network::handle_mode(&prepend_cmd("mode", args)),
        Commands::Add { args } => profiles::handle_add(&prepend_cmd("add", args)),
        Commands::List { args } => profiles::handle_list(&prepend_cmd("list", args)),
        Commands::Up { args } => {
            let p = profiles::find(&args.join(" "))?;
            connect::connect_profile(&p)
        }
        Commands::Down => connect::handle_down(),
        Commands::Toggle => connect::handle_toggle(),
        Commands::Best => connect::handle_best(),
        Commands::Ping { args } => network::handle_ping(&prepend_cmd("ping", args)),
        Commands::Exec { args } => connect::handle_exec(&prepend_cmd("exec", args)),
        Commands::Pick { args } => connect::handle_pick(&prepend_cmd("pick", args)),
        Commands::Qr { args } => profiles::handle_qr(&prepend_cmd("qr", args)),
        Commands::Conf { args } => profiles::handle_conf(&prepend_cmd("conf", args)),
        Commands::Proxy { args } => network::handle_proxy(&prepend_cmd("proxy", args)),
        Commands::Shield { args } => shield::handle_shield(&prepend_cmd("shield", args)),
        Commands::Failover { args } => ops::handle_failover(&prepend_cmd("failover", args)),
        Commands::Leaks { args } => network::handle_leaks(&prepend_cmd("leaks", args)),
        Commands::Recon { args } => network::handle_recon(&prepend_cmd("recon", args)),
        Commands::Speed { args } => network::handle_speed(&prepend_cmd("speed", args)),
        Commands::Flows { args } => network::handle_flows(&prepend_cmd("flows", args)),
        Commands::Logs { args } => ops::handle_logs(&prepend_cmd("logs", args)),
        Commands::Watch => ops::handle_watch(),
        Commands::Route { args } => route::handle_route(&prepend_cmd("route", args)),
        Commands::History { args } => network::handle_history(&prepend_cmd("history", args)),
        Commands::Sub { args } => profiles::handle_sub(&prepend_cmd("sub", args)),
        Commands::Update => profiles::handle_update(),
        Commands::Rename { args } => profiles::handle_rename(&prepend_cmd("rename", args)),
        Commands::Rm { args } => profiles::handle_rm(&prepend_cmd("rm", args)),
        Commands::Custom { args } => profiles::handle_custom(&prepend_cmd("custom", args)),
        Commands::Edit { args } => profiles::handle_edit(&prepend_cmd("edit", args)),
        Commands::Core { args } => ops::handle_core(&prepend_cmd("core", args)),
        Commands::Xray { args } => xray::handle_xray(&prepend_cmd("xray", args)),
        Commands::Check => ops::handle_check(),
        Commands::Doctor { args } => ops::handle_doctor(&prepend_cmd("doctor", args)),
        Commands::Setup { args } => ops::handle_setup(&prepend_cmd("setup", args)),
        Commands::Completion { shell } => cli::completion::handle_completion_shell::<Cli>(&shell),
    }
}
