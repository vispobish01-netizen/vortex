use anyhow::{bail, Result};

const BASH_COMPLETION: &str = r#"# Bash completion for vortex
_vortex_completions() {
    local cur prev opts
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    opts="add list ls up connect down toggle best ping exec pick qr conf proxy mode shield failover leaks recon speed flows logs watch route history sub update rename rm core xray check doctor setup status completion"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
        return 0
    fi

    case "${prev}" in
        up|connect|recon|qr|conf|rename|rm|pick)
            local profiles
            profiles=$(vortex list --json 2>/dev/null | sed -n 's/^[[:space:]]*"id":[[:space:]]*"\([^"]*\)".*/\1/p')
            COMPREPLY=( $(compgen -W "${profiles}" -- "${cur}") )
            return 0
            ;;
        mode)
            COMPREPLY=( $(compgen -W "tunnel proxy toggle status" -- "${cur}") )
            return 0
            ;;
        failover)
            COMPREPLY=( $(compgen -W "manual auto fallback load_balance status" -- "${cur}") )
            return 0
            ;;
        core)
            COMPREPLY=( $(compgen -W "status install update rollback rules-update" -- "${cur}") )
            return 0
            ;;
        xray)
            COMPREPLY=( $(compgen -W "install update version rollback doctor test" -- "${cur}") )
            return 0
            ;;
        proxy)
            COMPREPLY=( $(compgen -W "env set unset test status" -- "${cur}") )
            return 0
            ;;
        status)
            COMPREPLY=( $(compgen -W "--json --waybar" -- "${cur}") )
            return 0
            ;;
        shield)
            COMPREPLY=( $(compgen -W "on off toggle status" -- "${cur}") )
            return 0
            ;;
        sub)
            COMPREPLY=( $(compgen -W "list add update rm" -- "${cur}") )
            return 0
            ;;
        history)
            COMPREPLY=( $(compgen -W "--json --csv --since" -- "${cur}") )
            return 0
            ;;
        route)
            COMPREPLY=( $(compgen -W "list explain bypass block app rm preset clear" -- "${cur}") )
            return 0
            ;;
        completion)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
            return 0
            ;;
    esac
}
complete -F _vortex_completions vortex
"#;

const ZSH_COMPLETION: &str = r#"#compdef vortex
_vortex() {
    local -a commands
    commands=(
        'add:import share link, sub URL, QR image, Clash YAML, or Xray/sing-box JSON'
        'list:list all imported profiles'
        'up:connect to profile by name or number'
        'connect:connect to profile by name or number'
        'down:disconnect active tunnel'
        'toggle:connect last/fastest if down, disconnect if up'
        'best:test latency and connect to fastest node'
        'ping:measure RTT and delay of all profiles'
        'exec:run command isolated through a node proxy'
        'pick:interactive fuzzy node selector (rofi/fuzzel/zenity)'
        'qr:display terminal QR code for mobile import'
        'conf:show raw configuration text'
        'proxy:manage local SOCKS5/HTTP proxy bridge (:1080)'
        'mode:set or inspect operational mode (tunnel vs proxy)'
        'shield:toggle nftables stealth kill switch'
        'failover:configure daemon auto-failover mode'
        'leaks:run comprehensive DNS, IPv6, and STUN leak audit'
        'recon:perform deep node reconnaissance'
        'speed:measure live download, upload, and loaded latency'
        'flows:live socket sniffer or kill active flow'
        'logs:stream or tail tunnel core logs'
        'watch:stream live daemon telemetry events as JSONL'
        'route:manage split tunneling, per-app bypass, and rules'
        'history:inspect or export traffic accounting metrics'
        'sub:manage remote subscriptions'
        'update:sync all subscriptions'
        'rename:rename an imported profile'
        'rm:delete a profile'
        'core:manage sing-box/xray binaries and .srs rule-sets'
        'xray:manage Xray-core backend'
        'check:preflight TUN/capability audit'
        'doctor:system and runtime diagnostics'
        'setup:grant CAP_NET_ADMIN capabilities'
        'status:display active tunnel & shield status'
        'completion:generate shell autocompletions'
    )
    _describe -t commands 'vortex commands' commands
}
_vortex "$@"
"#;

const FISH_COMPLETION: &str = r#"# Fish completion for vortex
complete -c vortex -f
complete -c vortex -n "__fish_use_subcommand" -a "add" -d "Import share link, YAML, JSON, or QR"
complete -c vortex -n "__fish_use_subcommand" -a "list" -d "List profiles"
complete -c vortex -n "__fish_use_subcommand" -a "up" -d "Connect to profile"
complete -c vortex -n "__fish_use_subcommand" -a "connect" -d "Connect to profile"
complete -c vortex -n "__fish_use_subcommand" -a "down" -d "Disconnect tunnel"
complete -c vortex -n "__fish_use_subcommand" -a "toggle" -d "Toggle tunnel connection"
complete -c vortex -n "__fish_use_subcommand" -a "best" -d "Connect to fastest node"
complete -c vortex -n "__fish_use_subcommand" -a "ping" -d "Test latency of all nodes"
complete -c vortex -n "__fish_use_subcommand" -a "exec" -d "Run command via node SOCKS5/HTTP proxy"
complete -c vortex -n "__fish_use_subcommand" -a "pick" -d "Interactive node selector"
complete -c vortex -n "__fish_use_subcommand" -a "qr" -d "Render QR code for mobile import"
complete -c vortex -n "__fish_use_subcommand" -a "conf" -d "Inspect, copy, or export profile config"
complete -c vortex -n "__fish_use_subcommand" -a "proxy" -d "Manage local SOCKS5/HTTP proxy bridge"
complete -c vortex -n "__fish_seen_subcommand_from proxy" -a "status env set unset test" -d "Proxy actions"
complete -c vortex -n "__fish_use_subcommand" -a "mode" -d "Set or inspect operational mode"
complete -c vortex -n "__fish_seen_subcommand_from mode" -a "tunnel proxy toggle status" -d "Operational modes"
complete -c vortex -n "__fish_use_subcommand" -a "shield" -d "Manage kill switch shield"
complete -c vortex -n "__fish_seen_subcommand_from shield" -a "on off toggle status" -d "Shield actions"
complete -c vortex -n "__fish_use_subcommand" -a "failover" -d "Configure auto-failover mode"
complete -c vortex -n "__fish_seen_subcommand_from failover" -a "manual auto fallback load_balance status" -d "Failover modes"
complete -c vortex -n "__fish_use_subcommand" -a "core" -d "Manage sing-box, xray & .srs rule-sets"
complete -c vortex -n "__fish_seen_subcommand_from core" -a "status install update rollback rules-update" -d "Core actions"
complete -c vortex -n "__fish_use_subcommand" -a "xray" -d "Manage Xray-core backend"
complete -c vortex -n "__fish_seen_subcommand_from xray" -a "install update version rollback doctor test" -d "Xray actions"
complete -c vortex -n "__fish_use_subcommand" -a "leaks" -d "Run leak audit"
complete -c vortex -n "__fish_use_subcommand" -a "recon" -d "Deep node reconnaissance"
complete -c vortex -n "__fish_use_subcommand" -a "speed" -d "Run throughput speed benchmark"
complete -c vortex -n "__fish_use_subcommand" -a "flows" -d "Inspect/kill active flows"
complete -c vortex -n "__fish_use_subcommand" -a "logs" -d "Stream core logs"
complete -c vortex -n "__fish_use_subcommand" -a "watch" -d "Stream daemon events as JSONL"
complete -c vortex -n "__fish_use_subcommand" -a "route" -d "Split tunneling rules"
complete -c vortex -n "__fish_seen_subcommand_from route" -a "list explain bypass block app rm preset clear" -d "Route actions"
complete -c vortex -n "__fish_use_subcommand" -a "history" -d "Traffic history"
complete -c vortex -n "__fish_use_subcommand" -a "sub" -d "Manage remote subscriptions"
complete -c vortex -n "__fish_seen_subcommand_from sub" -a "list add update rm" -d "Subscription actions"
complete -c vortex -n "__fish_use_subcommand" -a "update" -d "Sync all subscriptions"
complete -c vortex -n "__fish_use_subcommand" -a "rename" -d "Rename a profile"
complete -c vortex -n "__fish_use_subcommand" -a "rm" -d "Delete a profile"
complete -c vortex -n "__fish_use_subcommand" -a "check" -d "Preflight TUN/capability audit"
complete -c vortex -n "__fish_use_subcommand" -a "doctor" -d "System environment check"
complete -c vortex -n "__fish_use_subcommand" -a "setup" -d "Grant CAP_NET_ADMIN capabilities"
complete -c vortex -n "__fish_use_subcommand" -a "status" -d "Show tunnel status"
complete -c vortex -n "__fish_seen_subcommand_from status" -l json -d "Output Waybar/JSON status"
complete -c vortex -n "__fish_seen_subcommand_from status" -l waybar -d "Output Waybar/JSON status"
complete -c vortex -n "__fish_use_subcommand" -a "completion" -d "Generate shell completions"
complete -c vortex -n "__fish_seen_subcommand_from completion" -a "bash zsh fish" -d "Shells"
"#;

pub fn handle_completion(args: &[String]) -> Result<()> {
    let shell = args.get(1).map(String::as_str).unwrap_or("bash");
    match shell {
        "bash" => print!("{BASH_COMPLETION}"),
        "zsh" => print!("{ZSH_COMPLETION}"),
        "fish" => print!("{FISH_COMPLETION}"),
        other => bail!("unsupported shell '{other}' — try bash, zsh, fish"),
    }
    Ok(())
}
