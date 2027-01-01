use anyhow::{Result, bail};
use vortex_core::ipc::{IpcRequest, IpcResponse};
use vortex_core::routing::{DomainMatcher, ExplainResult, RuleAction, RuleItem, RulesConfig};

use super::get_ipc;

fn load_rules() -> RulesConfig {
    if let Some(client) = get_ipc()
        && let Ok(IpcResponse::RulesConfig(cfg)) = client.request_sync(&IpcRequest::GetRulesConfig)
    {
        return *cfg;
    }
    RulesConfig::load()
}

fn save_rules(cfg: &RulesConfig) -> Result<()> {
    if let Some(client) = get_ipc() {
        match client.request_sync(&IpcRequest::SetRulesConfig(cfg.clone()))? {
            IpcResponse::RulesConfig(_) | IpcResponse::Ok => return Ok(()),
            IpcResponse::Error(e) => bail!("Daemon routing error: {e}"),
            _ => {}
        }
    }
    Ok(cfg.save()?)
}

fn explain_target(
    target: &str,
    protocol: Option<&str>,
    port: Option<u16>,
    process: Option<&str>,
) -> Result<ExplainResult> {
    if let Some(client) = get_ipc()
        && let Ok(IpcResponse::ExplainRoute(res)) = client.request_sync(&IpcRequest::ExplainRoute {
            target: target.to_string(),
            protocol: protocol.map(str::to_string),
            port,
            process: process.map(str::to_string),
        })
    {
        return Ok(res);
    }
    Ok(RulesConfig::load().explain(target, protocol, port, process))
}

fn format_rule_matchers(r: &RuleItem) -> String {
    let mut parts = Vec::new();
    if !r.domains.is_empty() {
        let ds: Vec<String> = r
            .domains
            .iter()
            .take(3)
            .map(|d| match d {
                DomainMatcher::Exact(s) => format!("={s}"),
                DomainMatcher::Suffix(s) => format!("*.{s}"),
                DomainMatcher::Keyword(s) => format!("~{s}"),
                DomainMatcher::Regex(s) => format!("/{s}/"),
            })
            .collect();
        let more = if r.domains.len() > 3 { "…" } else { "" };
        parts.push(format!("dom:[{}{more}]", ds.join(",")));
    }
    if !r.ip_cidrs.is_empty() {
        parts.push(format!("ip:[{}]", r.ip_cidrs.join(",")));
    }
    if !r.process_names.is_empty() {
        parts.push(format!("proc:[{}]", r.process_names.join(",")));
    }
    if !r.ports.is_empty() {
        parts.push(format!("port:[{}]", r.ports.join(",")));
    }
    if !r.protocols.is_empty() {
        parts.push(format!("proto:[{}]", r.protocols.join(",")));
    }
    if parts.is_empty() {
        r.description
            .clone()
            .unwrap_or_else(|| "custom rule".into())
    } else {
        parts.join(" ")
    }
}

fn parse_bool_toggle(s: &str) -> Result<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "enable" | "enabled" | "yes" => Ok(true),
        "off" | "false" | "0" | "disable" | "disabled" | "no" => Ok(false),
        other => bail!("invalid toggle value '{other}' — use 'on' or 'off'"),
    }
}

pub fn handle_route(args: &[String]) -> Result<()> {
    let sub = args.get(1).map_or("list", String::as_str);
    match sub {
        "list" => {
            let json_mode = args.iter().any(|a| a == "--json" || a == "-j");
            let rcfg = load_rules();
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&rcfg)?);
                return Ok(());
            }
            println!("\x1b[1;36m◈ 0xROUTE // SPLIT TUNNELING & ROUTING RULES MATRIX\x1b[0m");
            println!("  \x1b[1mPreset Filters:\x1b[0m");
            println!(
                "    Bypass LAN (RFC1918)    : {}",
                if rcfg.presets.bypass_lan {
                    "\x1b[1;32mENABLED\x1b[0m"
                } else {
                    "\x1b[2mDISABLED\x1b[0m"
                }
            );
            println!(
                "    Block Trackers & Ads    : {}",
                if rcfg.presets.block_ads {
                    "\x1b[1;32mENABLED\x1b[0m"
                } else {
                    "\x1b[2mDISABLED\x1b[0m"
                }
            );
            println!(
                "    Direct Domestic GeoIP   : {}",
                if rcfg.presets.direct_domestic {
                    "\x1b[1;32mENABLED\x1b[0m"
                } else {
                    "\x1b[2mDISABLED\x1b[0m"
                }
            );
            println!(
                "    Global Proxy Fallback   : {}",
                if rcfg.presets.proxy_all {
                    "\x1b[1;32mENABLED\x1b[0m"
                } else {
                    "\x1b[2mDISABLED\x1b[0m"
                }
            );
            println!(
                "    TLS DPI Fragmentation   : {}",
                if rcfg.presets.tls_fragment {
                    format!(
                        "\x1b[1;32mENABLED\x1b[0m ({} / {}ms)",
                        rcfg.presets.fragment_length, rcfg.presets.fragment_interval
                    )
                } else {
                    "\x1b[2mDISABLED\x1b[0m".to_string()
                }
            );
            println!(
                "    IPv6 / FakeIP / Stealth : ipv6={}  fake_dns={}  stealth={}  noise={}  dns={}",
                rcfg.presets.ipv6,
                rcfg.presets.fake_dns,
                rcfg.presets.stealth,
                rcfg.presets.udp_noise,
                rcfg.presets.dns_remote
            );
            println!(
                "\n  \x1b[1mCustom Rules ({} active):\x1b[0m",
                rcfg.custom_rules.len()
            );
            for (i, r) in rcfg.custom_rules.iter().enumerate() {
                let act = match r.action {
                    RuleAction::Proxy => "\x1b[1;36mPROXY\x1b[0m",
                    RuleAction::Direct => "\x1b[1;32mDIRECT\x1b[0m",
                    RuleAction::Block => "\x1b[1;31mBLOCK\x1b[0m",
                    RuleAction::ProxyGroup => "\x1b[1;35mGROUP\x1b[0m",
                };
                println!(
                    "    [{:02}] {:<18} -> {act}  {}",
                    i + 1,
                    r.id,
                    format_rule_matchers(r)
                );
            }
            println!(
                "\n\x1b[2mExplain resolution with `vortex route explain <target> [--protocol tcp|udp] [--port N] [--process name]`\x1b[0m"
            );
        }
        "explain" => {
            let mut json_mode = false;
            let mut target: Option<String> = None;
            let mut protocol: Option<String> = None;
            let mut port: Option<u16> = None;
            let mut process: Option<String> = None;

            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" | "-j" => {
                        json_mode = true;
                        i += 1;
                    }
                    "--protocol" | "--proto" => {
                        protocol = Some(
                            args.get(i + 1)
                                .ok_or_else(|| anyhow::anyhow!("--protocol requires tcp or udp"))?
                                .clone(),
                        );
                        i += 2;
                    }
                    "--port" => {
                        let p_str = args
                            .get(i + 1)
                            .ok_or_else(|| anyhow::anyhow!("--port requires a number"))?;
                        port = Some(p_str.parse::<u16>()?);
                        i += 2;
                    }
                    "--process" | "--proc" => {
                        process = Some(
                            args.get(i + 1)
                                .ok_or_else(|| {
                                    anyhow::anyhow!("--process requires a process name")
                                })?
                                .clone(),
                        );
                        i += 2;
                    }
                    other if !other.starts_with('-') && target.is_none() => {
                        target = Some(other.to_string());
                        i += 1;
                    }
                    other => bail!("unknown option '{other}' for `vortex route explain`"),
                }
            }

            let target = target.ok_or_else(|| {
                anyhow::anyhow!(
                    "usage: vortex route explain <target> [--protocol tcp|udp] [--port N] [--process name] [--json]"
                )
            })?;
            let res = explain_target(&target, protocol.as_deref(), port, process.as_deref())?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&res)?);
                return Ok(());
            }
            println!("\x1b[1;36m◈ ROUTE POLICY RESOLUTION FOR:\x1b[0m {target}\n");
            println!(
                "  Matched Rule : \x1b[1m{}\x1b[0m (Rule #{})",
                res.rule_id, res.rule_index
            );
            let (act_str, act_col) = match res.action {
                RuleAction::Proxy => ("PROXY (TUNNEL)", "\x1b[1;36m"),
                RuleAction::Direct => ("DIRECT (BYPASS)", "\x1b[1;32m"),
                RuleAction::Block => ("BLOCK (REJECT)", "\x1b[1;31m"),
                RuleAction::ProxyGroup => ("PROXY GROUP", "\x1b[1;35m"),
            };
            println!("  Final Action : {act_col}{act_str}\x1b[0m");
            println!("  Match Reason : {}", res.reason);
        }
        "bypass" => {
            let domain = args
                .get(2)
                .ok_or_else(|| anyhow::anyhow!("usage: vortex route bypass <domain>"))?;
            let mut rcfg = load_rules();
            if rcfg.add_bypass_domain(domain) {
                save_rules(&rcfg)?;
                println!("added direct bypass domain: {domain}");
            }
        }
        "block" => {
            let domain = args
                .get(2)
                .ok_or_else(|| anyhow::anyhow!("usage: vortex route block <domain>"))?;
            let mut rcfg = load_rules();
            if rcfg.add_block_domain(domain) {
                save_rules(&rcfg)?;
                println!("added blocked domain: {domain}");
            }
        }
        "app" => {
            let proc_name = args.get(2).ok_or_else(|| {
                anyhow::anyhow!("usage: vortex route app <process> [direct|proxy|block]")
            })?;
            let action = match args
                .get(3)
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
                .unwrap_or("direct")
            {
                "direct" | "bypass" => RuleAction::Direct,
                "proxy" | "tunnel" => RuleAction::Proxy,
                "block" | "reject" => RuleAction::Block,
                other => bail!("unknown app action '{other}' — choices: direct, proxy, block"),
            };
            let mut rcfg = load_rules();
            if rcfg.add_process_rule(proc_name, action) {
                save_rules(&rcfg)?;
                println!("added per-app {action:?} rule for '{proc_name}'");
            } else {
                println!("rule for process '{proc_name}' already exists");
            }
        }
        "rm" | "remove" | "del" => {
            let target = args.get(2).ok_or_else(|| {
                anyhow::anyhow!("usage: vortex route rm <rule_id|index|domain|process>")
            })?;
            let mut rcfg = load_rules();
            if rcfg.remove_rule(target) {
                save_rules(&rcfg)?;
                println!("removed routing entry '{target}'");
            } else {
                bail!("no matching rule or entry '{target}' found");
            }
        }
        "clear" => {
            let mut rcfg = load_rules();
            if rcfg.clear_cli_domain_rules() {
                save_rules(&rcfg)?;
            }
            println!("cleared custom domain rules");
        }
        "preset" => {
            let name = args.get(2).map(String::as_str).ok_or_else(|| {
                anyhow::anyhow!(
                    "usage: vortex route preset <lan|ads|domestic|fragment|proxy_all|ipv6|fake_dns|stealth|udp_noise> <on|off>"
                )
            })?;
            let val = match args.get(3) {
                Some(raw) => parse_bool_toggle(raw)?,
                None => true,
            };
            let mut rcfg = load_rules();
            match name.to_ascii_lowercase().as_str() {
                "lan" | "bypass_lan" => rcfg.presets.bypass_lan = val,
                "ads" | "block_ads" => rcfg.presets.block_ads = val,
                "domestic" | "direct_domestic" => rcfg.presets.direct_domestic = val,
                "fragment" | "tls_fragment" | "dpi" => rcfg.presets.tls_fragment = val,
                "proxy_all" | "fallback" => rcfg.presets.proxy_all = val,
                "ipv6" | "v6" => rcfg.presets.ipv6 = val,
                "fake_dns" | "fakedns" => rcfg.presets.fake_dns = val,
                "stealth" | "anti_dpi" | "heavy" => rcfg.set_stealth(val),
                "udp_noise" | "noise" => rcfg.presets.udp_noise = val,
                other => bail!(
                    "unknown preset '{other}' — choices: lan, ads, domestic, fragment, proxy_all, ipv6, fake_dns, stealth, udp_noise"
                ),
            }
            save_rules(&rcfg)?;
            println!(
                "\x1b[1;32m✓\x1b[0m Preset '{}' updated to {} (active on next tunnel connection)",
                name,
                if val { "ENABLED" } else { "DISABLED" }
            );
        }
        other => bail!(
            "unknown route command '{other}' — try list, explain, bypass, block, app, rm, clear, preset"
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bool_toggle_case_insensitive_and_strict() {
        assert!(parse_bool_toggle("ON").unwrap());
        assert!(parse_bool_toggle("True").unwrap());
        assert!(!parse_bool_toggle("OFF").unwrap());
        assert!(!parse_bool_toggle("false").unwrap());
        assert!(parse_bool_toggle("maybe").is_err());
    }
}
