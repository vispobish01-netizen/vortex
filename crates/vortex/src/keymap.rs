use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfirmKind {
    DeleteNode,
    DeleteSub,
    DeleteRule,
    QuitWhileConnected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum Mode {
    Normal,
    Search(String),
    Confirm(ConfirmKind),
    Help,
    Add(String),
    Edit(String),
    CommandPalette(String),
    RuleAdd(String),
    RuleExplain(String),
    Qr,
    Subs,
    Recon,
    Speed,
    Rules,
    ModeSelect,
    Leaks,
    Analytics,
    CustomConfigMenu,
    AddProxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    // Navigation
    NextNode,
    PrevNode,
    FirstNode,
    LastNode,
    FocusNextPanel,
    FocusPanel(usize),
    EnterSearch,

    // Connection
    ConnectSelected,
    ToggleConnection,
    Reconnect,
    ToggleShield,
    ToggleMode,
    OpenModeSelect,
    SetModeTunnel,
    SetModeProxy,

    // Nodes
    AddNode,
    OpenAddProxy,
    NextField,
    PrevField,
    CycleProxyScheme,
    NewCustomConfig,
    EditNode,
    EditConfig,
    DeleteNode,
    CopyConfig,
    ShowQr,
    CycleSort,
    CycleTransportFilter,

    // Testing
    TestSelected,
    TestAll,
    SpeedTest,

    // Subscriptions
    UpdateSubs,
    ManageSubs,

    // Views
    ToggleFlows,
    ToggleLog,
    ShowIpInfo,

    // General
    Help,
    Quit,
    ForceQuit,
    Cancel,

    // Confirmation & Input
    ConfirmYes,
    ConfirmNo,
    ConfirmBackground,
    InputChar(char),
    Backspace,
    DeleteWord,
    ClearInput,
    Submit,

    // Clipboard
    PasteClipboard,

    // Modal sub-actions & power commands
    ExportConfig,
    NextSub,
    PrevSub,
    SyncSelectedSub,
    DeleteSub,
    RetryProbe,
    RetrySpeedTest,
    ManageRules,
    ToggleRule,
    TogglePreset(u8),
    AddRulePrompt,
    DeleteRule,
    ExplainRulePrompt,
    OpenCommandPalette,
    KillFlow,
    ToggleLogPause,
    ScrollLogUp,
    ScrollLogDown,
    ScrollHelpUp,
    ScrollHelpDown,
    RunLeakAudit,
    RefreshBaselineIp,
    ShowAnalytics,
    CycleFailoverMode,
    CycleTheme,
    NewCustomXray,
    NewCustomSingBox,
}

impl Action {
    pub fn from_snake_case(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "toggle_mode" | "mode" => Some(Action::ToggleMode),
            "open_mode_select" | "mode_menu" => Some(Action::OpenModeSelect),
            "set_mode_tunnel" | "tunnel_mode" => Some(Action::SetModeTunnel),
            "set_mode_proxy" | "proxy_mode" => Some(Action::SetModeProxy),
            "next_node" => Some(Action::NextNode),
            "prev_node" => Some(Action::PrevNode),
            "first_node" => Some(Action::FirstNode),
            "last_node" => Some(Action::LastNode),
            "focus_next_panel" => Some(Action::FocusNextPanel),
            "focus_panel_1" | "focus_panel1" => Some(Action::FocusPanel(1)),
            "focus_panel_2" | "focus_panel2" => Some(Action::FocusPanel(2)),
            "focus_panel_3" | "focus_panel3" => Some(Action::FocusPanel(3)),
            "enter_search" | "search" => Some(Action::EnterSearch),
            "connect_selected" | "connect" => Some(Action::ConnectSelected),
            "toggle_connection" => Some(Action::ToggleConnection),
            "reconnect" => Some(Action::Reconnect),
            "toggle_shield" | "shield" => Some(Action::ToggleShield),
            "add_node" | "add" => Some(Action::AddNode),
            "add_proxy" | "proxy_add" => Some(Action::OpenAddProxy),
            "new_custom_config" | "custom" => Some(Action::NewCustomConfig),
            "edit_node" | "rename" => Some(Action::EditNode),
            "edit_config" | "edit" => Some(Action::EditConfig),
            "delete_node" | "delete" => Some(Action::DeleteNode),
            "copy_config" | "copy" => Some(Action::CopyConfig),
            "show_qr" | "qr" => Some(Action::ShowQr),
            "cycle_sort" | "sort" => Some(Action::CycleSort),
            "cycle_transport_filter" | "transport_filter" | "filter_transport" => {
                Some(Action::CycleTransportFilter)
            }
            "test_selected" | "test" => Some(Action::TestSelected),
            "test_all" => Some(Action::TestAll),
            "speed_test" | "speed" => Some(Action::SpeedTest),
            "update_subs" => Some(Action::UpdateSubs),
            "manage_subs" | "subs" => Some(Action::ManageSubs),
            "toggle_flows" | "flows" => Some(Action::ToggleFlows),
            "toggle_log" | "log" => Some(Action::ToggleLog),
            "show_ip_info" | "ip_info" | "recon" => Some(Action::ShowIpInfo),
            "help" => Some(Action::Help),
            "quit" => Some(Action::Quit),
            "force_quit" => Some(Action::ForceQuit),
            "cancel" => Some(Action::Cancel),
            "confirm_yes" => Some(Action::ConfirmYes),
            "confirm_no" => Some(Action::ConfirmNo),
            "confirm_background" => Some(Action::ConfirmBackground),
            "backspace" => Some(Action::Backspace),
            "delete_word" => Some(Action::DeleteWord),
            "clear_input" => Some(Action::ClearInput),
            "submit" => Some(Action::Submit),
            "paste_clipboard" | "paste" => Some(Action::PasteClipboard),
            "export_config" => Some(Action::ExportConfig),
            "next_sub" => Some(Action::NextSub),
            "prev_sub" => Some(Action::PrevSub),
            "sync_selected_sub" => Some(Action::SyncSelectedSub),
            "delete_sub" => Some(Action::DeleteSub),
            "retry_probe" => Some(Action::RetryProbe),
            "retry_speed_test" => Some(Action::RetrySpeedTest),
            "manage_rules" | "rules" => Some(Action::ManageRules),
            "toggle_rule" => Some(Action::ToggleRule),
            "add_rule_prompt" => Some(Action::AddRulePrompt),
            "delete_rule" => Some(Action::DeleteRule),
            "explain_rule_prompt" => Some(Action::ExplainRulePrompt),
            "open_command_palette" | "palette" => Some(Action::OpenCommandPalette),
            "kill_flow" => Some(Action::KillFlow),
            "toggle_log_pause" => Some(Action::ToggleLogPause),
            "scroll_log_up" => Some(Action::ScrollLogUp),
            "scroll_log_down" => Some(Action::ScrollLogDown),
            "scroll_help_up" => Some(Action::ScrollHelpUp),
            "scroll_help_down" => Some(Action::ScrollHelpDown),
            "run_leak_audit" | "leaks" => Some(Action::RunLeakAudit),
            "refresh_baseline_ip" => Some(Action::RefreshBaselineIp),
            "show_analytics" | "analytics" | "stats" => Some(Action::ShowAnalytics),
            "cycle_failover_mode" | "failover" => Some(Action::CycleFailoverMode),
            "cycle_theme" | "theme" => Some(Action::CycleTheme),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct KeyHelp {
    pub category: &'static str,
    pub key: &'static str,
    pub description: &'static str,
    #[allow(dead_code)]
    pub action: Action,
}

pub const HELP_ENTRIES: &[KeyHelp] = &[
    // Navigation
    KeyHelp {
        category: "NAVIGATION",
        key: "j / ↓",
        description: "Next node in matrix",
        action: Action::NextNode,
    },
    KeyHelp {
        category: "NAVIGATION",
        key: "k / ↑",
        description: "Previous node in matrix",
        action: Action::PrevNode,
    },
    KeyHelp {
        category: "NAVIGATION",
        key: "g / Home",
        description: "Jump to first node",
        action: Action::FirstNode,
    },
    KeyHelp {
        category: "NAVIGATION",
        key: "G / End",
        description: "Jump to last node",
        action: Action::LastNode,
    },
    KeyHelp {
        category: "NAVIGATION",
        key: "Tab",
        description: "Cycle focus between panels",
        action: Action::FocusNextPanel,
    },
    KeyHelp {
        category: "NAVIGATION",
        key: "1 / 2 / 3",
        description: "Direct focus panel [1] / [2] / [3]",
        action: Action::FocusPanel(1),
    },
    KeyHelp {
        category: "NAVIGATION",
        key: "/",
        description: "Search nodes (live filtering)",
        action: Action::EnterSearch,
    },
    // Connection
    KeyHelp {
        category: "CONNECTION",
        key: "Enter",
        description: "Connect to selected / switch node",
        action: Action::ConnectSelected,
    },
    KeyHelp {
        category: "CONNECTION",
        key: "Space",
        description: "Toggle connect / disconnect",
        action: Action::ToggleConnection,
    },
    KeyHelp {
        category: "CONNECTION",
        key: "r",
        description: "Reconnect tunnel",
        action: Action::Reconnect,
    },
    KeyHelp {
        category: "CONNECTION",
        key: "K (Shift+k)",
        description: "Toggle stealth shield / kill-switch",
        action: Action::ToggleShield,
    },
    KeyHelp {
        category: "CONNECTION",
        key: "m",
        description: "Toggle mode (TUNNEL VPN vx0 ⇄ PROXY 127.0.0.1:1080)",
        action: Action::ToggleMode,
    },
    KeyHelp {
        category: "CONNECTION",
        key: "M (Shift+m)",
        description: "Open operational mode menu & activator",
        action: Action::OpenModeSelect,
    },
    KeyHelp {
        category: "CONNECTION",
        key: "F2",
        description: "Quick toggle mode (TUNNEL ⇄ PROXY)",
        action: Action::ToggleMode,
    },
    // Nodes
    KeyHelp {
        category: "NODES",
        key: "a",
        description: "Add config (URI / host:port / JSON / YAML / sub)",
        action: Action::AddNode,
    },
    KeyHelp {
        category: "NODES",
        key: "P (Shift+p)",
        description: "Add SOCKS5 / HTTP proxy by host & port",
        action: Action::OpenAddProxy,
    },
    KeyHelp {
        category: "NODES",
        key: "C (Shift+c)",
        description: "New custom anti-DPI JSON config (Xray / sing-box)",
        action: Action::NewCustomConfig,
    },
    KeyHelp {
        category: "NODES",
        key: "e",
        description: "Rename selected node",
        action: Action::EditNode,
    },
    KeyHelp {
        category: "NODES",
        key: "E (Shift+e)",
        description: "Edit raw config / custom JSON in $EDITOR",
        action: Action::EditConfig,
    },
    KeyHelp {
        category: "NODES",
        key: "d",
        description: "Delete node (y/n confirm prompt)",
        action: Action::DeleteNode,
    },
    KeyHelp {
        category: "NODES",
        key: "y",
        description: "Copy config link to clipboard",
        action: Action::CopyConfig,
    },
    KeyHelp {
        category: "NODES",
        key: "s",
        description: "Show QR code / share payload",
        action: Action::ShowQr,
    },
    KeyHelp {
        category: "NODES",
        key: "o",
        description: "Cycle sort mode (name / RTT / transport)",
        action: Action::CycleSort,
    },
    KeyHelp {
        category: "NODES",
        key: "p",
        description: "Cycle transport filter (All / TCP / UDP)",
        action: Action::CycleTransportFilter,
    },
    KeyHelp {
        category: "NODES",
        key: "v",
        description: "Paste config / QR from clipboard",
        action: Action::PasteClipboard,
    },
    // Testing
    KeyHelp {
        category: "TESTING",
        key: "t",
        description: "Test latency of selected node",
        action: Action::TestSelected,
    },
    KeyHelp {
        category: "TESTING",
        key: "T (Shift+t)",
        description: "Test latency of all nodes",
        action: Action::TestAll,
    },
    KeyHelp {
        category: "TESTING",
        key: "w",
        description: "Measure speed & bandwidth throughput",
        action: Action::SpeedTest,
    },
    // Subscriptions
    KeyHelp {
        category: "SUBSCRIPTIONS",
        key: "u",
        description: "Update all subscriptions",
        action: Action::UpdateSubs,
    },
    KeyHelp {
        category: "SUBSCRIPTIONS",
        key: "S (Shift+s)",
        description: "Manage subscription endpoints",
        action: Action::ManageSubs,
    },
    // Views
    KeyHelp {
        category: "VIEWS",
        key: "f",
        description: "Toggle active socket flows sniffer",
        action: Action::ToggleFlows,
    },
    KeyHelp {
        category: "VIEWS",
        key: "l",
        description: "Toggle kernel audit & core logs",
        action: Action::ToggleLog,
    },
    KeyHelp {
        category: "VIEWS",
        key: "i",
        description: "IP info / deep recon inspection",
        action: Action::ShowIpInfo,
    },
    KeyHelp {
        category: "VIEWS",
        key: "L (Shift+l)",
        description: "Full DNS / IPv6 / WebRTC / Exit leak audit",
        action: Action::RunLeakAudit,
    },
    KeyHelp {
        category: "VIEWS",
        key: "H (Shift+h)",
        description: "Bandwidth analytics, quotas & node stats",
        action: Action::ShowAnalytics,
    },
    KeyHelp {
        category: "VIEWS",
        key: "R (Shift+r)",
        description: "Manage routing presets & split rules",
        action: Action::ManageRules,
    },
    KeyHelp {
        category: "VIEWS",
        key: "x",
        description: "Kill selected active flow (when Flows open)",
        action: Action::KillFlow,
    },
    // General
    KeyHelp {
        category: "GENERAL",
        key: ":",
        description: "Command palette (:connect, :mode, :shield, :core...)",
        action: Action::OpenCommandPalette,
    },
    KeyHelp {
        category: "GENERAL",
        key: "F (Shift+f)",
        description: "Cycle failover mode (Manual/AutoBest/Fallback/LB)",
        action: Action::CycleFailoverMode,
    },
    KeyHelp {
        category: "GENERAL",
        key: "F6",
        description: "Cycle TUI theme (auto/midnight/tokyo-night/catppuccin/ansi)",
        action: Action::CycleTheme,
    },
    KeyHelp {
        category: "GENERAL",
        key: "?",
        description: "Open command directory & help",
        action: Action::Help,
    },
    KeyHelp {
        category: "GENERAL",
        key: "q",
        description: "Quit (safe confirm if connected)",
        action: Action::Quit,
    },
    KeyHelp {
        category: "GENERAL",
        key: "Esc",
        description: "Close popup / dismiss / clear filter",
        action: Action::Cancel,
    },
];

pub fn parse_key_spec(s: &str) -> Option<(KeyCode, KeyModifiers)> {
    let mut rest = s.trim();
    if rest.is_empty() {
        return None;
    }

    let mut mods = KeyModifiers::NONE;
    loop {
        let lower = rest.to_ascii_lowercase();
        if lower.starts_with("ctrl+") {
            mods |= KeyModifiers::CONTROL;
            rest = &rest[5..];
        } else if lower.starts_with("c-") {
            mods |= KeyModifiers::CONTROL;
            rest = &rest[2..];
        } else if lower.starts_with("alt+") {
            mods |= KeyModifiers::ALT;
            rest = &rest[4..];
        } else if lower.starts_with("a-") {
            mods |= KeyModifiers::ALT;
            rest = &rest[2..];
        } else if lower.starts_with("shift+") {
            mods |= KeyModifiers::SHIFT;
            rest = &rest[6..];
        } else if lower.starts_with("s-") {
            mods |= KeyModifiers::SHIFT;
            rest = &rest[2..];
        } else {
            break;
        }
    }

    if rest.is_empty() {
        return None;
    }

    let main_lower = rest.to_ascii_lowercase();
    let code = match main_lower.as_str() {
        "up" => KeyCode::Up,
        "down" => KeyCode::Down,
        "left" => KeyCode::Left,
        "right" => KeyCode::Right,
        "home" => KeyCode::Home,
        "end" => KeyCode::End,
        "pageup" | "pgup" => KeyCode::PageUp,
        "pagedown" | "pgdn" => KeyCode::PageDown,
        "tab" => KeyCode::Tab,
        "backtab" => KeyCode::BackTab,
        "enter" | "return" => KeyCode::Enter,
        "space" | "spc" => KeyCode::Char(' '),
        "esc" | "escape" => KeyCode::Esc,
        "backspace" => KeyCode::Backspace,
        "delete" | "del" => KeyCode::Delete,
        "insert" | "ins" => KeyCode::Insert,
        other => {
            if let Some(num_str) = other.strip_prefix('f')
                && let Ok(n) = num_str.parse::<u8>()
                && (1..=12).contains(&n)
            {
                return Some((KeyCode::F(n), mods));
            }
            let mut chars = rest.chars();
            let first = chars.next()?;
            if chars.next().is_none() {
                if first.is_ascii_uppercase() {
                    mods |= KeyModifiers::SHIFT;
                }
                KeyCode::Char(first)
            } else {
                return None;
            }
        }
    };
    Some((code, mods))
}

fn user_config_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("VORTEX_KEYS_CONFIG") {
        return Some(PathBuf::from(p));
    }
    if let Ok(home) = std::env::var("HOME") {
        Some(PathBuf::from(home).join(".config/vortex/keys.toml"))
    } else {
        None
    }
}

fn load_overrides() -> HashMap<(KeyCode, KeyModifiers), Action> {
    let mut map = HashMap::new();
    let Some(path) = user_config_path() else {
        return map;
    };
    let Ok(content) = fs::read_to_string(&path) else {
        return map;
    };
    let parsed: toml::Value = match toml::from_str(&content) {
        Ok(v) => v,
        Err(_) => return map,
    };

    let mut process_table = |tbl: &toml::map::Map<String, toml::Value>| {
        for (k, v) in tbl {
            let val_str = match v {
                toml::Value::String(s) => s.as_str(),
                _ => continue,
            };
            if let Some(act) = Action::from_snake_case(k)
                && let Some((code, mods)) = parse_key_spec(val_str)
            {
                map.insert((code, mods), act);
                continue;
            }
            if let Some(act) = Action::from_snake_case(val_str)
                && let Some((code, mods)) = parse_key_spec(k)
            {
                map.insert((code, mods), act);
            }
        }
    };

    if let toml::Value::Table(tbl) = parsed {
        process_table(&tbl);
        if let Some(toml::Value::Table(sub_tbl)) = tbl.get("keys").or_else(|| tbl.get("bindings")) {
            process_table(sub_tbl);
        }
    }
    map
}

fn user_overrides() -> &'static HashMap<(KeyCode, KeyModifiers), Action> {
    static OVERRIDES: OnceLock<HashMap<(KeyCode, KeyModifiers), Action>> = OnceLock::new();
    OVERRIDES.get_or_init(load_overrides)
}

fn lookup_override(
    overrides: &HashMap<(KeyCode, KeyModifiers), Action>,
    key: KeyEvent,
) -> Option<Action> {
    if let Some(&action) = overrides.get(&(key.code, key.modifiers)) {
        return Some(action);
    }
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    if !ctrl
        && !alt
        && let KeyCode::Char(c) = key.code
    {
        // Terminals often attach SHIFT to shifted punctuation ('?', ':', '/') even when
        // users write `"?"` in keys.toml. Never bypass modifier matching for letters or Ctrl/Alt.
        if !c.is_ascii_alphabetic()
            && key.modifiers == KeyModifiers::SHIFT
            && let Some(&action) = overrides.get(&(KeyCode::Char(c), KeyModifiers::NONE))
        {
            return Some(action);
        }
        // Match `"K"` (`('K', SHIFT)`) and `"shift+k"` (`('k', SHIFT)`) interchangeably.
        if key.modifiers == KeyModifiers::SHIFT && c.is_ascii_alphabetic() {
            let alt_c = if c.is_ascii_uppercase() {
                c.to_ascii_lowercase()
            } else {
                c.to_ascii_uppercase()
            };
            if let Some(&action) = overrides.get(&(KeyCode::Char(alt_c), KeyModifiers::SHIFT)) {
                return Some(action);
            }
        }
    }
    None
}

pub fn map_key(mode: &Mode, key: KeyEvent) -> Option<Action> {
    if key.kind != KeyEventKind::Press {
        return None;
    }

    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    let shift = key.modifiers.contains(KeyModifiers::SHIFT);

    if ctrl && !alt && key.code == KeyCode::Char('c') {
        return Some(Action::ForceQuit);
    }

    match mode {
        Mode::Normal => {
            if let Some(action) = lookup_override(user_overrides(), key) {
                return Some(action);
            }
            // Reject stray Ctrl/Alt chords so they never trigger normal-mode commands.
            if ctrl || alt {
                return None;
            }

            match key.code {
                KeyCode::Char('j') | KeyCode::Down => Some(Action::NextNode),
                KeyCode::Char('k') if !shift => Some(Action::PrevNode),
                KeyCode::Up => Some(Action::PrevNode),
                KeyCode::Char('g') if !shift => Some(Action::FirstNode),
                KeyCode::Home => Some(Action::FirstNode),
                KeyCode::Char('G') | KeyCode::End => Some(Action::LastNode),
                KeyCode::Char('g') if shift => Some(Action::LastNode),
                KeyCode::Tab => Some(Action::FocusNextPanel),
                KeyCode::Char('1') => Some(Action::FocusPanel(1)),
                KeyCode::Char('2') => Some(Action::FocusPanel(2)),
                KeyCode::Char('3') => Some(Action::FocusPanel(3)),
                KeyCode::Char('/') => Some(Action::EnterSearch),
                KeyCode::Enter => Some(Action::ConnectSelected),
                KeyCode::Char(' ') => Some(Action::ToggleConnection),
                KeyCode::Char('r') if !shift => Some(Action::Reconnect),
                KeyCode::Char('R') => Some(Action::ManageRules),
                KeyCode::Char('r') if shift => Some(Action::ManageRules),
                KeyCode::Char('K') => Some(Action::ToggleShield),
                KeyCode::Char('k') if shift => Some(Action::ToggleShield),
                KeyCode::Char('a') if !shift => Some(Action::AddNode),
                KeyCode::Char('C') => Some(Action::NewCustomConfig),
                KeyCode::Char('c') if shift => Some(Action::NewCustomConfig),
                KeyCode::Char('e') if !shift => Some(Action::EditNode),
                KeyCode::Char('E') => Some(Action::EditConfig),
                KeyCode::Char('e') if shift => Some(Action::EditConfig),
                KeyCode::Char('d') => Some(Action::DeleteNode),
                KeyCode::Char('y') => Some(Action::CopyConfig),
                KeyCode::Char('s') if !shift => Some(Action::ShowQr),
                KeyCode::Char('o') => Some(Action::CycleSort),
                KeyCode::Char('p') if !shift => Some(Action::CycleTransportFilter),
                KeyCode::Char('P') => Some(Action::OpenAddProxy),
                KeyCode::Char('p') if shift => Some(Action::OpenAddProxy),
                KeyCode::Char('t') if !shift => Some(Action::TestSelected),
                KeyCode::Char('T') => Some(Action::TestAll),
                KeyCode::Char('t') if shift => Some(Action::TestAll),
                KeyCode::Char('w') => Some(Action::SpeedTest),
                KeyCode::Char('u') => Some(Action::UpdateSubs),
                KeyCode::Char('S') => Some(Action::ManageSubs),
                KeyCode::Char('s') if shift => Some(Action::ManageSubs),
                KeyCode::Char('f') if !shift => Some(Action::ToggleFlows),
                KeyCode::Char('F') => Some(Action::CycleFailoverMode),
                KeyCode::Char('f') if shift => Some(Action::CycleFailoverMode),
                KeyCode::Char('x' | 'X') => Some(Action::KillFlow),
                KeyCode::Char('l') if !shift => Some(Action::ToggleLog),
                KeyCode::Char('L') => Some(Action::RunLeakAudit),
                KeyCode::Char('l') if shift => Some(Action::RunLeakAudit),
                KeyCode::Char('z' | 'Z') => Some(Action::ToggleLogPause),
                KeyCode::Char('H') => Some(Action::ShowAnalytics),
                KeyCode::Char('h') if shift => Some(Action::ShowAnalytics),
                KeyCode::Char(':') => Some(Action::OpenCommandPalette),
                KeyCode::PageDown => Some(Action::ScrollLogDown),
                KeyCode::PageUp => Some(Action::ScrollLogUp),
                KeyCode::Char('i') => Some(Action::ShowIpInfo),
                KeyCode::Char('?') => Some(Action::Help),
                KeyCode::Char('q') => Some(Action::Quit),
                KeyCode::Esc => Some(Action::Cancel),
                KeyCode::Char('v') => Some(Action::PasteClipboard),
                KeyCode::Char('m') if !shift => Some(Action::ToggleMode),
                KeyCode::Char('M') => Some(Action::OpenModeSelect),
                KeyCode::Char('m') if shift => Some(Action::OpenModeSelect),
                KeyCode::F(2) => Some(Action::ToggleMode),
                KeyCode::F(6) => Some(Action::CycleTheme),
                _ => None,
            }
        }
        Mode::Search(_)
        | Mode::Add(_)
        | Mode::Edit(_)
        | Mode::CommandPalette(_)
        | Mode::RuleAdd(_)
        | Mode::RuleExplain(_) => match key.code {
            KeyCode::Esc if !ctrl && !alt => Some(Action::Cancel),
            KeyCode::Enter if !ctrl && !alt => Some(Action::Submit),
            KeyCode::Backspace if !ctrl && !alt => Some(Action::Backspace),
            KeyCode::Char('u') if ctrl && !alt => Some(Action::ClearInput),
            KeyCode::Char('w') if ctrl && !alt => Some(Action::DeleteWord),
            KeyCode::Char(c) if !ctrl && !alt => Some(Action::InputChar(c)),
            _ => None,
        },
        Mode::Confirm(kind) => {
            if ctrl || alt {
                return None;
            }
            match key.code {
                KeyCode::Char('y' | 'Y') => Some(Action::ConfirmYes),
                KeyCode::Char('n' | 'N') | KeyCode::Esc => Some(Action::ConfirmNo),
                KeyCode::Char('b' | 'B') if *kind == ConfirmKind::QuitWhileConnected => {
                    Some(Action::ConfirmBackground)
                }
                _ => None,
            }
        }
        Mode::Help => {
            if ctrl || alt {
                return None;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('?' | 'q') | KeyCode::Enter => Some(Action::Cancel),
                KeyCode::Char('j') | KeyCode::Down | KeyCode::PageDown => {
                    Some(Action::ScrollHelpDown)
                }
                KeyCode::Char('k') | KeyCode::Up | KeyCode::PageUp => Some(Action::ScrollHelpUp),
                _ => None,
            }
        }
        Mode::Qr => {
            if ctrl || alt {
                return None;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => Some(Action::Cancel),
                KeyCode::Char('y' | 'Y' | 'c' | 'C') => Some(Action::CopyConfig),
                KeyCode::Char('s' | 'S' | 'e' | 'E') => Some(Action::ExportConfig),
                _ => None,
            }
        }
        Mode::Subs => {
            if ctrl || alt {
                return None;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => Some(Action::Cancel),
                KeyCode::Char('j') | KeyCode::Down => Some(Action::NextSub),
                KeyCode::Char('k') | KeyCode::Up => Some(Action::PrevSub),
                KeyCode::Enter | KeyCode::Char('u') => Some(Action::SyncSelectedSub),
                KeyCode::Char('s' | 'S') => Some(Action::UpdateSubs),
                KeyCode::Char('a') => Some(Action::AddNode),
                KeyCode::Char('d') => Some(Action::DeleteSub),
                _ => None,
            }
        }
        Mode::Recon => {
            if ctrl || alt {
                return None;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => Some(Action::Cancel),
                KeyCode::Char('r' | 'R') => Some(Action::RetryProbe),
                _ => None,
            }
        }
        Mode::Speed => {
            if ctrl || alt {
                return None;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => Some(Action::Cancel),
                KeyCode::Char('r' | 'R') | KeyCode::Enter => Some(Action::RetrySpeedTest),
                _ => None,
            }
        }
        Mode::Rules => {
            if ctrl || alt {
                return None;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => Some(Action::Cancel),
                KeyCode::Char('j') | KeyCode::Down => Some(Action::NextNode),
                KeyCode::Char('k') | KeyCode::Up => Some(Action::PrevNode),
                KeyCode::Char(' ') | KeyCode::Enter => Some(Action::ToggleRule),
                KeyCode::Char('1') => Some(Action::TogglePreset(1)),
                KeyCode::Char('2') => Some(Action::TogglePreset(2)),
                KeyCode::Char('3') => Some(Action::TogglePreset(3)),
                KeyCode::Char('4') => Some(Action::TogglePreset(4)),
                KeyCode::Char('5') => Some(Action::TogglePreset(5)),
                KeyCode::Char('6') => Some(Action::TogglePreset(6)),
                KeyCode::Char('7') => Some(Action::TogglePreset(7)),
                KeyCode::Char('8') => Some(Action::TogglePreset(8)),
                KeyCode::Char('a') => Some(Action::AddRulePrompt),
                KeyCode::Char('d' | 'x') => Some(Action::DeleteRule),
                KeyCode::Char('e') => Some(Action::ExplainRulePrompt),
                _ => None,
            }
        }
        Mode::Leaks => {
            if ctrl || alt {
                return None;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => Some(Action::Cancel),
                KeyCode::Char('r' | 'R') => Some(Action::RunLeakAudit),
                KeyCode::Char('b' | 'B') => Some(Action::RefreshBaselineIp),
                _ => None,
            }
        }
        Mode::Analytics => {
            if ctrl || alt {
                return None;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => Some(Action::Cancel),
                _ => None,
            }
        }
        Mode::ModeSelect => {
            if ctrl || alt {
                return None;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => Some(Action::Cancel),
                KeyCode::Char('1' | 't' | 'T') => Some(Action::SetModeTunnel),
                KeyCode::Char('2' | 'p' | 'P') => Some(Action::SetModeProxy),
                KeyCode::Char('m' | 'M' | ' ') | KeyCode::Enter => Some(Action::ToggleMode),
                _ => None,
            }
        }
        Mode::CustomConfigMenu => {
            if ctrl || alt {
                return None;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => Some(Action::Cancel),
                KeyCode::Char('1' | 'x' | 'X') => Some(Action::NewCustomXray),
                KeyCode::Char('2' | 's' | 'S') => Some(Action::NewCustomSingBox),
                KeyCode::Char('v' | 'p' | 'V' | 'P') => Some(Action::PasteClipboard),
                _ => None,
            }
        }
        Mode::AddProxy => match key.code {
            KeyCode::Esc if !ctrl && !alt => Some(Action::Cancel),
            KeyCode::Enter if !ctrl && !alt => Some(Action::Submit),
            KeyCode::Tab | KeyCode::Down if !ctrl && !alt => Some(Action::NextField),
            KeyCode::BackTab | KeyCode::Up if !ctrl && !alt => Some(Action::PrevField),
            KeyCode::Left | KeyCode::Right if !ctrl && !alt => Some(Action::CycleProxyScheme),
            KeyCode::Backspace if !ctrl && !alt => Some(Action::Backspace),
            KeyCode::Char('u') if ctrl && !alt => Some(Action::ClearInput),
            KeyCode::Char('w') if ctrl && !alt => Some(Action::DeleteWord),
            KeyCode::Char(c) if !ctrl && !alt => Some(Action::InputChar(c)),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn press_shift(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::SHIFT)
    }

    fn press_ctrl(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::CONTROL)
    }

    fn press_alt(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::ALT)
    }

    #[test]
    fn test_release_and_repeat_events_ignored() {
        let mut key = KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE);
        key.kind = KeyEventKind::Release;
        assert_eq!(map_key(&Mode::Normal, key), None);

        key.kind = KeyEventKind::Repeat;
        assert_eq!(map_key(&Mode::Normal, key), None);
    }

    #[test]
    fn test_ctrl_c_force_quit_in_every_mode() {
        let modes = [
            Mode::Normal,
            Mode::Search("test".into()),
            Mode::Confirm(ConfirmKind::DeleteNode),
            Mode::Confirm(ConfirmKind::DeleteSub),
            Mode::Confirm(ConfirmKind::DeleteRule),
            Mode::Confirm(ConfirmKind::QuitWhileConnected),
            Mode::Help,
            Mode::Add("payload".into()),
            Mode::Edit("alias".into()),
            Mode::Qr,
            Mode::Subs,
            Mode::Recon,
            Mode::Speed,
            Mode::Rules,
            Mode::CommandPalette("mode".into()),
            Mode::RuleAdd(String::new()),
            Mode::RuleExplain(String::new()),
            Mode::Leaks,
            Mode::Analytics,
            Mode::ModeSelect,
        ];
        for mode in &modes {
            assert_eq!(
                map_key(mode, press_ctrl(KeyCode::Char('c'))),
                Some(Action::ForceQuit),
                "Failed ForceQuit check in mode {mode:?}"
            );
        }
    }

    #[test]
    fn test_ctrl_and_alt_rejected_in_normal_and_input_modes() {
        assert_eq!(map_key(&Mode::Normal, press_ctrl(KeyCode::Char('d'))), None);
        assert_eq!(map_key(&Mode::Normal, press_ctrl(KeyCode::Char('j'))), None);
        assert_eq!(map_key(&Mode::Normal, press_alt(KeyCode::Char('q'))), None);
        assert_eq!(
            map_key(&Mode::Search("abc".into()), press_alt(KeyCode::Char('x'))),
            None
        );
        assert_eq!(
            map_key(&Mode::Add("abc".into()), press_alt(KeyCode::Char('u'))),
            None
        );
    }

    #[test]
    fn test_normal_mode_navigation_and_nodes() {
        let m = Mode::Normal;
        assert_eq!(
            map_key(&m, press(KeyCode::Char('j'))),
            Some(Action::NextNode)
        );
        assert_eq!(map_key(&m, press(KeyCode::Down)), Some(Action::NextNode));
        assert_eq!(
            map_key(&m, press(KeyCode::Char('k'))),
            Some(Action::PrevNode)
        );
        assert_eq!(map_key(&m, press(KeyCode::Up)), Some(Action::PrevNode));
        assert_eq!(
            map_key(&m, press(KeyCode::Char('K'))),
            Some(Action::ToggleShield)
        );
        assert_eq!(
            map_key(&m, press_shift(KeyCode::Char('k'))),
            Some(Action::ToggleShield)
        );
        assert_eq!(
            map_key(&m, press(KeyCode::Char('g'))),
            Some(Action::FirstNode)
        );
        assert_eq!(
            map_key(&m, press(KeyCode::Char('G'))),
            Some(Action::LastNode)
        );
        assert_eq!(
            map_key(&m, press(KeyCode::Tab)),
            Some(Action::FocusNextPanel)
        );
        assert_eq!(map_key(&m, press(KeyCode::F(2))), Some(Action::ToggleMode));
        // 'c' (former OpenVPN auth) is removed
        assert_eq!(map_key(&m, press(KeyCode::Char('c'))), None);
        assert_eq!(
            map_key(&m, press(KeyCode::Char('v'))),
            Some(Action::PasteClipboard)
        );
    }

    #[test]
    fn test_text_input_editing_keys() {
        for m in [
            Mode::Search("vless".into()),
            Mode::Add("a".into()),
            Mode::Edit("b".into()),
            Mode::CommandPalette("c".into()),
            Mode::RuleAdd("d".into()),
            Mode::RuleExplain("e".into()),
        ] {
            assert_eq!(
                map_key(&m, press(KeyCode::Char('x'))),
                Some(Action::InputChar('x'))
            );
            assert_eq!(
                map_key(&m, press(KeyCode::Backspace)),
                Some(Action::Backspace)
            );
            assert_eq!(map_key(&m, press(KeyCode::Enter)), Some(Action::Submit));
            assert_eq!(map_key(&m, press(KeyCode::Esc)), Some(Action::Cancel));
            assert_eq!(
                map_key(&m, press_ctrl(KeyCode::Char('u'))),
                Some(Action::ClearInput)
            );
            assert_eq!(
                map_key(&m, press_ctrl(KeyCode::Char('w'))),
                Some(Action::DeleteWord)
            );
        }
    }

    #[test]
    fn test_confirm_modes() {
        for kind in [
            ConfirmKind::DeleteNode,
            ConfirmKind::DeleteSub,
            ConfirmKind::DeleteRule,
        ] {
            let m = Mode::Confirm(kind);
            assert_eq!(
                map_key(&m, press(KeyCode::Char('y'))),
                Some(Action::ConfirmYes)
            );
            assert_eq!(
                map_key(&m, press(KeyCode::Char('n'))),
                Some(Action::ConfirmNo)
            );
            assert_eq!(map_key(&m, press(KeyCode::Esc)), Some(Action::ConfirmNo));
            assert_eq!(map_key(&m, press(KeyCode::Char('b'))), None);
        }

        let m = Mode::Confirm(ConfirmKind::QuitWhileConnected);
        assert_eq!(
            map_key(&m, press(KeyCode::Char('b'))),
            Some(Action::ConfirmBackground)
        );
    }

    #[test]
    fn test_parse_key_spec_multi_modifiers_and_fn_keys() {
        assert_eq!(
            parse_key_spec("j"),
            Some((KeyCode::Char('j'), KeyModifiers::NONE))
        );
        assert_eq!(
            parse_key_spec("K"),
            Some((KeyCode::Char('K'), KeyModifiers::SHIFT))
        );
        assert_eq!(
            parse_key_spec("down"),
            Some((KeyCode::Down, KeyModifiers::NONE))
        );
        assert_eq!(
            parse_key_spec("ctrl+c"),
            Some((KeyCode::Char('c'), KeyModifiers::CONTROL))
        );
        assert_eq!(
            parse_key_spec("shift+k"),
            Some((KeyCode::Char('k'), KeyModifiers::SHIFT))
        );
        assert_eq!(
            parse_key_spec("ctrl+shift+k"),
            Some((
                KeyCode::Char('k'),
                KeyModifiers::CONTROL | KeyModifiers::SHIFT
            ))
        );
        assert_eq!(
            parse_key_spec("f2"),
            Some((KeyCode::F(2), KeyModifiers::NONE))
        );
        assert_eq!(
            parse_key_spec("alt+f12"),
            Some((KeyCode::F(12), KeyModifiers::ALT))
        );
        assert_eq!(parse_key_spec("f13"), None);
    }

    #[test]
    fn test_lookup_override_does_not_bypass_ctrl_modifier() {
        let mut map = HashMap::new();
        map.insert((KeyCode::Char('j'), KeyModifiers::NONE), Action::Quit);
        assert_eq!(
            lookup_override(&map, press(KeyCode::Char('j'))),
            Some(Action::Quit)
        );
        assert_eq!(lookup_override(&map, press_ctrl(KeyCode::Char('j'))), None);
        assert_eq!(lookup_override(&map, press_alt(KeyCode::Char('j'))), None);
    }
}
