use ratatui::{
    prelude::*,
    widgets::{Block, BorderType},
};
use std::borrow::Cow;
use std::sync::{OnceLock, RwLock};
use vortex_core::store::Kind;

pub const BLACK: Color = Color::Rgb(0x00, 0x0a, 0x0d);
pub const BG_DARK: Color = Color::Rgb(0x06, 0x17, 0x1c);
pub const FG: Color = Color::Rgb(0xd2, 0xf7, 0xee); // Phosphor Ice-White
pub const FG_DIM: Color = Color::Rgb(0x60, 0x8a, 0x8e); // Tactical Cyan-Gray
pub const DIM: Color = Color::Rgb(0x2a, 0x46, 0x4c); // Dark Matrix Dim
pub const CYAN: Color = Color::Rgb(0x00, 0xf0, 0xff); // Electric Cyan
pub const PURPLE: Color = Color::Rgb(0xbd, 0x42, 0xff); // Plasma Violet
pub const BLUE: Color = Color::Rgb(0x2d, 0x9c, 0xff); // Cobalt Blue
pub const GREEN: Color = Color::Rgb(0x00, 0xff, 0x66); // Neon Lime Phosphor
pub const YELLOW: Color = Color::Rgb(0xff, 0xb8, 0x00); // Amber Warning
pub const RED: Color = Color::Rgb(0xff, 0x22, 0x55); // Breach Red
pub const BORDER: Color = Color::Rgb(0x16, 0x3d, 0x44); // Deep Cyber Teal Border
pub const BORDER_ACTIVE: Color = Color::Rgb(0x00, 0xf0, 0xff); // Active Cyan Frame
pub const SEL_BG: Color = Color::Rgb(0x0a, 0x26, 0x2c); // Tactical Selection Glow
pub const SEL_FG: Color = Color::Rgb(0x00, 0xff, 0xcc); // Highlight Active

#[derive(Clone, Copy, Debug)]
pub struct ThemePalette {
    pub black: Color,
    pub bg_dark: Color,
    pub fg: Color,
    pub fg_dim: Color,
    pub dim: Color,
    pub cyan: Color,
    pub purple: Color,
    pub blue: Color,
    pub green: Color,
    pub yellow: Color,
    pub red: Color,
    pub border: Color,
    pub border_active: Color,
    pub sel_bg: Color,
    pub sel_fg: Color,
}

impl Default for ThemePalette {
    fn default() -> Self {
        Self {
            black: BLACK,
            bg_dark: BG_DARK,
            fg: FG,
            fg_dim: FG_DIM,
            dim: DIM,
            cyan: CYAN,
            purple: PURPLE,
            blue: BLUE,
            green: GREEN,
            yellow: YELLOW,
            red: RED,
            border: BORDER,
            border_active: BORDER_ACTIVE,
            sel_bg: SEL_BG,
            sel_fg: SEL_FG,
        }
    }
}

fn parse_hex_color(s: &str) -> Option<Color> {
    let hex = s.trim().trim_start_matches('#');
    if hex.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some(Color::Rgb(r, g, b))
}

fn load_omarchy_palette() -> ThemePalette {
    let mut pal = ThemePalette::default();
    if std::env::var("VORTEX_THEME").as_deref() == Ok("static") {
        return pal;
    }
    let colors_path =
        vortex_core::crypto::user_home_dir().join(".config/omarchy/current/theme/colors.toml");
    let Ok(raw) = std::fs::read_to_string(colors_path) else {
        return pal;
    };
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return pal;
    };
    let get = |key: &str| {
        val.get(key)
            .and_then(|v| v.as_str())
            .and_then(parse_hex_color)
    };

    if let Some(c) = get("dark_background").or_else(|| get("background")) {
        pal.black = c;
    }
    if let Some(c) = get("background") {
        pal.bg_dark = c;
    }
    if let Some(c) = get("foreground") {
        pal.fg = c;
    }
    if let Some(c) = get("light_foreground").or_else(|| get("muted")) {
        pal.fg_dim = c;
    }
    if let Some(c) = get("selection") {
        pal.sel_bg = c;
    }
    if let Some(c) = get("muted") {
        pal.dim = c;
        pal.border = c;
    }
    if let Some(c) = get("accent").or_else(|| get("cyan")) {
        pal.cyan = c;
        pal.border_active = c;
        pal.sel_fg = c;
    }
    if let Some(c) = get("magenta").or_else(|| get("purple")) {
        pal.purple = c;
    }
    if let Some(c) = get("blue") {
        pal.blue = c;
    }
    if let Some(c) = get("green") {
        pal.green = c;
    }
    if let Some(c) = get("yellow") {
        pal.yellow = c;
    }
    if let Some(c) = get("red") {
        pal.red = c;
    }
    pal
}

fn palette_lock() -> &'static RwLock<ThemePalette> {
    static PALETTE: OnceLock<RwLock<ThemePalette>> = OnceLock::new();
    PALETTE.get_or_init(|| RwLock::new(load_omarchy_palette()))
}

pub fn pal() -> ThemePalette {
    palette_lock().read().map(|g| *g).unwrap_or_default()
}

pub fn reload_palette() {
    let next = load_omarchy_palette();
    if let Ok(mut g) = palette_lock().write() {
        *g = next;
    }
}

pub const SPIN: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
pub const HIST: usize = 240;

pub fn fmt_bytes(b: u64) -> String {
    const U: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < 3 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

pub fn fmt_dur(s: u64) -> String {
    format!("{:02}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
}

pub fn kind_color(k: Kind) -> Color {
    let p = pal();
    match k {
        Kind::Vless => p.cyan,
        Kind::Vmess => Color::Rgb(0x00, 0xdf, 0xa2), // Mint Green
        Kind::Trojan => p.blue,
        Kind::Hy2 => p.purple,
        Kind::Tuic => Color::Rgb(0xd9, 0x46, 0xef), // Fuchsia
        Kind::Ss => Color::Rgb(0x06, 0xb6, 0xd4),   // Electric Teal
        Kind::AnyTls => Color::Rgb(0x38, 0xbd, 0xf8), // Sky Cyan
        Kind::Wg => p.green,
        Kind::Awg => Color::Rgb(0x10, 0xb9, 0x81), // Emerald
        Kind::Ovpn => p.yellow,
        Kind::Xray => p.cyan,
    }
}

pub fn kind_badge(k: Kind) -> &'static str {
    match k {
        Kind::Vless => "VLESS",
        Kind::Vmess => "VMESS",
        Kind::Trojan => "TROJN",
        Kind::Ss => "SS-AE",
        Kind::Hy2 => "HYST2",
        Kind::Tuic => "TUIC ",
        Kind::AnyTls => "ANYTL",
        Kind::Wg => "WG-0 ",
        Kind::Awg => "AMN-W",
        Kind::Ovpn => "OVPN ",
        Kind::Xray => "X-RAY",
    }
}

pub fn ms_color(ms: u32) -> Color {
    let p = pal();
    if ms < 60 {
        p.green
    } else if ms < 120 {
        p.cyan
    } else if ms < 250 {
        p.yellow
    } else {
        p.red
    }
}

pub const SPACES: &str = "                                                                                                                        ";

pub fn spaces(n: usize) -> &'static str {
    &SPACES[..n.min(SPACES.len())]
}

pub fn trunc<'a>(s: &'a str, n: usize) -> Cow<'a, str> {
    if s.chars().count() <= n {
        Cow::Borrowed(s)
    } else {
        let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
        out.push('…');
        Cow::Owned(out)
    }
}

pub fn block(title: &str, active: bool) -> Block<'static> {
    let p = pal();
    let border_color = if active { p.border_active } else { p.border };
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(border_color))
        .title(Line::from(vec![
            Span::styled(" ◈ ", Style::new().fg(border_color)),
            Span::styled(
                title.to_string(),
                Style::new().fg(if active { p.cyan } else { p.fg }).bold(),
            ),
            Span::styled(" ", Style::new().fg(border_color)),
        ]))
}

pub fn kv<'a>(k: &str, v: impl Into<Cow<'a, str>>, c: Color) -> Line<'a> {
    let p = pal();
    Line::from(vec![
        Span::styled(
            format!(" {:<11} ", k.to_ascii_uppercase()),
            Style::new().fg(p.fg_dim).bold(),
        ),
        Span::styled("► ", Style::new().fg(p.border_active)),
        Span::styled(v.into(), Style::new().fg(c).bold()),
    ])
}
