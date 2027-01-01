use ratatui::{
    prelude::*,
    symbols::Marker,
    widgets::{
        Block, BorderType,
        canvas::{Canvas, Line as CanvasLine},
    },
};
use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use vortex_core::model::Kind;

// Refined modern obsidian dark fallback (used when no Omarchy theme is active)
pub const FALLBACK_BG: Color = Color::Rgb(0x0d, 0x11, 0x17);
pub const FALLBACK_SURFACE: Color = Color::Rgb(0x16, 0x1b, 0x22);
pub const FALLBACK_SURFACE_DARK: Color = Color::Rgb(0x08, 0x0b, 0x10);
pub const FALLBACK_SELECTION: Color = Color::Rgb(0x21, 0x28, 0x33);
pub const FALLBACK_BORDER: Color = Color::Rgb(0x2d, 0x35, 0x42);
pub const FALLBACK_FG: Color = Color::Rgb(0xc9, 0xd1, 0xd9);
pub const FALLBACK_FG_BRIGHT: Color = Color::Rgb(0xf0, 0xf6, 0xfc);
pub const FALLBACK_FG_DIM: Color = Color::Rgb(0x8b, 0x94, 0x9e);
pub const FALLBACK_DIM: Color = Color::Rgb(0x5a, 0x64, 0x72);
pub const FALLBACK_ACCENT: Color = Color::Rgb(0x79, 0xc0, 0xff);
pub const FALLBACK_CYAN: Color = Color::Rgb(0x56, 0xd4, 0xdd);
pub const FALLBACK_BLUE: Color = Color::Rgb(0x58, 0xa6, 0xff);
pub const FALLBACK_PURPLE: Color = Color::Rgb(0xbc, 0x8c, 0xff);
pub const FALLBACK_GREEN: Color = Color::Rgb(0x56, 0xd3, 0x64);
pub const FALLBACK_YELLOW: Color = Color::Rgb(0xe3, 0xb3, 0x41);
pub const FALLBACK_ORANGE: Color = Color::Rgb(0xf0, 0x88, 0x3e);
pub const FALLBACK_RED: Color = Color::Rgb(0xf8, 0x51, 0x49);

#[derive(Clone, Copy, Debug)]
pub struct ThemePalette {
    pub bg: Color,
    pub surface: Color,
    pub surface_dark: Color,
    pub selection: Color,
    pub border: Color,
    pub border_active: Color,
    pub fg: Color,
    pub fg_bright: Color,
    pub fg_dim: Color,
    pub dim: Color,
    pub accent: Color,
    pub accent_fg: Color,
    pub cyan: Color,
    pub blue: Color,
    pub purple: Color,
    pub green: Color,
    pub yellow: Color,
    pub orange: Color,
    pub red: Color,
    pub light: bool,
}

impl Default for ThemePalette {
    fn default() -> Self {
        Self {
            bg: FALLBACK_BG,
            surface: FALLBACK_SURFACE,
            surface_dark: FALLBACK_SURFACE_DARK,
            selection: FALLBACK_SELECTION,
            border: FALLBACK_BORDER,
            border_active: FALLBACK_ACCENT,
            fg: FALLBACK_FG,
            fg_bright: FALLBACK_FG_BRIGHT,
            fg_dim: FALLBACK_FG_DIM,
            dim: FALLBACK_DIM,
            accent: FALLBACK_ACCENT,
            accent_fg: FALLBACK_SURFACE_DARK,
            cyan: FALLBACK_CYAN,
            blue: FALLBACK_BLUE,
            purple: FALLBACK_PURPLE,
            green: FALLBACK_GREEN,
            yellow: FALLBACK_YELLOW,
            orange: FALLBACK_ORANGE,
            red: FALLBACK_RED,
            light: false,
        }
    }
}

fn color_luminance(c: Color) -> f64 {
    match c {
        Color::Rgb(r, g, b) => {
            (0.2126 * f64::from(r) + 0.7152 * f64::from(g) + 0.0722 * f64::from(b)) / 255.0
        }
        _ => 0.5,
    }
}

fn contrast_on(bg: Color, dark_fg: Color, light_fg: Color) -> Color {
    if color_luminance(bg) > 0.48 {
        dark_fg
    } else {
        light_fg
    }
}

pub(crate) fn parse_hex_color(s: &str) -> Option<Color> {
    let stripped = s.split('#').nth(1).unwrap_or(s).trim();
    // Accept "#rrggbb" or "rrggbb" while safely ignoring trailing comments or quotes
    let token = stripped
        .trim_matches('"')
        .trim_matches('\'')
        .split_whitespace()
        .next()
        .unwrap_or("");
    let hex = token.trim_start_matches('#');
    if hex.len() != 6 || !hex.is_ascii() {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some(Color::Rgb(r, g, b))
}

fn omarchy_theme_candidates() -> [PathBuf; 2] {
    let home = vortex_core::crypto::user_home_dir();
    [
        home.join(".local/state/omarchy/current/theme/colors.toml"),
        home.join(".config/omarchy/current/theme/colors.toml"),
    ]
}

fn parse_colors_from_toml(raw: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    if let Ok(toml::Value::Table(tbl)) = toml::from_str::<toml::Value>(raw) {
        for (k, v) in tbl {
            if let Some(s) = v.as_str() {
                map.insert(k, s.to_string());
            }
        }
        return map;
    }
    // Fallback line parser for bare hex values or inline comments
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            map.insert(key, val);
        }
    }
    map
}

fn load_theme_by_name(name: &str) -> (ThemePalette, &'static str) {
    match name.trim().to_ascii_lowercase().as_str() {
        "midnight" => (ThemePalette::default(), "midnight"),
        "tokyo-night" | "tokyonight" | "tokyo" => (
            ThemePalette {
                bg: Color::Rgb(0x1a, 0x1b, 0x26),
                surface: Color::Rgb(0x24, 0x28, 0x3b),
                surface_dark: Color::Rgb(0x16, 0x16, 0x1e),
                selection: Color::Rgb(0x2f, 0x35, 0x49),
                border: Color::Rgb(0x3b, 0x42, 0x61),
                border_active: Color::Rgb(0x7a, 0xa2, 0xf7),
                fg: Color::Rgb(0xc0, 0xca, 0xf5),
                fg_bright: Color::Rgb(0xe0, 0xe8, 0xff),
                fg_dim: Color::Rgb(0x78, 0x7c, 0x99),
                dim: Color::Rgb(0x56, 0x5f, 0x89),
                accent: Color::Rgb(0x7a, 0xa2, 0xf7),
                accent_fg: Color::Rgb(0x15, 0x16, 0x1e),
                cyan: Color::Rgb(0x7d, 0xcf, 0xff),
                blue: Color::Rgb(0x7a, 0xa2, 0xf7),
                purple: Color::Rgb(0xbb, 0x9a, 0xf7),
                green: Color::Rgb(0x9e, 0xce, 0x6a),
                yellow: Color::Rgb(0xe0, 0xaf, 0x68),
                orange: Color::Rgb(0xff, 0x9e, 0x64),
                red: Color::Rgb(0xf7, 0x76, 0x8e),
                light: false,
            },
            "tokyo-night",
        ),
        "catppuccin" | "mocha" => (
            ThemePalette {
                bg: Color::Rgb(0x1e, 0x1e, 0x2e),
                surface: Color::Rgb(0x29, 0x2c, 0x3c),
                surface_dark: Color::Rgb(0x18, 0x18, 0x25),
                selection: Color::Rgb(0x31, 0x32, 0x44),
                border: Color::Rgb(0x45, 0x47, 0x5a),
                border_active: Color::Rgb(0xcb, 0xa6, 0xf7),
                fg: Color::Rgb(0xcd, 0xd6, 0xf4),
                fg_bright: Color::Rgb(0xf5, 0xf7, 0xff),
                fg_dim: Color::Rgb(0x93, 0x99, 0xb2),
                dim: Color::Rgb(0x6c, 0x70, 0x86),
                accent: Color::Rgb(0xcb, 0xa6, 0xf7),
                accent_fg: Color::Rgb(0x11, 0x11, 0x1b),
                cyan: Color::Rgb(0x89, 0xdc, 0xeb),
                blue: Color::Rgb(0x89, 0xb4, 0xfa),
                purple: Color::Rgb(0xcb, 0xa6, 0xf7),
                green: Color::Rgb(0xa6, 0xe3, 0xa1),
                yellow: Color::Rgb(0xf9, 0xe2, 0xaf),
                orange: Color::Rgb(0xfa, 0xb3, 0x87),
                red: Color::Rgb(0xf3, 0x8b, 0xa8),
                light: false,
            },
            "catppuccin",
        ),
        "terminal-ansi" | "ansi" | "terminal" => (
            ThemePalette {
                bg: Color::Reset,
                surface: Color::Reset,
                surface_dark: Color::Reset,
                selection: Color::DarkGray,
                border: Color::DarkGray,
                border_active: Color::Cyan,
                fg: Color::Gray,
                fg_bright: Color::White,
                fg_dim: Color::DarkGray,
                dim: Color::DarkGray,
                accent: Color::Cyan,
                accent_fg: Color::Black,
                cyan: Color::Cyan,
                blue: Color::Blue,
                purple: Color::Magenta,
                green: Color::Green,
                yellow: Color::Yellow,
                orange: Color::LightRed,
                red: Color::Red,
                light: false,
            },
            "terminal-ansi",
        ),
        _ => (load_auto_palette(), "auto"),
    }
}

pub const THEME_PRESETS: &[&str] = &[
    "auto",
    "midnight",
    "tokyo-night",
    "catppuccin",
    "terminal-ansi",
];

fn parse_pywal_colors(raw: &str) -> Option<std::collections::HashMap<String, String>> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let mut map = std::collections::HashMap::new();
    if let Some(sp) = val["special"].as_object() {
        for (k, v) in sp {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_string());
            }
        }
    }
    if let Some(cols) = val["colors"].as_object() {
        let mappings = [
            ("color1", "red"),
            ("color2", "green"),
            ("color3", "yellow"),
            ("color4", "blue"),
            ("color5", "magenta"),
            ("color6", "cyan"),
            ("color8", "muted"),
            ("color12", "accent"),
            ("color15", "bright_foreground"),
        ];
        for (src, dst) in mappings {
            if let Some(s) = cols.get(src).and_then(|v| v.as_str()) {
                map.insert(dst.to_string(), s.to_string());
            }
        }
    }
    Some(map)
}

fn load_auto_palette() -> ThemePalette {
    let mut pal = ThemePalette::default();
    if std::env::var("VORTEX_THEME").as_deref() == Ok("static") {
        return pal;
    }
    let home = vortex_core::crypto::user_home_dir();
    let toml_candidates = [
        home.join(".config/vortex/theme.toml"),
        omarchy_theme_candidates()[0].clone(),
        omarchy_theme_candidates()[1].clone(),
    ];
    let map = if let Some(raw) = toml_candidates
        .into_iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
    {
        parse_colors_from_toml(&raw)
    } else if let Some(wal_raw) = std::fs::read_to_string(home.join(".cache/wal/colors.json")).ok()
        && let Some(wal_map) = parse_pywal_colors(&wal_raw)
    {
        wal_map
    } else {
        return pal;
    };
    let get = |key: &str| map.get(key).and_then(|v| parse_hex_color(v));

    if let Some(c) = get("background") {
        pal.bg = c;
    }
    if let Some(c) = get("lighter_background").or_else(|| get("selection")) {
        pal.surface = c;
    }
    if let Some(c) = get("darker_background")
        .or_else(|| get("dark_background"))
        .or_else(|| get("background"))
    {
        pal.surface_dark = c;
    }
    if let Some(c) = get("selection") {
        pal.selection = c;
    }
    if let Some(c) = get("hyprland_inactive_border")
        .or_else(|| get("selection"))
        .or_else(|| get("muted"))
    {
        pal.border = c;
    }
    if let Some(c) = get("foreground") {
        pal.fg = c;
    }
    if let Some(c) = get("bright_foreground").or_else(|| get("foreground")) {
        pal.fg_bright = c;
    }
    if let Some(c) = get("dark_foreground")
        .or_else(|| get("light_foreground"))
        .or_else(|| get("muted"))
    {
        pal.fg_dim = c;
    }
    if let Some(c) = get("muted").or_else(|| get("dark_foreground")) {
        pal.dim = c;
    }
    if let Some(c) = get("accent").or_else(|| get("cyan")) {
        pal.accent = c;
        pal.border_active = c;
    }
    if let Some(c) = get("bright_cyan").or_else(|| get("cyan")) {
        pal.cyan = c;
    }
    if let Some(c) = get("bright_blue").or_else(|| get("blue")) {
        pal.blue = c;
    }
    if let Some(c) = get("bright_magenta")
        .or_else(|| get("magenta"))
        .or_else(|| get("purple"))
    {
        pal.purple = c;
    }
    if let Some(c) = get("bright_green").or_else(|| get("green")) {
        pal.green = c;
    }
    if let Some(c) = get("bright_yellow").or_else(|| get("yellow")) {
        pal.yellow = c;
    }
    if let Some(c) = get("bright_orange")
        .or_else(|| get("orange"))
        .or_else(|| get("yellow"))
    {
        pal.orange = c;
    }
    if let Some(c) = get("bright_red").or_else(|| get("red")) {
        pal.red = c;
    }

    pal.light = map.get("mode").map_or_else(
        || color_luminance(pal.bg) > 0.5,
        |m| m.eq_ignore_ascii_case("light"),
    );
    pal.accent_fg = contrast_on(
        pal.accent,
        Color::Rgb(0x0b, 0x0d, 0x10),
        Color::Rgb(0xf7, 0xf9, 0xfc),
    );
    pal
}

fn palette_lock() -> &'static RwLock<(ThemePalette, &'static str)> {
    static PALETTE: OnceLock<RwLock<(ThemePalette, &'static str)>> = OnceLock::new();
    PALETTE.get_or_init(|| {
        let initial_name = std::env::var("VORTEX_THEME").unwrap_or_else(|_| "auto".to_string());
        RwLock::new(load_theme_by_name(&initial_name))
    })
}

pub fn pal() -> ThemePalette {
    palette_lock().read().map(|g| g.0).unwrap_or_default()
}

pub fn current_theme_name() -> &'static str {
    palette_lock().read().map_or("auto", |g| g.1)
}

pub fn set_theme_preset(name: &str) -> &'static str {
    let (next, resolved) = load_theme_by_name(name);
    if let Ok(mut g) = palette_lock().write() {
        *g = (next, resolved);
    }
    resolved
}

pub fn cycle_theme_preset() -> &'static str {
    let cur = current_theme_name();
    let idx = THEME_PRESETS.iter().position(|&t| t == cur).unwrap_or(0);
    let next = THEME_PRESETS[(idx + 1) % THEME_PRESETS.len()];
    set_theme_preset(next)
}

pub fn reload_palette() {
    let cur = current_theme_name();
    let (next, resolved) = load_theme_by_name(cur);
    if let Ok(mut g) = palette_lock().write() {
        *g = (next, resolved);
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

pub fn fmt_rate(bps: u64) -> String {
    format!("{}/s", fmt_bytes(bps))
}

pub fn fmt_dur(s: u64) -> String {
    format!("{:02}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
}

pub fn kind_color(k: Kind) -> Color {
    let p = pal();
    match k {
        Kind::Vless => p.cyan,
        Kind::Vmess => p.green,
        Kind::Trojan => p.blue,
        Kind::Hy2 => p.purple,
        Kind::Tuic => p.orange,
        Kind::Ss => p.yellow,
        Kind::AnyTls => p.accent,
        Kind::Socks => p.blue,
        Kind::Http => p.orange,
        Kind::Xray => p.green,
    }
}

pub fn kind_badge(k: Kind) -> &'static str {
    match k {
        Kind::Vless => "VLESS",
        Kind::Vmess => "VMESS",
        Kind::Trojan => "TROJN",
        Kind::Ss => "SS   ",
        Kind::Hy2 => "HY2  ",
        Kind::Tuic => "TUIC ",
        Kind::AnyTls => "ANYTL",
        Kind::Socks => "SOCKS",
        Kind::Http => "HTTP ",
        Kind::Xray => "XRAY ",
    }
}

pub fn ms_color(ms: u32) -> Color {
    let p = pal();
    if ms < 80 {
        p.green
    } else if ms < 160 {
        p.cyan
    } else if ms < 280 {
        p.yellow
    } else if ms < 450 {
        p.orange
    } else {
        p.red
    }
}

pub const SPACES: &str = "                                                                                                                        ";

pub fn spaces(n: usize) -> &'static str {
    &SPACES[..n.min(SPACES.len())]
}

pub fn display_width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

/// Truncate a string to fit within `max_width` terminal display columns (Unicode-width aware).
pub fn trunc(s: &str, max_width: usize) -> Cow<'_, str> {
    if UnicodeWidthStr::width(s) <= max_width {
        return Cow::Borrowed(s);
    }
    if max_width == 0 {
        return Cow::Borrowed("");
    }
    if max_width == 1 {
        return Cow::Borrowed("…");
    }
    let limit = max_width - 1;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + w > limit {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    Cow::Owned(out)
}

/// Truncate and right-pad `s` to exact terminal display column width.
pub fn pad_right(s: &str, width: usize) -> String {
    let t = trunc(s, width);
    let pad = width.saturating_sub(display_width(&t));
    if pad == 0 {
        t.into_owned()
    } else {
        let mut out = String::with_capacity(t.len() + pad);
        out.push_str(&t);
        out.push_str(spaces(pad));
        out
    }
}

/// Horizontal hairline rule scaled to inner width.
pub fn hrule(width: usize) -> String {
    let n = width.saturating_sub(2).max(1);
    format!(" {}", "─".repeat(n))
}

/// Sleek rounded panel with clean title and optional right-aligned metadata.
pub fn panel(title: &str, right_meta: &str, active: bool) -> Block<'static> {
    let p = pal();
    let border_col = if active { p.border_active } else { p.border };
    let title_col = if active { p.accent } else { p.fg_bright };
    let mut blk = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(border_col))
        .title_top(Line::from(vec![
            Span::styled(" ", Style::new()),
            Span::styled(title.to_string(), Style::new().fg(title_col).bold()),
            Span::styled(" ", Style::new()),
        ]));
    if !right_meta.is_empty() {
        blk = blk.title_top(
            Line::from(vec![
                Span::styled(" ", Style::new()),
                Span::styled(right_meta.to_string(), Style::new().fg(p.fg_dim)),
                Span::styled(" ", Style::new()),
            ])
            .right_aligned(),
        );
    }
    blk
}

/// Elevated modal frame with crisp accent border and solid surface background.
pub fn modal_block(title: &str, accent_col: Color) -> Block<'static> {
    let p = pal();
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(accent_col))
        .style(Style::new().bg(p.bg))
        .title_top(Line::from(vec![
            Span::styled(" ", Style::new()),
            Span::styled(title.to_string(), Style::new().fg(accent_col).bold()),
            Span::styled(" ", Style::new()),
        ]))
}

/// Compact key-value telemetry row.
pub fn kv_row<'a>(
    label: &str,
    val: impl Into<Cow<'a, str>>,
    col: Color,
    label_w: usize,
) -> Line<'a> {
    let p = pal();
    Line::from(vec![
        Span::styled(format!(" {label:<label_w$} "), Style::new().fg(p.fg_dim)),
        Span::styled(val.into(), Style::new().fg(col).bold()),
    ])
}

/// Smooth proportional meter bar for quotas, TCP/UDP split, and speed gauges.
pub fn meter_bar(
    ratio: f64,
    width: usize,
    fill_col: Color,
    empty_col: Color,
) -> Vec<Span<'static>> {
    let clamped = ratio.clamp(0.0, 1.0);
    let filled = ((clamped * width as f64).round() as usize).min(width);
    let empty = width.saturating_sub(filled);
    vec![
        Span::styled("━".repeat(filled), Style::new().fg(fill_col)),
        Span::styled("─".repeat(empty), Style::new().fg(empty_col)),
    ]
}

/// High-resolution `btop`-style dual-series Braille canvas chart for Download (RX) and Upload (TX).
pub fn draw_traffic_braille(
    f: &mut Frame,
    area: Rect,
    rx: &[u64],
    tx: &[u64],
    rx_col: Color,
    tx_col: Color,
) {
    if area.width < 12 || area.height < 2 {
        return;
    }
    let p = pal();
    let max_pts = (area.width as usize).saturating_mul(2).clamp(24, HIST);
    let rx_slice = &rx[rx.len().saturating_sub(max_pts)..];
    let tx_slice = &tx[tx.len().saturating_sub(max_pts)..];
    let peak = rx_slice
        .iter()
        .chain(tx_slice.iter())
        .copied()
        .max()
        .unwrap_or(0)
        .max(1024);
    let y_max = (peak as f64) * 1.15;
    let x_len = rx_slice.len().max(tx_slice.len()).max(2) as f64;
    let scale_lbl = format!("max {}", fmt_rate(peak));

    let canvas = Canvas::default()
        .marker(Marker::Braille)
        .x_bounds([0.0, (x_len - 1.0).max(1.0)])
        .y_bounds([0.0, y_max])
        .paint(|ctx| {
            // Subtle mid-level horizontal guide
            let mid = y_max * 0.5;
            ctx.draw(&CanvasLine {
                x1: 0.0,
                y1: mid,
                x2: (x_len - 1.0).max(1.0),
                y2: mid,
                color: p.border,
            });
            // RX series (with subtle vertical drop ticks for btop area feel)
            for (i, &val) in rx_slice.iter().enumerate() {
                let x = i as f64;
                let y = val as f64;
                if y > 0.0 {
                    ctx.draw(&CanvasLine {
                        x1: x,
                        y1: 0.0,
                        x2: x,
                        y2: y,
                        color: rx_col,
                    });
                }
                if i > 0 {
                    ctx.draw(&CanvasLine {
                        x1: (i - 1) as f64,
                        y1: rx_slice[i - 1] as f64,
                        x2: x,
                        y2: y,
                        color: rx_col,
                    });
                }
            }
            // TX series (crisp overlay polyline)
            for i in 1..tx_slice.len() {
                ctx.draw(&CanvasLine {
                    x1: (i - 1) as f64,
                    y1: tx_slice[i - 1] as f64,
                    x2: i as f64,
                    y2: tx_slice[i] as f64,
                    color: tx_col,
                });
            }
        });

    f.render_widget(canvas, area);

    // Overlay compact scale label at top-right of canvas
    let lbl_w = (display_width(&scale_lbl) + 2) as u16;
    if area.width > lbl_w + 4 {
        let lbl_rect = Rect {
            x: area.x + area.width - lbl_w,
            y: area.y,
            width: lbl_w,
            height: 1,
        };
        f.render_widget(
            ratatui::widgets::Paragraph::new(Span::styled(
                format!(" {scale_lbl} "),
                Style::new().fg(p.fg_dim).bg(p.bg),
            )),
            lbl_rect,
        );
    }
}

/// High-resolution Braille latency/jitter chart.
pub fn draw_rtt_braille(f: &mut Frame, area: Rect, rtt_hist: &[u64], col: Color) {
    if area.width < 12 || area.height < 2 {
        return;
    }
    let p = pal();
    let max_pts = (area.width as usize).saturating_mul(2).clamp(24, HIST);
    let slice = &rtt_hist[rtt_hist.len().saturating_sub(max_pts)..];
    let peak = slice.iter().copied().max().unwrap_or(50).max(50);
    let y_max = (peak as f64) * 1.2;
    let x_len = slice.len().max(2) as f64;

    let canvas = Canvas::default()
        .marker(Marker::Braille)
        .x_bounds([0.0, (x_len - 1.0).max(1.0)])
        .y_bounds([0.0, y_max])
        .paint(|ctx| {
            ctx.draw(&CanvasLine {
                x1: 0.0,
                y1: y_max * 0.5,
                x2: (x_len - 1.0).max(1.0),
                y2: y_max * 0.5,
                color: p.border,
            });
            for i in 1..slice.len() {
                ctx.draw(&CanvasLine {
                    x1: (i - 1) as f64,
                    y1: slice[i - 1] as f64,
                    x2: i as f64,
                    y2: slice[i] as f64,
                    color: col,
                });
            }
        });
    f.render_widget(canvas, area);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_hex_color_utf8_safe() {
        assert_eq!(
            parse_hex_color("#00f0ff"),
            Some(Color::Rgb(0x00, 0xf0, 0xff))
        );
        assert_eq!(
            parse_hex_color("123456"),
            Some(Color::Rgb(0x12, 0x34, 0x56))
        );
        assert_eq!(
            parse_hex_color("#d8d3bf"),
            Some(Color::Rgb(0xd8, 0xd3, 0xbf))
        );
        // 3 two-byte Persian chars = 6 UTF-8 bytes; must return None without panicking
        assert_eq!(parse_hex_color("#ففف"), None);
        assert_eq!(parse_hex_color("🔥🔥"), None);
        assert_eq!(parse_hex_color("#zzzzzz"), None);
    }

    #[test]
    fn test_contrast_on_light_and_dark_accents() {
        let sand = Color::Rgb(0xd8, 0xd3, 0xbf);
        let dark = Color::Rgb(0x0b, 0x0d, 0x10);
        let light = Color::Rgb(0xf7, 0xf9, 0xfc);
        assert_eq!(contrast_on(sand, dark, light), dark);
        assert_eq!(
            contrast_on(Color::Rgb(0x18, 0x20, 0x30), dark, light),
            light
        );
    }

    #[test]
    fn test_trunc_and_pad_right_unicode_width() {
        assert_eq!(trunc("Frankfurt", 20), "Frankfurt");
        assert_eq!(trunc("Frankfurt", 5), "Fran…");
        assert_eq!(trunc("東京ノード", 5), "東京…");
        assert!(display_width(&trunc("🇺🇸 Germany Fast Node", 10)) <= 10);
        assert_eq!(trunc("abc", 0), "");
        assert_eq!(trunc("abc", 1), "…");

        let padded = pad_right("東京", 8);
        assert_eq!(display_width(&padded), 8);
    }

    #[test]
    fn test_builtin_theme_presets() {
        for name in THEME_PRESETS {
            let resolved = set_theme_preset(name);
            assert_eq!(resolved, *name);
            assert_eq!(current_theme_name(), *name);
        }
        assert_eq!(set_theme_preset("tokyo-night"), "tokyo-night");
        assert_eq!(pal().accent, Color::Rgb(0x7a, 0xa2, 0xf7));
        assert_eq!(set_theme_preset("terminal-ansi"), "terminal-ansi");
        assert_eq!(pal().bg, Color::Reset);
        assert_eq!(set_theme_preset("auto"), "auto");
    }
}
