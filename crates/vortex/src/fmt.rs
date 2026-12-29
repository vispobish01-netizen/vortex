use vortex_core::ping;

pub fn fmt_ping(r: ping::Ping) -> String {
    match r {
        ping::Ping::Ms(m) => format!("{m:>5} ms"),
        ping::Ping::Timeout => "  timeout".into(),
    }
}

pub fn trunc_str(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let truncated: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{truncated}…")
    }
}

const COUNTRY_KEYWORDS: &[(&[&str], &str)] = &[
    (&["germany", "frankfurt", "berlin"], "🇩🇪"),
    (
        &[
            "united states",
            "america",
            "ashburn",
            "los angeles",
            "new york",
            "chicago",
            "miami",
            "seattle",
            "dallas",
        ],
        "🇺🇸",
    ),
    (&["netherlands", "amsterdam"], "🇳🇱"),
    (&["france", "paris"], "🇫🇷"),
    (&["united kingdom", "london", "england"], "🇬🇧"),
    (&["turkey", "istanbul"], "🇹🇷"),
    (&["singapore"], "🇸🇬"),
    (&["japan", "tokyo", "osaka"], "🇯🇵"),
    (&["canada", "toronto", "montreal"], "🇨🇦"),
    (&["finland", "helsinki"], "🇫🇮"),
    (&["sweden", "stockholm"], "🇸🇪"),
    (&["switzerland", "zurich"], "🇨🇭"),
    (&["ireland", "dublin"], "🇮🇪"),
    (&["china", "shanghai", "beijing"], "🇨🇳"),
    (&["iran", "tehran"], "🇮🇷"),
    (&["dubai"], "🇦🇪"),
    (&["poland", "warsaw"], "🇵🇱"),
    (&["spain", "madrid"], "🇪🇸"),
    (&["italy", "milan", "rome"], "🇮🇹"),
    (&["russia", "moscow"], "🇷🇺"),
    (&["ukraine", "kyiv"], "🇺🇦"),
    (&["hong kong"], "🇭🇰"),
    (&["taiwan", "taipei"], "🇹🇼"),
    (&["korea", "seoul"], "🇰🇷"),
    (&["india", "mumbai"], "🇮🇳"),
    (&["australia", "sydney"], "🇦🇺"),
    (&["brazil", "sao paulo"], "🇧🇷"),
    (&["austria", "vienna"], "🇦🇹"),
    (&["norway", "oslo"], "🇳🇴"),
    (&["denmark", "copenhagen"], "🇩🇰"),
    (&["belgium", "brussels"], "🇧🇪"),
];

const COUNTRY_CODES: &[(&[&str], &str)] = &[
    (&["de"], "🇩🇪"),
    (&["us", "usa"], "🇺🇸"),
    (&["nl"], "🇳🇱"),
    (&["fr"], "🇫🇷"),
    (&["gb", "uk"], "🇬🇧"),
    (&["tr"], "🇹🇷"),
    (&["sg"], "🇸🇬"),
    (&["jp"], "🇯🇵"),
    (&["ca"], "🇨🇦"),
    (&["fi"], "🇫🇮"),
    (&["se"], "🇸🇪"),
    (&["ch"], "🇨🇭"),
    (&["ie"], "🇮🇪"),
    (&["cn"], "🇨🇳"),
    (&["ir"], "🇮🇷"),
    (&["ae", "uae"], "🇦🇪"),
    (&["pl"], "🇵🇱"),
    (&["es"], "🇪🇸"),
    (&["it"], "🇮🇹"),
    (&["ru"], "🇷🇺"),
    (&["ua"], "🇺🇦"),
    (&["hk"], "🇭🇰"),
    (&["tw"], "🇹🇼"),
    (&["kr"], "🇰🇷"),
    (&["in"], "🇮🇳"),
    (&["au"], "🇦🇺"),
    (&["br"], "🇧🇷"),
    (&["at"], "🇦🇹"),
    (&["no"], "🇳🇴"),
    (&["dk"], "🇩🇰"),
    (&["be"], "🇧🇪"),
];

/// Detects a country flag from an existing leading regional-indicator pair, keyword, or ISO code.
pub fn detect_country_flag(name: &str) -> String {
    let trimmed = name.trim();
    let mut chars = trimmed.chars();
    if let (Some(c1), Some(c2)) = (chars.next(), chars.next())
        && ('\u{1F1E6}'..='\u{1F1FF}').contains(&c1)
        && ('\u{1F1E6}'..='\u{1F1FF}').contains(&c2)
    {
        return [c1, c2].into_iter().collect();
    }

    let lower = trimmed.to_lowercase();
    for (kws, flag) in COUNTRY_KEYWORDS {
        if kws.iter().any(|kw| lower.contains(kw)) {
            return (*flag).to_string();
        }
    }

    let tokens: Vec<String> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .flat_map(|t| {
            let alpha = t.trim_end_matches(|c: char| c.is_ascii_digit());
            if !alpha.is_empty() && alpha != t {
                vec![t.to_string(), alpha.to_string()]
            } else {
                vec![t.to_string()]
            }
        })
        .collect();
    for (codes, flag) in COUNTRY_CODES {
        if codes.iter().any(|c| tokens.iter().any(|t| t == c)) {
            return (*flag).to_string();
        }
    }

    "🌐".to_string()
}
