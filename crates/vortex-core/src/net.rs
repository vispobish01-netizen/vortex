use std::net::IpAddr;

/// Shared sing-box TUN interface name and non-colliding subnets.
pub const SINGBOX_TUN_IFACE: &str = "vx0";
pub const SINGBOX_TUN_V4_OCTETS: [u8; 4] = [172, 27, 0, 1];
pub const SINGBOX_TUN_CIDR_V4: &str = "172.27.0.1/30";
pub const SINGBOX_TUN_DNS_V4: &str = "172.27.0.2";
pub const SINGBOX_TUN_V6_PREFIX: [u16; 3] = [0xfdfe, 0xdcba, 0x9877];
pub const SINGBOX_TUN_CIDR_V6: &str = "fdfe:dcba:9877::1/126";

/// Shared standalone Xray TUN subnets.
pub const XRAY_TUN_V4_OCTETS: [u8; 4] = [172, 28, 0, 1];
pub const XRAY_TUN_CIDR_V4: &str = "172.28.0.1/30";
pub const XRAY_TUN_V6_PREFIX: [u16; 3] = [0xfdfe, 0xdcba, 0x9876];
pub const XRAY_TUN_CIDR_V6: &str = "fdfe:dcba:9876::1/126";

/// Parses `"host:port"`, `"[ipv6]:port"`, bare IPv6 `"2001:db8::1"`, or `"host"`.
pub fn parse_host_port(server: &str) -> (String, Option<u16>) {
    let s = server.trim();
    if s.is_empty() {
        return (String::new(), None);
    }
    if let Some(rest) = s.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.split('/').next())
            .and_then(|p| p.split('-').next())
            .and_then(|p| p.parse::<u16>().ok());
        return (host.to_string(), port);
    }
    if s.parse::<IpAddr>().is_ok() || s.matches(':').count() > 1 {
        return (s.to_string(), None);
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        let port = p
            .split('/')
            .next()
            .and_then(|x| x.split('-').next())
            .and_then(|x| x.parse::<u16>().ok());
        (h.to_string(), port)
    } else {
        (s.to_string(), None)
    }
}

/// Formats `host` and `port`, wrapping IPv6 literals in `[...]`.
pub fn format_host_port(host: &str, port: u16) -> String {
    let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

/// Returns the effective UID of the current process.
#[expect(unsafe_code, reason = "POSIX geteuid() has no preconditions")]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, cannot fail, and is thread-safe.
    unsafe { libc::geteuid() }
}

/// Returns the real UID of the current process.
#[expect(unsafe_code, reason = "POSIX getuid() has no preconditions")]
pub fn real_uid() -> u32 {
    // SAFETY: `getuid` takes no arguments, cannot fail, and is thread-safe.
    unsafe { libc::getuid() }
}

/// Returns `true` when the current process runs with effective UID 0 (`root`).
pub fn is_root() -> bool {
    effective_uid() == 0
}

/// Validates a hostname, IP literal, or SNI value before passing to external tools or configs.
pub fn is_safe_host_or_sni(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with('-')
        && trimmed.len() <= 255
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_ipv6_and_host() {
        assert_eq!(
            parse_host_port("1.2.3.4:443"),
            ("1.2.3.4".into(), Some(443))
        );
        assert_eq!(parse_host_port("[::1]:8443"), ("::1".into(), Some(8443)));
        assert_eq!(parse_host_port("2001:db8::1"), ("2001:db8::1".into(), None));
        assert_eq!(parse_host_port("example.com"), ("example.com".into(), None));
        assert_eq!(format_host_port("::1", 443), "[::1]:443");
        assert_eq!(format_host_port("example.com", 443), "example.com:443");
    }

    #[test]
    fn validates_host_or_sni() {
        assert!(is_safe_host_or_sni("example.com"));
        assert!(is_safe_host_or_sni("2001:db8::1"));
        assert!(!is_safe_host_or_sni("-evil"));
        assert!(!is_safe_host_or_sni("a;id"));
    }
}
