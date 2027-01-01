use super::singbox::{
    extract_xray_outbound_endpoint, find_primary_singbox_outbound, find_primary_xray_outbound,
};
use super::{clean_host, decode_base64_flexible, json_u16_port, query_map};
use crate::model::{CoreEngine, Profile, ProfilePayloadKind, Security, Transport, parse_host_port};
use serde_json::Value;
use std::collections::HashMap;
use url::Url;

/// Derives Transport, Security, and other metadata from the PARSED config text/data.
/// Never overwrites an explicitly chosen `CoreEngine::SingBox` on share links.
pub fn derive_metadata_for_profile(p: &mut Profile) {
    let data = p.data.trim();
    if data.is_empty() {
        p.transport = Transport::Unknown;
        p.security = Security::Unknown;
        return;
    }

    let maybe_set_xray = |prof: &mut Profile| {
        if prof.engine == CoreEngine::Auto {
            prof.engine = CoreEngine::Xray;
        }
    };

    // 1. VLESS share link
    if data.starts_with("vless://")
        && let Ok(u) = Url::parse(data)
    {
        let q = query_map(&u);
        p.port = u.port().or(Some(443));
        let net = q
            .get("type")
            .or_else(|| q.get("network"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        p.transport = match net.as_str() {
            "xhttp" | "splithttp" => Transport::Xhttp,
            "xdrive" => Transport::Xdrive,
            "tcp" | "raw" | "" => Transport::Tcp,
            "ws" | "websocket" => Transport::Ws,
            "grpc" => Transport::Grpc,
            "h2" | "http" => Transport::H2,
            "httpupgrade" => Transport::HttpUpgrade,
            "quic" => Transport::Quic,
            _ => Transport::Unknown,
        };
        let sec = q
            .get("security")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        p.security = match sec.as_str() {
            "reality" => Security::Reality,
            "tls" => Security::Tls,
            "none" | "" => Security::None,
            _ => Security::Unknown,
        };
        p.sni = q
            .get("sni")
            .or_else(|| q.get("peer"))
            .filter(|s| !s.is_empty())
            .cloned();
        p.alpn = q.get("alpn").filter(|s| !s.is_empty()).cloned();
        p.obfs = q.get("obfs").filter(|s| !s.is_empty()).cloned();
        p.flow = q.get("flow").filter(|s| !s.is_empty()).cloned();
        p.fingerprint = q.get("fp").filter(|s| !s.is_empty()).cloned();
        p.reality_public_key = q.get("pbk").filter(|s| !s.is_empty()).cloned();
        p.reality_short_id = q.get("sid").filter(|s| !s.is_empty()).cloned();
        p.reality_spider_x = q.get("spx").filter(|s| !s.is_empty()).cloned();
        p.ech = q.get("ech").filter(|s| !s.is_empty()).cloned();
        p.pinned_peer_cert = q
            .get("pinnedPeerCertSha256")
            .or_else(|| q.get("pinnedPeerCertificateChainSha256"))
            .filter(|s| !s.is_empty())
            .cloned();
        let enc_pq = q
            .get("encryption")
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            .cloned();
        p.post_quantum = q.get("pq").filter(|s| !s.is_empty()).cloned().or(enc_pq);
        p.fragment = q
            .get("fragment")
            .or_else(|| q.get("frag"))
            .filter(|s| !s.is_empty())
            .cloned();

        if matches!(p.transport, Transport::Xhttp | Transport::Xdrive)
            || p.post_quantum.is_some()
            || p.fragment.is_some()
            || q.get("extra").is_some_and(|s| !s.is_empty())
        {
            maybe_set_xray(p);
        }
        return;
    }

    // 2. VMess share link
    if let Some(payload) = data.strip_prefix("vmess://") {
        let payload = payload.split('#').next().unwrap_or(payload);
        if !payload.contains('@')
            && let Ok(decoded) = decode_base64_flexible(payload)
            && let Ok(val) = serde_json::from_slice::<Value>(&decoded)
        {
            p.port = Some(json_u16_port(&val["port"], 443));
            let net = val["net"].as_str().unwrap_or("tcp").to_ascii_lowercase();
            p.transport = match net.as_str() {
                "tcp" | "raw" | "" | "none" => Transport::Tcp,
                "ws" => Transport::Ws,
                "grpc" => Transport::Grpc,
                "h2" | "http" => Transport::H2,
                "httpupgrade" => Transport::HttpUpgrade,
                "xhttp" | "splithttp" => Transport::Xhttp,
                "xdrive" => Transport::Xdrive,
                "quic" => Transport::Quic,
                _ => Transport::Unknown,
            };
            if matches!(p.transport, Transport::Xhttp | Transport::Xdrive) {
                maybe_set_xray(p);
            }
            let tls = val["tls"].as_str().unwrap_or("none").to_ascii_lowercase();
            p.security = match tls.as_str() {
                "tls" | "1" => Security::Tls,
                "reality" => Security::Reality,
                _ => Security::None,
            };
            p.sni = val["sni"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    val["host"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .map(String::from);
            p.alpn = val["alpn"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            return;
        }
        if let Ok(u) = Url::parse(data) {
            let q = query_map(&u);
            p.port = u.port().or(Some(443));
            let net = q
                .get("type")
                .or_else(|| q.get("network"))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            p.transport = match net.as_str() {
                "tcp" | "raw" | "" => Transport::Tcp,
                "ws" => Transport::Ws,
                "grpc" => Transport::Grpc,
                "h2" | "http" => Transport::H2,
                "httpupgrade" => Transport::HttpUpgrade,
                "xhttp" | "splithttp" => Transport::Xhttp,
                "xdrive" => Transport::Xdrive,
                _ => Transport::Unknown,
            };
            if matches!(p.transport, Transport::Xhttp | Transport::Xdrive) {
                maybe_set_xray(p);
            }
            let sec = q
                .get("security")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            p.security = match sec.as_str() {
                "tls" => Security::Tls,
                "reality" => Security::Reality,
                _ => Security::None,
            };
            p.sni = q
                .get("sni")
                .or_else(|| q.get("host"))
                .filter(|s| !s.is_empty())
                .cloned();
            p.alpn = q.get("alpn").filter(|s| !s.is_empty()).cloned();
            p.fragment = q
                .get("fragment")
                .or_else(|| q.get("frag"))
                .filter(|s| !s.is_empty())
                .cloned();
            if p.fragment.is_some() {
                maybe_set_xray(p);
            }
            return;
        }
    }

    // 3. Trojan share link
    if data.starts_with("trojan://")
        && let Ok(u) = Url::parse(data)
    {
        let q = query_map(&u);
        p.port = u.port().or(Some(443));
        let net = q
            .get("type")
            .or_else(|| q.get("network"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        p.transport = match net.as_str() {
            "tcp" | "raw" | "" => Transport::Tcp,
            "ws" | "websocket" => Transport::Ws,
            "grpc" => Transport::Grpc,
            "h2" | "http" => Transport::H2,
            "httpupgrade" => Transport::HttpUpgrade,
            "xhttp" | "splithttp" => Transport::Xhttp,
            "xdrive" => Transport::Xdrive,
            _ => Transport::Unknown,
        };
        if matches!(p.transport, Transport::Xhttp | Transport::Xdrive) {
            maybe_set_xray(p);
        }
        let sec = q
            .get("security")
            .map_or_else(|| "tls".to_string(), |s| s.to_ascii_lowercase());
        p.security = match sec.as_str() {
            "reality" => Security::Reality,
            "none" => Security::None,
            _ => Security::Tls,
        };
        p.sni = q
            .get("sni")
            .or_else(|| q.get("peer"))
            .filter(|s| !s.is_empty())
            .cloned();
        p.alpn = q.get("alpn").filter(|s| !s.is_empty()).cloned();
        p.fragment = q
            .get("fragment")
            .or_else(|| q.get("frag"))
            .filter(|s| !s.is_empty())
            .cloned();
        if p.fragment.is_some() {
            maybe_set_xray(p);
        }
        return;
    }

    // 4. Hysteria 2 share link
    if data.starts_with("hy2://") || data.starts_with("hysteria2://") {
        let norm = if data.starts_with("hysteria2://") {
            data.replacen("hysteria2://", "hy2://", 1)
        } else {
            data.to_string()
        };
        if let Ok(u) = Url::parse(&norm) {
            let q = query_map(&u);
            p.transport = Transport::Quic;
            p.security = Security::Tls;
            p.tls_version = Some("1.3".into());
            p.alpn = Some("h3".into());
            p.port = u.port().or(Some(443));
            p.sni = q.get("sni").filter(|s| !s.is_empty()).cloned();
            p.obfs = q
                .get("obfs")
                .filter(|s| !s.is_empty() && *s != "none")
                .cloned();
            return;
        }
    }

    // 5. TUIC share link
    if data.starts_with("tuic://")
        && let Ok(u) = Url::parse(data)
    {
        let q = query_map(&u);
        p.transport = Transport::Quic;
        p.security = Security::Tls;
        p.alpn = Some("h3".into());
        p.port = u.port().or(Some(443));
        p.sni = q.get("sni").filter(|s| !s.is_empty()).cloned();
        return;
    }

    // 6. AnyTLS share link
    if data.starts_with("anytls://")
        && let Ok(u) = Url::parse(data)
    {
        let q = query_map(&u);
        p.transport = Transport::Tcp;
        p.security = Security::Tls;
        p.port = u.port().or(Some(443));
        p.sni = q
            .get("sni")
            .or_else(|| q.get("servername"))
            .filter(|s| !s.is_empty())
            .cloned();
        p.alpn = q.get("alpn").filter(|s| !s.is_empty()).cloned();
        p.fingerprint = q.get("fp").filter(|s| !s.is_empty()).cloned();
        return;
    }

    // 7. SOCKS / HTTP upstream proxy URIs
    if (data.starts_with("socks5://")
        || data.starts_with("socks5h://")
        || data.starts_with("socks4://")
        || data.starts_with("socks4a://")
        || data.starts_with("socks://"))
        && let Ok(u) = Url::parse(data)
    {
        p.transport = Transport::Tcp;
        p.security = Security::None;
        p.port = u.port().or(Some(1080));
        return;
    }
    if (data.starts_with("http://")
        || data.starts_with("https://")
        || data.starts_with("http-proxy://")
        || data.starts_with("https-proxy://"))
        && let Ok(u) = Url::parse(data)
    {
        let is_https = matches!(u.scheme(), "https" | "https-proxy");
        p.transport = Transport::Tcp;
        p.security = if is_https {
            Security::Tls
        } else {
            Security::None
        };
        p.port = u.port().or(Some(if is_https { 443 } else { 8080 }));
        if is_https {
            p.sni = query_map(&u)
                .get("sni")
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| clean_host(&u));
        }
        return;
    }

    // 7b. Shadowsocks share link
    if data.starts_with("ss://") {
        let query_part = data
            .split_once('?')
            .map_or("", |(_, q)| q.split('#').next().unwrap_or(q));
        let q: HashMap<String, String> = url::form_urlencoded::parse(query_part.as_bytes())
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let plugin = q
            .get("plugin")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let is_udp = q
            .get("udp")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            || q.get("uot").is_some_and(|v| v == "1")
            || q.get("mode").is_some_and(|v| v.contains("udp"));

        if is_udp {
            p.transport = Transport::Udp;
        } else if plugin.contains("mode=websocket") || plugin.contains("websocket") {
            p.transport = Transport::Ws;
        } else {
            p.transport = Transport::Tcp;
        }

        if plugin.contains("obfs=tls") || (plugin.contains("tls") && !plugin.contains("tls=none")) {
            p.security = Security::Tls;
            if plugin.contains("obfs=tls") {
                p.obfs = Some("tls".into());
            }
        } else {
            p.security = Security::None;
            if plugin.contains("obfs=http") {
                p.obfs = Some("http".into());
            }
        }
        if p.port.is_none()
            && let (_, Some(prt)) = parse_host_port(&p.server)
            && prt > 0
        {
            p.port = Some(prt);
        }
        return;
    }

    // 8. JSON config or outbound (sing-box or Xray)
    if let Ok(val) = serde_json::from_str::<Value>(data) {
        let is_xray = val.get("protocol").is_some()
            || val.get("streamSettings").is_some()
            || val.get("routing").is_some()
            || val.get("policy").is_some()
            || val["outbounds"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|o| o.get("protocol").is_some() || o.get("streamSettings").is_some())
            });

        let is_full = val.get("inbounds").is_some()
            || val.get("routing").is_some()
            || val.get("route").is_some()
            || val.get("dns").is_some()
            || val.get("experimental").is_some()
            || val.get("policy").is_some();

        if p.payload_kind == ProfilePayloadKind::Structured {
            p.payload_kind = if is_full {
                ProfilePayloadKind::CustomConfig
            } else {
                ProfilePayloadKind::CustomOutbound
            };
        }

        let ob_opt = if is_xray {
            find_primary_xray_outbound(&val)
        } else {
            find_primary_singbox_outbound(&val)
        };
        let Some(ob) = ob_opt else {
            p.transport = Transport::Unknown;
            p.security = Security::Unknown;
            return;
        };

        // Handle Xray outbound
        if let Some(proto) = ob.get("protocol").and_then(|v| v.as_str()) {
            p.engine = CoreEngine::Xray;
            if let Some(enc) = ob["settings"]["vnext"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|v| v["users"].as_array())
                .and_then(|u| u.first())
                .and_then(|u| u["encryption"].as_str())
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            {
                p.post_quantum = Some(enc.to_string());
            }
            if let Some(stream) = ob.get("streamSettings") {
                let net = stream["network"]
                    .as_str()
                    .or_else(|| stream["transport"].as_str())
                    .unwrap_or("tcp");
                p.transport = match net {
                    "ws" => Transport::Ws,
                    "grpc" => Transport::Grpc,
                    "xhttp" | "splithttp" => Transport::Xhttp,
                    "xdrive" => Transport::Xdrive,
                    "http" | "h2" => Transport::H2,
                    "httpupgrade" => Transport::HttpUpgrade,
                    "quic" => Transport::Quic,
                    "kcp" => Transport::Udp,
                    "tcp" | "raw" | "" => Transport::Tcp,
                    _ => Transport::Unknown,
                };

                let sec = stream["security"].as_str().unwrap_or("none");
                p.security = match sec {
                    "reality" => Security::Reality,
                    "tls" => Security::Tls,
                    "none" | "" => Security::None,
                    _ => Security::Unknown,
                };

                if sec == "reality" {
                    let r = &stream["realitySettings"];
                    p.sni = r["serverName"].as_str().map(String::from);
                    p.reality_public_key = r["publicKey"]
                        .as_str()
                        .or_else(|| r["password"].as_str())
                        .map(String::from);
                    p.reality_short_id = r["shortId"].as_str().map(String::from);
                    p.reality_spider_x = r["spiderX"].as_str().map(String::from);
                    p.fingerprint = r["fingerprint"].as_str().map(String::from);
                } else if sec == "tls" {
                    let t = &stream["tlsSettings"];
                    p.sni = t["serverName"].as_str().map(String::from);
                    p.fingerprint = t["fingerprint"].as_str().map(String::from);
                    p.ech = t["echConfigList"]
                        .as_str()
                        .or_else(|| t["echConfig"].as_str())
                        .map(String::from);
                    p.pinned_peer_cert = t["pinnedPeerCertSha256"].as_str().map(String::from);
                    if let Some(arr) = t["alpn"].as_array() {
                        let alpns: Vec<String> = arr
                            .iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect();
                        if !alpns.is_empty() {
                            p.alpn = Some(alpns.join(","));
                        }
                    }
                }
            } else {
                p.transport = match proto {
                    "hysteria2" => Transport::Quic,
                    _ => Transport::Tcp,
                };
                p.security = match proto {
                    "trojan" | "hysteria2" => Security::Tls,
                    _ => Security::None,
                };
            }

            if p.port.is_none() {
                let (_, ep_port) = extract_xray_outbound_endpoint(ob);
                p.port = Some(ep_port);
            }
            return;
        }

        if p.engine == CoreEngine::Auto {
            p.engine = CoreEngine::SingBox;
        }
        let ty = ob["type"].as_str().unwrap_or("");
        p.port = ob["server_port"]
            .as_u64()
            .and_then(|v| u16::try_from(v).ok());
        match ty {
            "hysteria2" => {
                p.transport = Transport::Quic;
                p.security = Security::Tls;
                p.tls_version = Some("1.3".into());
                p.alpn = Some("h3".into());
                p.obfs = ob["obfs"]["type"].as_str().map(String::from);
                p.sni = ob["tls"]["server_name"].as_str().map(String::from);
            }
            "tuic" => {
                p.transport = Transport::Quic;
                p.security = Security::Tls;
                p.alpn = Some("h3".into());
                p.sni = ob["tls"]["server_name"].as_str().map(String::from);
            }
            "anytls" => {
                p.transport = Transport::Tcp;
                p.security = Security::Tls;
                p.sni = ob["tls"]["server_name"].as_str().map(String::from);
                if let Some(arr) = ob["tls"]["alpn"].as_array() {
                    let alpns: Vec<String> = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect();
                    if !alpns.is_empty() {
                        p.alpn = Some(alpns.join(","));
                    }
                }
            }
            "vless" | "vmess" | "trojan" => {
                let tr = ob["transport"]["type"].as_str().unwrap_or("tcp");
                p.transport = match tr {
                    "ws" => Transport::Ws,
                    "grpc" => Transport::Grpc,
                    "http" | "h2" => Transport::H2,
                    "httpupgrade" => Transport::HttpUpgrade,
                    "xhttp" | "splithttp" => Transport::Xhttp,
                    "quic" => Transport::Quic,
                    "tcp" | "" => Transport::Tcp,
                    _ => Transport::Unknown,
                };
                if ob["tls"]["reality"]["enabled"].as_bool() == Some(true) {
                    p.security = Security::Reality;
                } else if ob["tls"]["enabled"].as_bool() == Some(true) || ty == "trojan" {
                    p.security = Security::Tls;
                } else {
                    p.security = Security::None;
                }
                p.sni = ob["tls"]["server_name"].as_str().map(String::from);
                if let Some(arr) = ob["tls"]["alpn"].as_array() {
                    let alpns: Vec<String> = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect();
                    if !alpns.is_empty() {
                        p.alpn = Some(alpns.join(","));
                    }
                }
            }
            "shadowsocks" => {
                let net = ob["network"].as_str().unwrap_or("tcp");
                p.transport = if net.contains("udp") {
                    Transport::Udp
                } else {
                    Transport::Tcp
                };
                p.security = Security::None;
            }
            "socks" | "socks5" | "socks4" => {
                p.transport = Transport::Tcp;
                p.security = Security::None;
            }
            "http" => {
                p.transport = Transport::Tcp;
                p.security = if ob["tls"]["enabled"].as_bool() == Some(true) {
                    Security::Tls
                } else {
                    Security::None
                };
                p.sni = ob["tls"]["server_name"].as_str().map(String::from);
            }
            _ => {
                p.transport = Transport::Unknown;
                p.security = Security::Unknown;
            }
        }
        return;
    }

    p.transport = Transport::Unknown;
    p.security = Security::Unknown;
}
