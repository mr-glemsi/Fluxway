use crate::{
    core::{logger::Logger, paths::AppPaths, settings::ActiveProtocol},
    network::multiplex::MultiplexForwarder,
};
use fluxway_masque::{Config, Congestion, EngineHandle, Protocol};
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    thread,
    time::{Duration, Instant},
};

pub struct MasqueStartOptions<'a> {
    pub paths: &'a AppPaths,
    pub public_socks_port: u16,
    pub protocol: ActiveProtocol,
    pub multiplex: u8,
    pub ipv6_enabled: bool,
    pub custom_endpoint: &'a str,
    pub logger: &'a Logger,
    pub auto: bool,
    pub congestion: Congestion,
    pub avoid_h3_ip: Option<IpAddr>,
}
#[derive(Default)]
pub struct MasqueManager {
    forwarder: Option<MultiplexForwarder>,
    engines: Vec<EngineHandle>,
    last_h3_ip: Option<IpAddr>,
}
impl MasqueManager {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn stop(&mut self) {
        if let Some(mut f) = self.forwarder.take() {
            f.stop()
        }
        self.engines.clear()
    }
    pub fn last_h3_ip(&self) -> Option<IpAddr> {
        self.last_h3_ip
    }
    pub fn protocol(&self) -> Option<ActiveProtocol> {
        self.engines.first()?.protocol().map(|p| match p {
            Protocol::H3 => ActiveProtocol::Http3,
            Protocol::H2 => ActiveProtocol::Http2,
        })
    }
    pub fn quic_rtt_ms(&self) -> Option<u32> {
        self.engines
            .iter()
            .filter_map(EngineHandle::quic_rtt)
            .max()
            .map(|rtt| rtt.as_millis().min(u32::MAX as u128) as u32)
    }
    pub fn byte_totals(&self) -> (u64, u64) {
        self.engines
            .iter()
            .map(EngineHandle::byte_totals)
            .fold((0u64, 0u64), |(d, u), (a, b)| {
                (d.saturating_add(a), u.saturating_add(b))
            })
    }
    pub fn start(&mut self, o: MasqueStartOptions<'_>) -> Result<ActiveProtocol, String> {
        self.stop();
        let json = fs::read_to_string(o.paths.config_json()).map_err(|e| e.to_string())?;
        // Apply overrides in memory without persisting another copy of the identity.
        let custom = o.custom_endpoint.trim();
        let (custom_ip, auto_h3_ip, remote) = if !custom.is_empty() {
            let (ip, port) = parse_endpoint(custom)?;
            (Some(ip), None, port)
        } else if !o.ipv6_enabled && (o.auto || o.protocol == ActiveProtocol::Http3) {
            // Only auto-tune the H3 endpoint. Cloudflare's 162.159.198.1 does not
            // serve the pinned WARP MASQUE SPKI on TCP/443 (H2 requires 162.159.198.2).
            let current = Config::from_json(&json, 0)
                .map_err(|e| e.to_string())?
                .h3_ip;
            let selected = if let Some(IpAddr::V4(bad)) = o.avoid_h3_ip {
                if OFFICIAL_MASQUE_ENDPOINTS.contains(&bad) {
                    let alt = alternate_official_h3_endpoint(bad);
                    o.logger.info(&format!(
                        "H3 endpoint rotated away from {bad} -> {alt}"
                    ));
                    Some(IpAddr::V4(alt))
                } else {
                    None
                }
            } else {
                match current {
                    IpAddr::V4(ip) if OFFICIAL_MASQUE_ENDPOINTS.contains(&ip) => {
                        select_fastest_official_endpoint(ip).map(|(best, rtt, old)| {
                            o.logger.info(&format!(
                                "H3 endpoint auto-tuned: {ip} ({old}ms) -> {best} ({rtt}ms)"
                            ));
                            IpAddr::V4(best)
                        })
                    }
                    _ => None,
                }
            };
            (None, selected, None)
        } else {
            (None, None, None)
        };
        let mut engines = Vec::new();
        let mut force = if o.auto {
            None
        } else {
            Some(match o.protocol {
                ActiveProtocol::Http3 => Protocol::H3,
                ActiveProtocol::Http2 => Protocol::H2,
            })
        };
        for _ in 0..o.multiplex.clamp(1, 4) {
            let mut c = Config::from_json(
                &json,
                if o.multiplex > 1 {
                    0
                } else {
                    o.public_socks_port
                },
            )
            .map_err(|e| e.to_string())?;
            c.force = force;
            c.remote_port = remote.unwrap_or(443);
            c.congestion = Some(o.congestion);
            if o.ipv6_enabled {
                let v: serde_json::Value =
                    serde_json::from_str(&json).map_err(|e| e.to_string())?;
                if let Some(ip) = v["endpoint_v6"].as_str().and_then(|s| s.parse().ok()) {
                    c.h3_ip = ip;
                }
                if let Some(ip) = v["endpoint_h2_v6"].as_str().and_then(|s| s.parse().ok()) {
                    c.h2_ip = Some(ip);
                }
            }
            apply_endpoint_overrides(&mut c, custom_ip, auto_h3_ip);
            self.last_h3_ip = Some(c.h3_ip);
            let handle = fluxway_masque::start(c).map_err(|e| format!("{e:#}"))?;
            force = handle.protocol();
            engines.push(handle);
        }
        let active = match force.ok_or("MASQUE disconnected")? {
            Protocol::H3 => ActiveProtocol::Http3,
            Protocol::H2 => ActiveProtocol::Http2,
        };
        if engines.len() > 1 {
            self.forwarder = Some(MultiplexForwarder::start(
                o.public_socks_port,
                engines.iter().map(|e| e.local_addr().port()).collect(),
            )?);
        }
        self.engines = engines;
        Ok(active)
    }
    pub fn register_warp_identity(
        paths: &AppPaths,
        logger: &Logger,
        force: bool,
    ) -> Result<(), String> {
        paths.ensure_data_dir()?;
        if !force && paths.config_json().exists() {
            return Ok(());
        }
        register(paths).map_err(|e| format!("WARP registration: {e}"))?;
        logger.info("WARP identity saved");
        Ok(())
    }
}

fn register(paths: &AppPaths) -> Result<(), Box<dyn std::error::Error>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use p256::pkcs8::DecodePrivateKey;
    use ring::{
        agreement,
        rand::{SecureRandom, SystemRandom},
    };
    use serde_json::{json, Value};
    let rng = SystemRandom::new();
    let wg = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
        .map_err(|_| "key generation")?;
    let mut serial = [0u8; 8];
    rng.fill(&mut serial).map_err(|_| "serial generation")?;
    let agent = crate::network::http::build_http_agent(
        Duration::from_secs(25),
        Some(Duration::from_secs(8)),
        None,
    )?;
    let url = "https://api.cloudflareclient.com/v0a4471/reg";
    let body = json!({"key":STANDARD.encode(wg.compute_public_key().map_err(|_|"public key")?),
 "install_id":"","fcm_token":"","tos":time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)?,
 "model":"PC","serial_number":format!("{:016x}",u64::from_be_bytes(serial)),"os_version":"","key_type":"curve25519","tunnel_type":"wireguard","locale":"en_US"});
    let account: Value = agent
        .post(url)
        .header("User-Agent", "WARP for Android")
        .header("CF-Client-Version", "a-6.35-4471")
        .send_json(&body)?
        .body_mut()
        .read_json()?;
    let id = account["id"].as_str().ok_or("missing id")?;
    let token = account["token"].as_str().ok_or("missing token")?;
    let key = rcgen::KeyPair::generate()?;
    let secret = p256::SecretKey::from_pkcs8_der(&key.serialize_der()).map_err(|_| "P256 key")?;
    let enrollment = json!({"key":STANDARD.encode(key.public_key_der()),"key_type":"secp256r1","tunnel_type":"masque","name":"Fluxway"});
    let device: Value = agent
        .patch(format!("{url}/{id}"))
        .header("User-Agent", "WARP for Android")
        .header("CF-Client-Version", "a-6.35-4471")
        .header("Authorization", format!("Bearer {token}"))
        .send_json(&enrollment)?
        .body_mut()
        .read_json()?;
    let peer = &device["config"]["peers"][0];
    let ips = &device["config"]["interface"]["addresses"];
    let endpoint = |version: &str| -> Result<String, Box<dyn std::error::Error>> {
        let s = peer["endpoint"][version]
            .as_str()
            .ok_or("missing endpoint")?;
        Ok(s.parse::<SocketAddr>()
            .map(|a| a.ip())
            .or_else(|_| s.parse::<IpAddr>())?
            .to_string())
    };
    let data = json!({"private_key":STANDARD.encode(secret.to_sec1_der().map_err(|_|"SEC1")?.as_slice()),"id":id,"access_token":token,"ipv4":ips["v4"],"ipv6":ips["v6"],"endpoint_v4":endpoint("v4")?,"endpoint_v6":endpoint("v6")?,"endpoint_h2_v4":"162.159.198.2","endpoint_h2_v6":"","endpoint_pub_key":peer["public_key"]});
    let text = serde_json::to_string_pretty(&data)?;
    Config::from_json(&text, 0)?;
    let temp = paths.data_dir.join("config.register.tmp.json");
    if let Err(error) = fs::write(&temp, text).and_then(|()| fs::rename(&temp, paths.config_json()))
    {
        let _ = fs::remove_file(&temp);
        return Err(error.into());
    }
    Ok(())
}

pub fn parse_endpoint(input: &str) -> Result<(IpAddr, Option<u16>), String> {
    let s = input.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok((ip, None));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (addr_str, tail) = rest
            .split_once(']')
            .ok_or_else(|| "Invalid IPv6 endpoint format".to_string())?;
        let ip = addr_str
            .parse::<IpAddr>()
            .map_err(|_| "Invalid IPv6 address".to_string())?;
        if tail.is_empty() {
            return Ok((ip, None));
        }
        let port_str = tail
            .strip_prefix(':')
            .ok_or_else(|| "Expected ':' before port".to_string())?;
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "Invalid endpoint port".to_string())?;
        return Ok((ip, Some(port)));
    }
    if let Some((addr_str, port_str)) = s.rsplit_once(':') {
        let ip = addr_str
            .parse::<IpAddr>()
            .map_err(|_| "Invalid IPv4 endpoint address".to_string())?;
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "Invalid endpoint port".to_string())?;
        return Ok((ip, Some(port)));
    }
    Err("Endpoint must be IP or IP:Port".to_string())
}

fn apply_endpoint_overrides(c: &mut Config, custom_ip: Option<IpAddr>, auto_h3_ip: Option<IpAddr>) {
    if let Some(ip) = custom_ip {
        c.h3_ip = ip;
        c.h2_ip = Some(ip);
    } else if let Some(ip) = auto_h3_ip {
        c.h3_ip = ip;
    }
}

const OFFICIAL_H3_PRIMARY: Ipv4Addr = Ipv4Addr::new(162, 159, 198, 1);
const OFFICIAL_H3_SECONDARY: Ipv4Addr = Ipv4Addr::new(162, 159, 198, 2);
const OFFICIAL_MASQUE_ENDPOINTS: &[Ipv4Addr] = &[OFFICIAL_H3_PRIMARY, OFFICIAL_H3_SECONDARY];

fn alternate_official_h3_endpoint(current_ip: Ipv4Addr) -> Ipv4Addr {
    if current_ip == OFFICIAL_H3_PRIMARY {
        OFFICIAL_H3_SECONDARY
    } else {
        OFFICIAL_H3_PRIMARY
    }
}

fn probe_endpoint_tcp_rtt(ip: Ipv4Addr) -> Option<u32> {
    let addr = SocketAddr::from((ip, 443));
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_millis(600)).ok()?;
    Some(start.elapsed().as_millis().min(u32::MAX as u128) as u32)
}

/// Probes Cloudflare's official MASQUE IPv4 pair (`162.159.198.1` / `.2`) in parallel.
/// Prefers `.1` for H3 when within 5 ms of `.2` (since `.2` carries all H2 TCP load),
/// and switches away from `current_ip` whenever the other endpoint is >= 5 ms faster.
fn select_fastest_official_endpoint(current_ip: Ipv4Addr) -> Option<(Ipv4Addr, u32, u32)> {
    let handles: Vec<_> = OFFICIAL_MASQUE_ENDPOINTS
        .iter()
        .filter_map(|&ip| {
            let task = thread::Builder::new()
                .spawn(move || probe_endpoint_tcp_rtt(ip))
                .ok()?;
            Some((ip, task))
        })
        .collect();

    let mut results = Vec::with_capacity(handles.len());
    for (ip, h) in handles {
        if let Ok(Some(rtt)) = h.join() {
            results.push((ip, rtt));
        }
    }
    let current_rtt = results
        .iter()
        .find(|(ip, _)| *ip == current_ip)
        .map(|(_, rtt)| *rtt)?;
    let (best_ip, best_rtt) = results.into_iter().min_by_key(|(_, rtt)| *rtt)?;
    if best_ip != current_ip {
        let prefer_primary =
            best_ip == OFFICIAL_H3_PRIMARY && best_rtt <= current_rtt.saturating_add(5);
        if prefer_primary || best_rtt.saturating_add(5) <= current_rtt {
            return Some((best_ip, best_rtt, current_rtt));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_endpoints_preserve_address_family_and_port() -> Result<(), String> {
        assert_eq!(
            parse_endpoint(" 192.0.2.1:8443 ")?,
            (IpAddr::from([192, 0, 2, 1]), Some(8443))
        );
        let v6 = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        assert_eq!(parse_endpoint("[::1]:443")?, (v6, Some(443)));
        assert_eq!(parse_endpoint("::1")?, (v6, None));
        for invalid in ["127.0.0.1:0", "[::1]:65536", "invalid", "[::1"] {
            assert!(parse_endpoint(invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn auto_tuned_h3_endpoint_never_overwrites_h2_endpoint() -> Result<(), String> {
        let sample = r#"{
            "private_key": "AAAA",
            "endpoint_pub_key": "BBBB",
            "ipv4": "172.16.0.2",
            "endpoint_v4": "162.159.198.2",
            "endpoint_h2_v4": "162.159.198.2"
        }"#;
        let mut cfg = Config::from_json(sample, 0).map_err(|e| e.to_string())?;
        let h3_fast = IpAddr::V4(Ipv4Addr::new(162, 159, 198, 1));
        let h2_official = IpAddr::V4(Ipv4Addr::new(162, 159, 198, 2));
        apply_endpoint_overrides(&mut cfg, None, Some(h3_fast));
        assert_eq!(cfg.h3_ip, h3_fast);
        assert_eq!(cfg.h2_ip, Some(h2_official));

        // Explicit custom endpoint still overrides both.
        let custom = IpAddr::V4(Ipv4Addr::new(162, 159, 198, 2));
        apply_endpoint_overrides(&mut cfg, Some(custom), Some(h3_fast));
        assert_eq!(cfg.h3_ip, custom);
        assert_eq!(cfg.h2_ip, Some(custom));
        // Rotation must always flip away from the IP that actually failed.
        assert_eq!(alternate_official_h3_endpoint(OFFICIAL_H3_PRIMARY), OFFICIAL_H3_SECONDARY);
        assert_eq!(alternate_official_h3_endpoint(OFFICIAL_H3_SECONDARY), OFFICIAL_H3_PRIMARY);
        Ok(())
    }
}
