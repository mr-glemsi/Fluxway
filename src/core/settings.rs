use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::win32::locale::detect_system_language;

pub const DEFAULT_SOCKS_PORT: u16 = 40000;
pub const DEFAULT_PAC_PORT: u16 = 40001;
pub const IDENTITY_REGEN_COOLDOWN_SECS: u64 = 45 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RoutingMode {
    #[default]
    AutoSystemPac,
    ManualFoxyProxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProtocolMode {
    #[default]
    Auto,
    Http3,
    Http2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ActiveProtocol {
    #[default]
    Http3,
    Http2,
}

impl ActiveProtocol {
    pub fn short_label(self) -> &'static str {
        match self {
            ActiveProtocol::Http3 => "h3",
            ActiveProtocol::Http2 => "h2",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub routing_mode: RoutingMode,
    pub protocol_mode: ProtocolMode,
    pub multiplex: u8,
    pub start_with_windows: bool,
    pub auto_connect: bool,
    pub start_minimized: bool,
    pub language: String,
    pub custom_domains: Vec<String>,
    pub ipv6_enabled: bool,
    pub custom_endpoint: String,
    pub advanced_unlocked: bool,
    pub traffic_logging_enabled: bool,
    pub last_identity_regen_epoch: u64,
    pub preferred_socks_port: u16,
    pub preferred_pac_port: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            routing_mode: RoutingMode::AutoSystemPac,
            protocol_mode: ProtocolMode::Auto,
            multiplex: 1,
            start_with_windows: false,
            auto_connect: false,
            start_minimized: false,
            language: detect_system_language().to_string(),
            custom_domains: Vec::new(),
            ipv6_enabled: false,
            custom_endpoint: String::new(),
            advanced_unlocked: false,
            traffic_logging_enabled: true,
            last_identity_regen_epoch: 0,
            preferred_socks_port: DEFAULT_SOCKS_PORT,
            preferred_pac_port: DEFAULT_PAC_PORT,
        }
    }
}

impl Settings {
    pub fn sanitized(mut self) -> Self {
        self.multiplex = self.multiplex.clamp(1, 4);
        if self.language.trim().is_empty() {
            self.language = detect_system_language().to_string();
        }
        if self.preferred_socks_port == 0 {
            self.preferred_socks_port = DEFAULT_SOCKS_PORT;
        }
        if self.preferred_pac_port == 0 {
            self.preferred_pac_port = DEFAULT_PAC_PORT;
        }
        self.custom_endpoint = self.custom_endpoint.trim().to_string();
        self.custom_domains = self
            .custom_domains
            .into_iter()
            .filter_map(|d| sanitize_domain(&d))
            .collect();
        self
    }

    pub fn load(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str::<Settings>(&raw)
                .unwrap_or_default()
                .sanitized(),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("settings dir create failed: {e}"))?;
        }
        let clean = self.clone().sanitized();
        let json = serde_json::to_string_pretty(&clean)
            .map_err(|e| format!("settings serialize failed: {e}"))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| format!("settings write failed: {e}"))?;
        fs::rename(&tmp, path).map_err(|e| format!("settings rename failed: {e}"))?;
        Ok(())
    }
}

/// Normalizes a domain entry such as `https://*.kick.com/foo` into `kick.com`.
pub fn sanitize_domain(input: &str) -> Option<String> {
    let mut s = input.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_string();
    }
    while let Some(stripped) = s.strip_prefix("*.") {
        s = stripped.to_string();
    }
    s = s.trim_matches('.').to_string();
    if s.is_empty() || !s.contains('.') {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(s)
}
