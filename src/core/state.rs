use crate::core::settings::ActiveProtocol;
use crate::network::speed_test::TunnelTestResult;

#[derive(Debug, Clone, PartialEq)]
pub enum TunnelStatus {
    Disconnected,
    WaitingForNetwork,
    DownloadingEngine { progress: f32 },
    RegisteringWarp,
    Connecting,
    Connected {
        protocol: ActiveProtocol,
        fallback: bool,
    },
    Reconnecting { attempt: u32 },
    Paused { resume_at_epoch: u64 },
    Error(String),
}

impl TunnelStatus {
    pub fn tray_color(&self) -> TrayIconColor {
        match self {
            TunnelStatus::Connected { fallback: false, .. } => TrayIconColor::Green,
            TunnelStatus::Connected { fallback: true, .. }
            | TunnelStatus::WaitingForNetwork
            | TunnelStatus::DownloadingEngine { .. }
            | TunnelStatus::RegisteringWarp
            | TunnelStatus::Connecting
            | TunnelStatus::Reconnecting { .. } => TrayIconColor::Yellow,
            TunnelStatus::Disconnected | TunnelStatus::Paused { .. } | TunnelStatus::Error(_) => {
                TrayIconColor::Gray
            }
        }
    }

    pub fn is_connected(&self) -> bool {
        matches!(self, TunnelStatus::Connected { .. })
    }

    pub fn is_paused(&self) -> bool {
        matches!(self, TunnelStatus::Paused { .. })
    }

    pub fn short_summary(&self, latency_ms: Option<u32>) -> String {
        match self {
            TunnelStatus::Disconnected => "Disconnected".to_string(),
            TunnelStatus::WaitingForNetwork => "Waiting for network...".to_string(),
            TunnelStatus::DownloadingEngine { progress } => {
                format!("Downloading usque ({:.0}%)", progress * 100.0)
            }
            TunnelStatus::RegisteringWarp => "Registering WARP...".to_string(),
            TunnelStatus::Connecting => "Connecting...".to_string(),
            TunnelStatus::Connected { protocol, fallback } => {
                let proto = if *fallback {
                    "H2 Fallback"
                } else {
                    match protocol {
                        ActiveProtocol::Http3 => "H3",
                        ActiveProtocol::Http2 => "H2",
                    }
                };
                match latency_ms {
                    Some(ms) => format!("Connected • {proto} • {ms} ms"),
                    None => format!("Connected • {proto}"),
                }
            }
            TunnelStatus::Reconnecting { attempt } => format!("Reconnecting (#{attempt})..."),
            TunnelStatus::Paused { .. } => "Paused".to_string(),
            TunnelStatus::Error(e) => format!("Error: {e}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayIconColor {
    Green,
    Yellow,
    Gray,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TelemetrySnapshot {
    pub down_bytes_per_sec: f64,
    pub up_bytes_per_sec: f64,
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct AppSnapshot {
    pub status: TunnelStatus,
    pub socks_port: u16,
    pub pac_port: u16,
    pub pac_url: String,
    pub manual_proxy_conflict: bool,
    pub telemetry: TelemetrySnapshot,
    pub usque_version: String,
    pub last_test: Option<TunnelTestResult>,
}
