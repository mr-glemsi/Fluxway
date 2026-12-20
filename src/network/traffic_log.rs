use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::win32::util::local_hms;

pub const MAX_TRAFFIC_ENTRIES: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficStatus {
    Tunnel,
    Error,
}

#[derive(Debug, Clone)]
pub struct TrafficEntry {
    pub timestamp: String,
    pub target: String,
    pub status: TrafficStatus,
    pub is_video: bool,
}

fn contains_googlevideo(target: &str) -> bool {
    const NEEDLE: &[u8] = b"googlevideo.com";
    let hb = target.as_bytes();
    if hb.len() < NEEDLE.len() {
        return false;
    }
    hb.windows(NEEDLE.len())
        .any(|w| w.eq_ignore_ascii_case(NEEDLE))
}

#[derive(Clone)]
pub struct TrafficLog {
    enabled: Arc<AtomicBool>,
    entries: Arc<Mutex<VecDeque<TrafficEntry>>>,
    down_bytes: Arc<AtomicU64>,
    up_bytes: Arc<AtomicU64>,
    version: Arc<AtomicU64>,
}

impl Default for TrafficLog {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficLog {
    pub fn new() -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(true)),
            entries: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_TRAFFIC_ENTRIES))),
            down_bytes: Arc::new(AtomicU64::new(0)),
            up_bytes: Arc::new(AtomicU64::new(0)),
            version: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Relaxed)
    }

    pub fn add_down_bytes(&self, n: u64) {
        if n > 0 {
            self.down_bytes.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub fn add_up_bytes(&self, n: u64) {
        if n > 0 {
            self.up_bytes.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub fn byte_totals(&self) -> (u64, u64) {
        (
            self.down_bytes.load(Ordering::Relaxed),
            self.up_bytes.load(Ordering::Relaxed),
        )
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    pub fn record(&self, target: String, status: TrafficStatus) {
        // Zero lock overhead when logging is turned off.
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let is_video = contains_googlevideo(&target);
        let entry = TrafficEntry {
            timestamp: local_hms(),
            target,
            status,
            is_video,
        };
        if let Ok(mut guard) = self.entries.lock() {
            guard.push_front(entry);
            if guard.len() > MAX_TRAFFIC_ENTRIES {
                guard.truncate(MAX_TRAFFIC_ENTRIES);
            }
            self.version.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
            self.version.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self, video_only: bool) -> Vec<TrafficEntry> {
        let Ok(guard) = self.entries.lock() else {
            return Vec::new();
        };
        if video_only {
            guard.iter().filter(|e| e.is_video).cloned().collect()
        } else {
            guard.iter().cloned().collect()
        }
    }
}

/// Formats traffic log entries as clean plain text for clipboard bulk copy or `.txt` export.
pub fn format_entries_text(entries: &[TrafficEntry], video_only: bool) -> String {
    let filter_label = if video_only {
        "googlevideo.com"
    } else {
        "all"
    };
    let mut out = format!(
        "# Fluxway Traffic Log (filter: {filter_label} | entries: {})\r\n",
        entries.len()
    );
    for e in entries {
        let tag = match e.status {
            TrafficStatus::Tunnel => "TUNNEL",
            TrafficStatus::Error => "ERROR",
        };
        out.push_str(&format!("[{}] {} [{}]\r\n", e.timestamp, e.target, tag));
    }
    out
}
