use std::io::Read;
use std::time::{Duration, Instant};

use crate::network::http::build_http_agent;
use crate::win32::util::unix_now_secs;

const LATENCY_URL: &str = "https://www.youtube.com/generate_204";
// 8 MiB real CDN stream payload for accurate sustained 4K throughput measurement.
const SPEED_URL_BASE: &str = "https://speed.cloudflare.com/__down?bytes=8388608";
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Fluxway/0.3.1";
const READ_BUF_SIZE: usize = 128 * 1024;
const WARMUP_DISCARD_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestVerdict {
    TunnelFaster,
    DirectClean,
    TunnelNotConnected,
    Failed,
}

#[derive(Debug, Clone)]
pub struct TunnelTestResult {
    pub direct_latency_ms: u32,
    pub direct_mbps: f64,
    pub tunnel_latency_ms: Option<u32>,
    pub tunnel_mbps: Option<f64>,
    pub verdict: TestVerdict,
    pub detail: String,
}

fn build_agent(socks_port: Option<u16>) -> Result<ureq::Agent, String> {
    build_http_agent(
        Duration::from_secs(25),
        Some(Duration::from_secs(8)),
        socks_port,
    )
}

/// Two-stage benchmark:
/// 1. Latency (TTFB in ms): warm-up + best of 2 lightweight YouTube `generate_204` probes.
/// 2. Speed (Mbps): downloads 8 MiB, discarding the first 512 KB (TCP slow-start & TTFB).
pub(crate) fn measure_path(socks_port: Option<u16>) -> Result<(u32, f64), String> {
    let agent = build_agent(socks_port)?;

    // Stage 1: Warm-up request (establish pooled keep-alive connection where possible).
    let _ = agent
        .get(LATENCY_URL)
        .header("User-Agent", USER_AGENT)
        .header("Cache-Control", "no-cache")
        .call();

    let mut best_lat = u32::MAX;
    for _ in 0..2 {
        let lat_start = Instant::now();
        let _lat_resp = agent
            .get(LATENCY_URL)
            .header("User-Agent", USER_AGENT)
            .header("Cache-Control", "no-cache")
            .call()
            .map_err(|e| format!("latency probe failed: {e}"))?;
        let rtt = lat_start.elapsed().as_millis().min(u32::MAX as u128) as u32;
        if rtt < best_lat {
            best_lat = rtt;
        }
    }
    let latency_ms = best_lat;

    // Stage 2: Sustained 8 MiB throughput test (excluding handshake, TTFB & 512 KB slow-start).
    let nonce = unix_now_secs();
    let speed_url = format!("{SPEED_URL_BASE}&t={nonce}");
    let mut resp = agent
        .get(&speed_url)
        .header("User-Agent", USER_AGENT)
        .header("Cache-Control", "no-cache")
        .call()
        .map_err(|e| format!("speed download failed: {e}"))?;

    let mut reader = resp.body_mut().as_reader();
    let mut buf = vec![0u8; READ_BUF_SIZE];

    let after_headers = Instant::now();
    let mut warmup_bytes: u64 = 0;
    let mut dl_start: Option<Instant> = None;
    let mut measured_bytes: u64 = 0;

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("speed read failed: {e}"))?;
        if n == 0 {
            break;
        }
        if let Some(_start) = dl_start {
            measured_bytes += n as u64;
        } else {
            warmup_bytes += n as u64;
            if warmup_bytes >= WARMUP_DISCARD_BYTES {
                dl_start = Some(Instant::now());
            }
        }
    }

    if measured_bytes+warmup_bytes != 8388608 {return Err(format!("Incomplete benchmark ({} bytes)",measured_bytes+warmup_bytes));}
    let (bytes_for_calc, elapsed_secs) = match dl_start {
        Some(start) if measured_bytes > 0 => {
            (measured_bytes, start.elapsed().as_secs_f64().max(0.001))
        }
        _ => (warmup_bytes, after_headers.elapsed().as_secs_f64().max(0.001)),
    };
    let mbps = (bytes_for_calc as f64 * 8.0) / (elapsed_secs * 1_000_000.0);
    Ok((latency_ms, mbps))
}

/// Runs a real 2-stage Direct vs. SOCKS5 latency & 4 MiB throughput comparison.
pub fn run_youtube_comparison(socks_port: Option<u16>) -> TunnelTestResult {
    let direct = match measure_path(None) {
        Ok(v) => v,
        Err(e) => {
            return TunnelTestResult {
                direct_latency_ms: 0,
                direct_mbps: 0.0,
                tunnel_latency_ms: None,
                tunnel_mbps: None,
                verdict: TestVerdict::Failed,
                detail: format!("Direct test error: {e}"),
            };
        }
    };

    let Some(port) = socks_port else {
        return TunnelTestResult {
            direct_latency_ms: direct.0,
            direct_mbps: direct.1,
            tunnel_latency_ms: None,
            tunnel_mbps: None,
            verdict: TestVerdict::TunnelNotConnected,
            detail: "Tunnel not connected".to_string(),
        };
    };

    match measure_path(Some(port)) {
        Ok((t_lat, t_mbps)) => {
            let tunnel_faster = t_mbps >= direct.1 * 1.10 || t_lat.saturating_add(15) < direct.0;
            let verdict = if tunnel_faster {
                TestVerdict::TunnelFaster
            } else {
                TestVerdict::DirectClean
            };
            let detail = format!(
                "Direct: {}ms / {:.1} Mbps | Tunnel: {}ms / {:.1} Mbps",
                direct.0, direct.1, t_lat, t_mbps
            );
            TunnelTestResult {
                direct_latency_ms: direct.0,
                direct_mbps: direct.1,
                tunnel_latency_ms: Some(t_lat),
                tunnel_mbps: Some(t_mbps),
                verdict,
                detail,
            }
        }
        Err(e) => TunnelTestResult {
            direct_latency_ms: direct.0,
            direct_mbps: direct.1,
            tunnel_latency_ms: None,
            tunnel_mbps: None,
            verdict: TestVerdict::Failed,
            detail: format!("Tunnel test error: {e}"),
        },
    }
}
