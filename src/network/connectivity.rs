use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use std::time::{Duration, Instant};

use crate::core::logger::Logger;

const PROBE_HOSTS: &[(Ipv4Addr, u16)] = &[
    (Ipv4Addr::new(1, 1, 1, 1), 443),
    (Ipv4Addr::new(8, 8, 8, 8), 443),
];

/// Fast non-privileged check for active internet connectivity.
pub fn is_network_ready() -> bool {
    let timeout = Duration::from_millis(1500);
    for &(ip, port) in PROBE_HOSTS {
        let addr = SocketAddr::from((ip, port));
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}

/// Smart Boot: waits silently with gentle backoff until an active network interface is ready
/// or `cancel` is signalled. Returns `true` when network became ready, `false` if cancelled.
pub fn wait_for_network(cancelled: impl Fn() -> bool, logger: &Logger) -> bool {
    if is_network_ready() {
        return true;
    }

    logger.info("Smart Boot: waiting for active network...");
    let backoffs = [1u64, 2, 3, 5];
    let mut step = 0usize;

    while !cancelled() {
        let secs = backoffs[step.min(backoffs.len() - 1)];
        step = step.saturating_add(1);

        let ticks = secs * 10;
        for _ in 0..ticks {
            if cancelled() {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        if is_network_ready() {
            logger.info("Smart Boot: network is ready.");
            return true;
        }
    }
    false
}

/// Performs a real RFC 1928 SOCKS5 greeting + CONNECT to `www.youtube.com:443`
/// through `127.0.0.1:<socks_port>`, returning elapsed CONNECT time in milliseconds.
/// Dropping this future closes the local socket, including during a pending read.
pub async fn probe_socks5_health(socks_port: u16, timeout: Duration) -> Result<u32, String> {
    tokio::time::timeout(timeout, probe(socks_port))
        .await
        .map_err(|_| format!("SOCKS5 CONNECT timed out after {}s", timeout.as_secs()))?
}

async fn probe(socks_port: u16) -> Result<u32, String> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
    let start = Instant::now();

    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("SOCKS5 connect: {e}"))?;
    let _ = stream.set_nodelay(true);

    // Greeting: VER=5, NMETHODS=1, METHOD=NO_AUTH(0)
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| format!("SOCKS5 greeting write: {e}"))?;
    let mut greeting_resp = [0u8; 2];
    stream
        .read_exact(&mut greeting_resp)
        .await
        .map_err(|e| format!("SOCKS5 greeting read: {e}"))?;
    if greeting_resp != [0x05, 0x00] {
        return Err(format!("SOCKS5 rejected greeting: {greeting_resp:?}"));
    }

    // CONNECT www.youtube.com:443 (ATYP=0x03 domain name)
    let host = b"www.youtube.com";
    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
    req.extend_from_slice(host);
    req.extend_from_slice(&443u16.to_be_bytes());
    stream
        .write_all(&req)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT write: {e}"))?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT read: {e}"))?;
    if head[0] != 0x05 {
        return Err(format!("SOCKS5 bad reply version: {}", head[0]));
    }
    if head[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT failed (REP=0x{:02x})", head[1]));
    }

    // Drain remaining bound address bytes cleanly.
    let skip_len = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| format!("SOCKS5 reply: {e}"))?;
            len_buf[0] as usize + 2
        }
        _ => return Err("Invalid SOCKS5 address type".into()),
    };
    if skip_len > 0 {
        let mut sink = vec![0u8; skip_len];
        stream
            .read_exact(&mut sink)
            .await
            .map_err(|e| format!("SOCKS5 reply: {e}"))?;
    }

    let rtt_ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
    Ok(rtt_ms)
}
