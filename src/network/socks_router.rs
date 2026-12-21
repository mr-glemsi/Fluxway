use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{
    copy_bidirectional_with_sizes, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::network::ports::allocate_port;
use crate::network::runtime::network_runtime;
use crate::network::traffic_log::{TrafficLog, TrafficStatus};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const RELAY_BUF_SIZE: usize = 256 * 1024;

/// High-throughput async Tokio SOCKS5 router that decouples the browser/PAC-facing
/// `public_port` from `masque`'s internal dynamic port (`Arc<AtomicU16>`).
/// Performs ZERO local DNS resolution and ZERO TLS inspection: reads only the RFC 1928
/// `CONNECT` target (`host:port`) verbatim, then relays with 128 KB async buffers.
pub struct SocksRouter {
    public_port: u16,
    stop_flag: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}

impl SocksRouter {
    pub fn start(
        preferred_port: u16,
        internal_port: Arc<AtomicU16>,
        traffic_log: TrafficLog,
    ) -> Result<Self, String> {
        let rt = network_runtime()?;
        let mut port = allocate_port(preferred_port)?;
        let listener = match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(l) => l,
            Err(_) => {
                port = allocate_port(0)?;
                std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
                    .map_err(|e| format!("Failed to bind SOCKS router on port {port}: {e}"))?
            }
        };
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking failed: {e}"))?;

        let tokio_listener = {
            let _guard = rt.enter();
            TcpListener::from_std(listener)
                .map_err(|e| format!("Tokio TcpListener::from_std failed: {e}"))?
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);

        let task = rt.spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let accepted = tokio::select! {
                result=tokio_listener.accept()=>result,
                Some(_)=connections.join_next(), if !connections.is_empty()=>continue,
                };
                let Ok((client, _)) = accepted else {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                };
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let ip_ref = Arc::clone(&internal_port);
                let log_ref = traffic_log.clone();
                connections.spawn(async move {
                    handle_client(client, ip_ref, log_ref).await;
                });
            }
        });

        Ok(Self {
            public_port: port,
            stop_flag,
            task: Some(task),
        })
    }

    pub fn public_port(&self) -> u16 {
        self.public_port
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl Drop for SocksRouter {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn handle_client(
    mut client: TcpStream,
    internal_port: Arc<AtomicU16>,
    traffic_log: TrafficLog,
) {
    let upstream_port = internal_port.load(Ordering::Acquire);
    let _ = client.set_nodelay(true);

    // Zero-parse fast path if logging happens to be toggled off while router is still winding down.
    if !traffic_log.is_enabled() {
        if upstream_port == 0 {
            let _ = client.shutdown().await;
            return;
        }
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_port));
        let Ok(Ok(mut upstream)) = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await else {
            let _ = client.shutdown().await;
            return;
        };
        let _ = upstream.set_nodelay(true);
        let mut counted = CountingStream::new(client, traffic_log);
        let _ = copy_bidirectional_with_sizes(
            &mut counted,
            &mut upstream,
            RELAY_BUF_SIZE,
            RELAY_BUF_SIZE,
        )
        .await;
        return;
    }

    // 1. Read SOCKS5 client greeting: VER(1), NMETHODS(1), METHODS(n)
    let greeting = match timeout(HANDSHAKE_TIMEOUT, read_greeting(&mut client)).await {
        Ok(Ok(g)) => g,
        _ => {
            let _ = client.shutdown().await;
            return;
        }
    };

    // 2. Connect to internal `masque` SOCKS5 port.
    let upstream_opt = if upstream_port > 0 {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_port));
        timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .ok()
            .and_then(Result::ok)
    } else {
        None
    };

    let Some(mut upstream) = upstream_opt else {
        let _ = client.write_all(&[0x05, 0x00]).await;
        if let Ok(Ok((_, cmd, target))) =
            timeout(HANDSHAKE_TIMEOUT, read_socks5_request(&mut client)).await
        {
            if cmd == 0x01 || cmd == 0x03 {
                traffic_log.record(target, TrafficStatus::Error);
            }
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        }
        let _ = client.shutdown().await;
        return;
    };

    let _ = upstream.set_nodelay(true);

    // 3. Forward greeting verbatim and relay method selection.
    let mut method_sel = [0u8; 2];
    let step3 = timeout(HANDSHAKE_TIMEOUT, async {
        upstream.write_all(&greeting).await?;
        upstream.read_exact(&mut method_sel).await?;
        client.write_all(&method_sel).await?;
        Ok::<(), io::Error>(())
    })
    .await;
    if !matches!(step3, Ok(Ok(()))) || method_sel[1] == 0xFF {
        let _ = client.shutdown().await;
        return;
    }

    // 4. Parse RFC 1928 request target verbatim (NO local DNS resolution for ATYP=0x03).
    let (req_bytes, cmd, target) =
        match timeout(HANDSHAKE_TIMEOUT, read_socks5_request(&mut client)).await {
            Ok(Ok(v)) => v,
            _ => {
                let _ = client.shutdown().await;
                return;
            }
        };

    if !matches!(
        timeout(HANDSHAKE_TIMEOUT, upstream.write_all(&req_bytes)).await,
        Ok(Ok(()))
    ) {
        if cmd == 0x01 || cmd == 0x03 {
            traffic_log.record(target, TrafficStatus::Error);
        }
        let _ = client.shutdown().await;
        return;
    }

    // 5. Read upstream reply verbatim and forward to client.
    let (reply_bytes, rep) =
        match timeout(HANDSHAKE_TIMEOUT, read_socks5_reply(&mut upstream)).await {
            Ok(Ok(v)) => v,
            _ => {
                if cmd == 0x01 || cmd == 0x03 {
                    traffic_log.record(target, TrafficStatus::Error);
                }
                let _ = client.shutdown().await;
                return;
            }
        };
    let send_ok = matches!(
        timeout(HANDSHAKE_TIMEOUT, client.write_all(&reply_bytes)).await,
        Ok(Ok(()))
    );

    if cmd == 0x01 || cmd == 0x03 {
        let status = if rep == 0x00 && send_ok {
            TrafficStatus::Tunnel
        } else {
            TrafficStatus::Error
        };
        traffic_log.record(target, status);
    }

    if rep != 0x00 || !send_ok {
        let _ = client.shutdown().await;
        return;
    }

    // 6. Pure non-blocking 128 KB async bidirectional relay (no TLS inspection, zero-alloc counters).
    let mut counted = CountingStream::new(client, traffic_log);
    let _ =
        copy_bidirectional_with_sizes(&mut counted, &mut upstream, RELAY_BUF_SIZE, RELAY_BUF_SIZE)
            .await;
}

/// Thin zero-allocation wrapper around the client `TcpStream` that records exact
/// upload (client -> tunnel) and download (tunnel -> client) byte totals with `Relaxed` atomics.
struct CountingStream {
    inner: TcpStream,
    log: TrafficLog,
}

impl CountingStream {
    fn new(inner: TcpStream, log: TrafficLog) -> Self {
        Self { inner, log }
    }
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = res {
            let delta = buf.filled().len().saturating_sub(before);
            if delta > 0 {
                self.log.add_up_bytes(delta as u64);
            }
        }
        res
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            if n > 0 {
                self.log.add_down_bytes(n as u64);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn read_greeting(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 version",
        ));
    }
    let nmethods = head[1] as usize;
    let mut buf = Vec::with_capacity(2 + nmethods);
    buf.extend_from_slice(&head);
    if nmethods > 0 {
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;
        buf.extend_from_slice(&methods);
    }
    Ok(buf)
}

/// Reads an RFC 1928 SOCKS5 request verbatim without resolving hostnames locally.
async fn read_socks5_request(stream: &mut TcpStream) -> io::Result<(Vec<u8>, u8, String)> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 version",
        ));
    }
    let cmd = head[1];
    let atyp = head[3];
    let mut raw = Vec::with_capacity(32);
    raw.extend_from_slice(&head);

    let host = match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            raw.extend_from_slice(&ip);
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            raw.push(len_buf[0]);
            let mut domain = vec![0u8; len_buf[0] as usize];
            stream.read_exact(&mut domain).await?;
            raw.extend_from_slice(&domain);
            String::from_utf8_lossy(&domain).into_owned()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            raw.extend_from_slice(&ip);
            format!("[{}]", Ipv6Addr::from(ip))
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported SOCKS5 ATYP",
            ));
        }
    };

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    raw.extend_from_slice(&port_buf);
    let port = u16::from_be_bytes(port_buf);
    Ok((raw, cmd, format!("{host}:{port}")))
}

async fn read_socks5_reply(stream: &mut TcpStream) -> io::Result<(Vec<u8>, u8)> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    let rep = head[1];
    let atyp = head[3];
    let mut raw = Vec::with_capacity(24);
    raw.extend_from_slice(&head);

    match atyp {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            raw.push(len_buf[0]);
            let mut rest = vec![0u8; len_buf[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported SOCKS5 reply ATYP",
            ));
        }
    }

    Ok((raw, rep))
}
