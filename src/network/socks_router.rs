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
                let Ok((client, _)) =
                    accepted.inspect_err(|e| log::warn!("Proxy accept failed: {e}"))
                else {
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

async fn proxy_timeout<T, E: std::fmt::Display>(
    duration: Duration,
    operation: impl std::future::Future<Output = Result<T, E>>,
) -> Result<Result<T, E>, tokio::time::error::Elapsed> {
    let result = timeout(duration, operation).await;
    match &result {
        Err(_) => log::warn!("Local proxy handshake timeout after {duration:?}"),
        Ok(Err(e)) => log::warn!("Local proxy connection failed: {e}"),
        Ok(Ok(_)) => {}
    }
    result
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
        let Ok(Ok(mut upstream)) = proxy_timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await
        else {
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
        .await
        .inspect_err(|e| log::warn!("Local proxy relay failed: {e}"));
        return;
    }

    // The embedded listener handles HTTP natively. Inspect only the header for
    // the traffic log; the relay leaves any pipelined TLS bytes untouched.
    match proxy_timeout(
        HANDSHAKE_TIMEOUT,
        fluxway_masque::http_proxy::is_socks5(&client),
    )
    .await
    {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            relay_http(client, upstream_port, traffic_log).await;
            return;
        }
        _ => return,
    }

    // 1. Read SOCKS5 client greeting: VER(1), NMETHODS(1), METHODS(n)
    let greeting = match proxy_timeout(HANDSHAKE_TIMEOUT, read_greeting(&mut client)).await {
        Ok(Ok(g)) => g,
        _ => {
            let _ = client.shutdown().await;
            return;
        }
    };

    // 2. Connect to internal `masque` SOCKS5 port.
    let upstream_opt = if upstream_port > 0 {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_port));
        proxy_timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .ok()
            .and_then(Result::ok)
    } else {
        None
    };

    let Some(mut upstream) = upstream_opt else {
        log::warn!("SOCKS5 proxy upstream unavailable on port {upstream_port}");
        let _ = client.write_all(&[0x05, 0x00]).await;
        if let Ok(Ok((_, cmd, target))) =
            proxy_timeout(HANDSHAKE_TIMEOUT, read_socks5_request(&mut client)).await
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
    let step3 = proxy_timeout(HANDSHAKE_TIMEOUT, async {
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
        match proxy_timeout(HANDSHAKE_TIMEOUT, read_socks5_request(&mut client)).await {
            Ok(Ok(v)) => v,
            _ => {
                let _ = client.shutdown().await;
                return;
            }
        };

    if !matches!(
        proxy_timeout(HANDSHAKE_TIMEOUT, upstream.write_all(&req_bytes)).await,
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
        match proxy_timeout(Duration::from_secs(18), read_socks5_reply(&mut upstream)).await {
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
        proxy_timeout(HANDSHAKE_TIMEOUT, client.write_all(&reply_bytes)).await,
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
        log::warn!("SOCKS5 proxy CONNECT failed: REP={rep:#04x}, reply delivered={send_ok}");
        let _ = client.shutdown().await;
        return;
    }

    // 6. Pure non-blocking 128 KB async bidirectional relay (no TLS inspection, zero-alloc counters).
    let mut counted = CountingStream::new(client, traffic_log);
    let _ =
        copy_bidirectional_with_sizes(&mut counted, &mut upstream, RELAY_BUF_SIZE, RELAY_BUF_SIZE)
            .await
            .inspect_err(|e| log::warn!("Local proxy relay failed: {e}"));
}

async fn relay_http(mut client: TcpStream, port: u16, log: TrafficLog) {
    let Ok(Ok(request)) = proxy_timeout(
        HANDSHAKE_TIMEOUT,
        fluxway_masque::http_proxy::read_request(&mut client),
    )
    .await
    else {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };
    let target = format!("{}:{}", request.host, request.port);
    if port == 0 {
        log::warn!("HTTP proxy upstream unavailable on port 0");
        log.record(target, TrafficStatus::Error);
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }
    let connect = async {
        let mut upstream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        upstream.set_nodelay(true)?;
        upstream.write_all(&request.raw).await?;
        Ok::<_, io::Error>(upstream)
    };
    let Ok(Ok(mut upstream)) = proxy_timeout(CONNECT_TIMEOUT, connect).await else {
        log.record(target, TrafficStatus::Error);
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };
    let is_connect = request.raw.starts_with(b"CONNECT ");
    drop(request);
    if is_connect {
        // Record the embedded CONNECT result immediately, even for long-lived streams.
        let mut prefix = [0; 12];
        if !matches!(
            proxy_timeout(Duration::from_secs(18), upstream.read_exact(&mut prefix)).await,
            Ok(Ok(_))
        ) {
            log.record(target, TrafficStatus::Error);
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return;
        }
        log.record(
            target,
            if &prefix == b"HTTP/1.1 200" {
                TrafficStatus::Tunnel
            } else {
                TrafficStatus::Error
            },
        );
        if client.write_all(&prefix).await.is_err() {
            return;
        }
    } else {
        log.record(target, TrafficStatus::Tunnel);
    }
    let mut counted = CountingStream::new(client, log);
    let _ =
        copy_bidirectional_with_sizes(&mut counted, &mut upstream, RELAY_BUF_SIZE, RELAY_BUF_SIZE)
            .await
            .inspect_err(|e| log::warn!("Local proxy relay failed: {e}"));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn logged_connect_relays_header_and_early_bytes() -> io::Result<()> {
        let backend = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let mut browser = TcpStream::connect(listener.local_addr()?).await?;
        let (client, _) = listener.accept().await?;
        let log = TrafficLog::new();
        let port = Arc::new(AtomicU16::new(backend.local_addr()?.port()));
        let relay = tokio::spawn(handle_client(client, port, log.clone()));
        timeout(Duration::from_secs(3), async {
            let request = b"CONNECT echo.test:443 HTTP/1.1\r\n\r\nearly";
            browser.write_all(request).await?;
            let (mut engine, _) = backend.accept().await?;
            let mut data = vec![0; request.len() - 5];
            engine.read_exact(&mut data).await?;
            assert_eq!(data, &request[..request.len() - 5]);
            let response = b"HTTP/1.1 200 Connection Established\r\n\r\nreply";
            engine.write_all(response).await?;
            let mut early = [0; 5];
            engine.read_exact(&mut early).await?;
            assert_eq!(&early, b"early");
            data.resize(response.len(), 0);
            browser.read_exact(&mut data).await?;
            assert_eq!(data, response);
            drop(engine);
            drop(browser);
            relay.await.unwrap();
            assert_eq!(log.snapshot(false)[0].target, "echo.test:443");
            Ok::<_, io::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn extreme_socks_router_port_flip_and_zero_port_chaos() -> io::Result<()> {
        let backend = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let live_port = backend.local_addr()?.port();
        let backend_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 128];
                    if let Ok(n) = s.read(&mut buf).await {
                        if n > 0 && buf.starts_with(b"CONNECT ") {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await;
                            let mut echo = [0u8; 16];
                            if let Ok(m) = s.read(&mut echo).await {
                                let _ = s.write_all(&echo[..m]).await;
                            }
                        }
                    }
                });
            }
        });

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let listen_addr = listener.local_addr()?;
        let internal_port = Arc::new(AtomicU16::new(0));
        let log = TrafficLog::new();
        log.set_enabled(true);

        let port_bg = Arc::clone(&internal_port);
        let log_bg = log.clone();
        let server = tokio::spawn(async move {
            let mut set = tokio::task::JoinSet::new();
            while let Ok((client, _)) = listener.accept().await {
                let p = Arc::clone(&port_bg);
                let l = log_bg.clone();
                set.spawn(async move { handle_client(client, p, l).await });
            }
        });

        // 1. Blast 40 mixed HTTP CONNECT + SOCKS5 clients while flipping port between 0 and live.
        let mut clients = tokio::task::JoinSet::new();
        for i in 0..40usize {
            let p = Arc::clone(&internal_port);
            clients.spawn(async move {
                p.store(if i % 2 == 0 { 0 } else { live_port }, Ordering::Release);
                let Ok(mut s) = TcpStream::connect(listen_addr).await else {
                    return;
                };
                if i % 3 == 0 {
                    // SOCKS5 client
                    let _ = s.write_all(&[5, 1, 0]).await;
                    let mut g = [0u8; 2];
                    if timeout(Duration::from_millis(500), s.read_exact(&mut g))
                        .await
                        .is_ok()
                    {
                        let _ = s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80]).await;
                        let mut rep = [0u8; 10];
                        let _ = timeout(Duration::from_millis(500), s.read_exact(&mut rep)).await;
                    }
                } else {
                    // HTTP CONNECT client
                    let _ = s
                        .write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
                        .await;
                    let mut resp = [0u8; 64];
                    let _ = timeout(Duration::from_millis(500), s.read(&mut resp)).await;
                }
            });
        }
        while clients.join_next().await.is_some() {}

        // 2. Stabilize on live_port and verify clean HTTP CONNECT echo still works.
        internal_port.store(live_port, Ordering::Release);
        let mut ok_client = TcpStream::connect(listen_addr).await?;
        ok_client
            .write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
            .await?;
        let mut hdr = [0u8; 39];
        timeout(Duration::from_secs(2), ok_client.read_exact(&mut hdr)).await??;
        assert!(hdr.starts_with(b"HTTP/1.1 200"));
        ok_client.write_all(b"chaos-ok").await?;
        let mut out = [0u8; 8];
        timeout(Duration::from_secs(2), ok_client.read_exact(&mut out)).await??;
        assert_eq!(&out, b"chaos-ok");

        server.abort();
        backend_task.abort();
        Ok(())
    }
}
