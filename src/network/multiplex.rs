use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{copy_bidirectional_with_sizes, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::network::runtime::network_runtime;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const RELAY_BUF_SIZE: usize = 256 * 1024;

/// High-throughput async Tokio round-robin forwarder used when `multiplex > 1`
/// to distribute SOCKS5 connections across 2–4 embedded MASQUE workers with 128 KB buffers.
pub struct MultiplexForwarder {
    stop_flag: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}

impl MultiplexForwarder {
    pub fn start(public_port: u16, backend_ports: Vec<u16>) -> Result<Self, String> {
        if backend_ports.is_empty() {
            return Err("MultiplexForwarder requires at least one backend port".to_string());
        }

        let rt = network_runtime()?;
        let std_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, public_port))
            .map_err(|e| format!("Failed to bind multiplex port {public_port}: {e}"))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking failed: {e}"))?;

        let listener = {
            let _guard = rt.enter();
            TcpListener::from_std(std_listener)
                .map_err(|e| format!("Tokio TcpListener::from_std failed: {e}"))?
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);
        let rr = Arc::new(AtomicUsize::new(0));
        let backends = Arc::new(backend_ports);

        let task = rt.spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let accepted = tokio::select! {
                result=listener.accept()=>result,
                Some(_)=connections.join_next(), if !connections.is_empty()=>continue,
                };
                let Ok((client, _)) =
                    accepted.inspect_err(|e| log::warn!("Multiplex proxy accept failed: {e}"))
                else {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                };
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let b = Arc::clone(&backends);
                let counter = Arc::clone(&rr);
                connections.spawn(async move {
                    relay_connection(client, &b, &counter).await;
                });
            }
        });

        Ok(Self {
            stop_flag,
            task: Some(task),
        })
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl Drop for MultiplexForwarder {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn relay_connection(mut client: TcpStream, backends: &[u16], rr: &AtomicUsize) {
    let start_idx = rr.fetch_add(1, Ordering::Relaxed) % backends.len();
    let mut upstream_opt = None;

    for offset in 0..backends.len() {
        let port = backends[(start_idx + offset) % backends.len()];
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                upstream_opt = Some(stream);
                break;
            }
            Ok(Err(e)) => log::warn!("Proxy backend {addr} connection failed: {e}"),
            Err(_) => log::warn!("Proxy backend {addr} connect timeout"),
        }
    }

    let Some(mut upstream) = upstream_opt else {
        let _ = client.shutdown().await;
        return;
    };

    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let _ =
        copy_bidirectional_with_sizes(&mut client, &mut upstream, RELAY_BUF_SIZE, RELAY_BUF_SIZE)
            .await
            .inspect_err(|e| log::warn!("Proxy backend relay failed: {e}"));
}
