pub const VERSION: &str = env!("CARGO_PKG_VERSION");
mod cc;
use std::sync::{
    atomic::{AtomicU64, AtomicU8, Ordering},
    Arc,
};
#[derive(Default)]
struct Stats {
    down: AtomicU64,
    up: AtomicU64,
    active: AtomicU8,
    quic: std::sync::Mutex<Option<quinn::Connection>>,
}
pub mod http_proxy;
mod proxy;
mod tls;
mod wire;
use anyhow::{ensure, Context, Result};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    thread,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    H3,
    H2,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Congestion {
    #[default]
    Bbrv3,
    Cubic,
    Reno,
}
impl Congestion {
    pub const ALL: [Self; 3] = [Self::Bbrv3, Self::Cubic, Self::Reno];
}
#[derive(serde::Deserialize)]
pub struct Config {
    private_key: String,
    endpoint_pub_key: String,
    ipv4: Ipv4Addr,
    #[serde(default, deserialize_with = "optional_ip")]
    ipv6: Option<IpAddr>,
    #[serde(rename = "endpoint_v4")]
    pub h3_ip: IpAddr,
    #[serde(default, rename = "endpoint_h2_v4", deserialize_with = "optional_ip")]
    pub h2_ip: Option<IpAddr>,
    #[serde(skip)]
    pub port: u16,
    #[serde(skip)]
    pub remote_port: u16,
    #[serde(skip)]
    pub force: Option<Protocol>,
    #[serde(skip)]
    pub congestion: Option<Congestion>,
}
impl Config {
    pub fn from_json(json: &str, port: u16) -> Result<Self> {
        let mut c: Self = serde_json::from_str(json)?;
        // smoltcp rejects non-unicast interface addresses inside update_ip_addrs.
        ensure!(
            smoltcp::wire::IpAddress::from(c.ipv4).is_unicast(),
            "invalid tunnel IPv4"
        );
        if let Some(ip) = c.ipv6 {
            ensure!(
                ip.is_ipv6() && smoltcp::wire::IpAddress::from(ip).is_unicast(),
                "invalid tunnel IPv6"
            );
        }
        c.port = port;
        c.remote_port = 443;
        Ok(c)
    }
}
pub struct EngineHandle {
    addr: SocketAddr,
    stats: Arc<Stats>,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}
impl EngineHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn quic_rtt(&self) -> Option<Duration> {
        let connection = self.stats.quic.lock().ok()?.clone()?;
        Some(connection.rtt())
    }
    pub fn protocol(&self) -> Option<Protocol> {
        self.worker
            .as_ref()
            .filter(|w| !w.is_finished())
            .and_then(|_| match self.stats.active.load(Ordering::Acquire) {
                3 => Some(Protocol::H3),
                2 => Some(Protocol::H2),
                _ => None,
            })
    }
    pub fn byte_totals(&self) -> (u64, u64) {
        (
            self.stats.down.load(Ordering::Relaxed),
            self.stats.up.load(Ordering::Relaxed),
        )
    }
    pub fn shutdown(mut self) -> Result<()> {
        self.close()
    }
    fn close(&mut self) -> Result<()> {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(w) = self.worker.take() {
            return w.join().map_err(|_| anyhow::anyhow!("engine panicked"))?;
        }
        Ok(())
    }
}
impl Drop for EngineHandle {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

struct CatchUnwind<F>(F);
impl<F: std::future::Future> std::future::Future for CatchUnwind<F> {
    type Output = std::thread::Result<F::Output>;
    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let inner = unsafe { self.map_unchecked_mut(|s| &mut s.0) };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.poll(cx))) {
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(val)) => std::task::Poll::Ready(Ok(val)),
            Err(payload) => std::task::Poll::Ready(Err(payload)),
        }
    }
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

pub fn start(config: Config) -> Result<EngineHandle> {
    let (ready, rx) = std::sync::mpsc::channel();
    let (stop, mut done) = oneshot::channel();
    let stats = Arc::new(Stats::default());
    let shared = stats.clone();
    let worker = thread::Builder::new()
        .name("masque".into())
        .spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || -> Result<()> {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                rt.block_on(async move {
                    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, config.port)).await?;
                    let mut initialized = false;
                    let mut delay = 1;
                    loop {
                        let (tx, out) = mpsc::channel(4096);
                        let (input, rx) = mpsc::channel(4096);
                        let mut jobs = JoinSet::new();
                        let connected = tokio::select! {
                            _ = &mut done => return Ok(()),
                            result = wire::connect(&config, &mut jobs, input, out, &shared) => result,
                        };
                        match connected {
                            Ok((proto, endpoint)) => {
                                log::info!("MASQUE {proto:?} active, local proxy {}", listener.local_addr()?);
                                shared.active.store(
                                    if proto == Protocol::H3 { 3 } else { 2 },
                                    Ordering::Release,
                                );
                                if !initialized {
                                    ready
                                        .send(listener.local_addr()?)
                                        .map_err(|_| anyhow::anyhow!("cancelled"))?;
                                    initialized = true;
                                }
                                delay = 1;
                                let stopping = tokio::select! {
                                    _ = &mut done => true,
                                    result = CatchUnwind(proxy::run(&listener, &config, &shared, tx, rx)) => {
                                        match result {
                                            Ok(Ok(())) => log::error!("{proto:?} proxy exited unexpectedly"),
                                            Ok(Err(e)) => log::error!("{proto:?} proxy stopped with error: {e:#}"),
                                            Err(payload) => log::error!(
                                                "{proto:?} proxy panicked (listener preserved): {}",
                                                panic_payload_message(&*payload)
                                            ),
                                        }
                                        false
                                    }
                                    result = jobs.join_next() => {
                                        match result {
                                            Some(Ok(Ok(()))) => log::warn!("{proto:?} transport task ended"),
                                            Some(Ok(Err(e))) => log::error!("{proto:?} transport failed: {e:#}"),
                                            Some(Err(join_err)) => log::error!("{proto:?} transport task panicked/cancelled: {join_err}"),
                                            None => log::warn!("{proto:?} transport set empty"),
                                        }
                                        false
                                    }
                                };
                                shared.active.store(0, Ordering::Release);
                                if let Ok(mut guard) = shared.quic.lock() {
                                    guard.take();
                                }
                                // Flush CONNECTION_CLOSE before dropping the UDP socket on reconnect.
                                if let Some(ep) = endpoint {
                                    ep.close(0u32.into(), b"disconnect");
                                    let _ = timeout(Duration::from_millis(300), ep.wait_idle()).await;
                                }
                                if stopping {
                                    jobs.shutdown().await;
                                    return Ok(());
                                }
                            }
                            Err(e) if !initialized => return Err(e),
                            Err(e) => log::warn!("MASQUE reconnect failed: {e:#}"),
                        }
                        jobs.shutdown().await;
                        log::info!("MASQUE reconnect in {delay}s");
                        tokio::select! {
                            _ = &mut done => return Ok(()),
                            _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
                        }
                        delay = (delay * 2).min(20);
                    }
                })
            }));
            match outcome {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => {
                    log::error!("MASQUE engine worker terminated with error: {e:#}");
                    Err(e)
                }
                Err(payload) => {
                    let msg = panic_payload_message(&*payload);
                    log::error!("MASQUE engine worker panicked: {msg}");
                    Err(anyhow::anyhow!("MASQUE engine panicked: {msg}"))
                }
            }
        })?;
    match rx.recv() {
        Ok(addr) => Ok(EngineHandle {
            addr,
            stats,
            stop: Some(stop),
            worker: Some(worker),
        }),
        Err(_) => {
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("startup panic"))??;
            anyhow::bail!("startup failed")
        }
    }
}

fn optional_ip<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<IpAddr>, D::Error> {
    use serde::Deserialize;
    Option::<String>::deserialize(d)?
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().map_err(serde::de::Error::custom))
        .transpose()
}
#[cfg(test)]
mod tests;
