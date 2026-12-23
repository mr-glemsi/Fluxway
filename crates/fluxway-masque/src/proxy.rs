use super::*;
use bytes::{Bytes, BytesMut};
use smoltcp::{
    iface::{Interface, SocketHandle, SocketSet},
    phy::{self, Device},
    socket::{dns, tcp},
    time::Instant,
    wire::{DnsQueryType, HardwareAddress, IpAddress, IpCidr},
};
use std::io::ErrorKind;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const MAX_ACK_COALESCE_BYTES: u32 = 32_768;

fn pure_ipv4_tcp_ack(packet: &[u8]) -> Option<([u8; 4], u16, u16, u32, u32)> {
    let ip = packet.get(2..)?;
    if ip.len() != 40 || ip[0] != 0x45 || ip[9] != 6 || (ip[32] >> 4) != 5 || ip[33] != 0x10 {
        return None;
    }
    let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
    let src_port = u16::from_be_bytes([ip[20], ip[21]]);
    let dst_port = u16::from_be_bytes([ip[22], ip[23]]);
    let seq = u32::from_be_bytes([ip[24], ip[25], ip[26], ip[27]]);
    let ack = u32::from_be_bytes([ip[28], ip[29], ip[30], ip[31]]);
    Some((dst_ip, src_port, dst_port, seq, ack))
}

/// Returns `(dst_port, tcp_payload_len)` for incoming IPv4/IPv6 TCP segments carrying payload.
/// Used to preserve RX buffer headroom against smoltcp 0.12.0's `last_scaled_window` underflow.
fn tcp_payload_dst_port(packet: &[u8]) -> Option<(u16, usize)> {
    let version = packet.first()? >> 4;
    let (ip_hdr, total_len) = match version {
        4 => {
            if packet.len() < 40 || packet[9] != 6 {
                return None;
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl + 20 {
                return None;
            }
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]])).min(packet.len());
            (ihl, total)
        }
        6 => {
            if packet.len() < 60 || packet[6] != 6 {
                return None;
            }
            let plen = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            (40, (40 + plen).min(packet.len()))
        }
        _ => return None,
    };
    let tcp = packet.get(ip_hdr..total_len)?;
    if tcp.len() < 20 {
        return None;
    }
    let tcp_hdr = usize::from(tcp[12] >> 4) * 4;
    if tcp_hdr < 20 || tcp.len() <= tcp_hdr {
        return None;
    }
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    Some((dst_port, tcp.len() - tcp_hdr))
}

fn push_coalesced(pending: &mut Vec<Bytes>, packet: Bytes) {
    if let Some((dst_ip, src_port, dst_port, seq, ack)) = pure_ipv4_tcp_ack(&packet) {
        for prev in pending.iter_mut().rev().take(16) {
            if let Some((p_ip, p_sp, p_dp, p_seq, p_ack)) = pure_ipv4_tcp_ack(prev) {
                if p_ip == dst_ip && p_sp == src_port && p_dp == dst_port && p_seq == seq {
                    let delta = ack.wrapping_sub(p_ack);
                    if delta > 0 && delta <= MAX_ACK_COALESCE_BYTES {
                        *prev = packet;
                        return;
                    }
                    break;
                }
            }
        }
    }
    pending.push(packet);
}

/// Returns true for DNS (UDP/53) and TCP handshake/control segments (SYN/FIN/RST or pure ACK)
/// so new connects and probes are never queued behind bulk upload frames.
fn is_control_tx_packet(packet: &[u8]) -> bool {
    let Some(ip) = packet.get(2..) else {
        return false;
    };
    let Some(version) = ip.first().map(|b| b >> 4) else {
        return false;
    };
    let (proto, l4) = match version {
        4 => {
            if ip.len() < 20 {
                return false;
            }
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ihl < 20 || ip.len() < ihl {
                return false;
            }
            (ip[9], &ip[ihl..])
        }
        6 => {
            if ip.len() < 40 {
                return false;
            }
            (ip[6], &ip[40..])
        }
        _ => return false,
    };
    match proto {
        17 => {
            if l4.len() < 8 {
                return false;
            }
            let src = u16::from_be_bytes([l4[0], l4[1]]);
            let dst = u16::from_be_bytes([l4[2], l4[3]]);
            src == 53 || dst == 53
        }
        6 => {
            if l4.len() < 20 {
                return false;
            }
            let flags = l4[13];
            let hdr = usize::from(l4[12] >> 4) * 4;
            // SYN, FIN, RST, or zero-payload ACK
            (flags & 0x07) != 0 || l4.len() <= hdr
        }
        _ => false,
    }
}

struct Link {
    input: std::collections::VecDeque<bytes::Bytes>,
    output: mpsc::Sender<Bytes>,
    pending_tx: Vec<Bytes>,
    scratch: BytesMut,
}
impl Link {
    fn flush(&mut self) {
        if self.pending_tx.is_empty() {
            return;
        }
        // Prioritize control packets (SYN, DNS, ACKs) ahead of bulk data.
        let mut deferred = Vec::new();
        let mut control = Vec::new();
        let mut bulk = Vec::new();
        for packet in self.pending_tx.drain(..) {
            if is_control_tx_packet(&packet) {
                control.push(packet);
            } else {
                bulk.push(packet);
            }
        }
        for packet in control.into_iter().chain(bulk) {
            if let Err(tokio::sync::mpsc::error::TrySendError::Full(pkt)) = self.output.try_send(packet) {
                deferred.push(pkt);
            }
        }
        self.pending_tx = deferred;
    }
}
struct Rx(bytes::Bytes);
struct Tx<'a>(&'a mut Vec<Bytes>, &'a mut BytesMut);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        // Reserve quarter stream ID and context ID in the original allocation.
        // Split immutable datagrams from a slab instead of allocating every TCP ACK.
        if self.1.capacity() < len + 2 {
            *self.1 = BytesMut::with_capacity((32 * 1024).max(len + 2));
        }
        self.1.resize(len + 2, 0);
        let mut packet = self.1.split();
        let r = f(&mut packet[2..]);
        push_coalesced(self.0, packet.freeze());
        r
    }
}
impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> phy::DeviceCapabilities {
        let mut c = phy::DeviceCapabilities::default();
        c.medium = phy::Medium::Ip;
        c.max_transmission_unit = 1280;
        c
    }
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        // Reserve headroom in `output` so socket_egress can always emit TCP ACKs.
        let headroom = (self.output.max_capacity() / 16).min(64);
        if self.output.capacity() <= self.pending_tx.len() + headroom {
            return None;
        }
        Some((Rx(self.input.pop_front()?), Tx(&mut self.pending_tx, &mut self.scratch)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        if self.output.capacity() <= self.pending_tx.len() {
            return None;
        }
        Some(Tx(&mut self.pending_tx, &mut self.scratch))
    }
}
fn reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

// Only while waiting for CONNECT. The stack already polls pending work,
// so a nonblocking peek needs no separate wakeup or per-client task.
// Leave pipelined application bytes untouched for Flow::pump.
fn connect_cancelled(client: &TcpStream) -> bool {
    use std::task::{Context, Poll, Waker};
    let mut byte = [0];
    let mut buf = tokio::io::ReadBuf::new(&mut byte);
    matches!(
        client.poll_peek(&mut Context::from_waker(Waker::noop()), &mut buf),
        Poll::Ready(Ok(0) | Err(_))
    )
}

enum Target {
    Ip(IpAddress),
    Name(String),
}
enum LocalProtocol {
    Socks,
    Connect,
    Http(Bytes),
}

struct Client {
    bulk_target: Option<String>,
    tcp_started: Option<std::time::Instant>,
    stream: TcpStream,
    protocol: LocalProtocol,
}

impl Client {
    fn fail(&self, code: u8, reason: &str) {
        let protocol = if matches!(self.protocol, LocalProtocol::Socks) {
            "SOCKS5"
        } else {
            "HTTP"
        };
        log::warn!("{protocol} proxy connection failed: {reason} (REP={code:#04x})");
        match self.protocol {
            LocalProtocol::Socks => {
                let _ = self.stream.try_write(&reply(code));
            }
            _ => {
                let _ = self
                    .stream
                    .try_write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
            }
        }
    }

    fn success(&self) -> &'static [u8] {
        match self.protocol {
            LocalProtocol::Socks => &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            LocalProtocol::Connect => b"HTTP/1.1 200 Connection Established\r\n\r\n",
            LocalProtocol::Http(_) => &[],
        }
    }

    fn read_payload(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let LocalProtocol::Http(request) = &mut self.protocol {
            // Connection: close asks the origin to finish the response. Sending
            // FIN here would start Flow's 30-second half-close timer mid-download.
            if request.is_empty() {
                return match self.stream.try_read(&mut [0; 1]) {
                    Ok(0) => Ok(0),
                    Ok(_) => Err(ErrorKind::InvalidData.into()),
                    Err(error) => Err(error),
                };
            }
            let n = buf.len().min(request.len());
            buf[..n].copy_from_slice(&request.split_to(n));
            return Ok(n);
        }
        self.stream.try_read(buf)
    }
}

async fn negotiate(mut s: TcpStream) -> Result<(Client, Target, u16)> {
    s.set_nodelay(true)?;
    if !http_proxy::is_socks5(&s).await? {
        let request = match http_proxy::read_request(&mut s).await {
            Ok(request) => request,
            Err(err) => {
                s.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await?;
                return Err(err);
            }
        };
        let target = match request.host.parse::<IpAddr>() {
            Ok(ip) => Target::Ip(ip.into()),
            Err(_) => Target::Name(request.host),
        };
        let protocol = match request.forward {
            Some(bytes) => LocalProtocol::Http(bytes.into()),
            None => LocalProtocol::Connect,
        };
        return Ok((
            Client {
                bulk_target: None,
                tcp_started: None,
                stream: s,
                protocol,
            },
            target,
            request.port,
        ));
    }
    ensure!(s.read_u8().await? == 5, "SOCKS version");
    let mut methods = vec![0; s.read_u8().await? as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 255]).await?;
        anyhow::bail!("no supported method")
    }
    s.write_all(&[5, 0]).await?;
    let mut header = [0; 4];
    s.read_exact(&mut header).await?;
    if header[..3] != [5, 1, 0] {
        s.write_all(&reply(7)).await?;
        anyhow::bail!("CONNECT only")
    }
    let target = match header[3] {
        1 => Target::Ip(IpAddress::Ipv4(s.read_u32().await?.into())),
        4 => Target::Ip(IpAddress::Ipv6(s.read_u128().await?.into())),
        3 => {
            let mut name = vec![0; s.read_u8().await? as usize];
            s.read_exact(&mut name).await?;
            Target::Name(String::from_utf8(name)?)
        }
        _ => {
            s.write_all(&reply(8)).await?;
            anyhow::bail!("IPv4 only")
        }
    };
    let port = s.read_u16().await?;
    Ok((
        Client {
            bulk_target: None,
            tcp_started: None,
            stream: s,
            protocol: LocalProtocol::Socks,
        },
        target,
        port,
    ))
}
const DEFAULT_RX: usize = 384 * 1024;
const TX_SIZE: usize = 256 * 1024;
const SCALE_RETRIES: u8 = 2;
const BULK_RX: usize = 4 << 20;
const MAX_BULK: usize = 6;
const MAX_OTHER_BULK: usize = 2;
const MEDIA_RX: usize = 1 << 20;
const MAX_MEDIA_OVERFLOW: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RxClass {
    Media,
    Metadata,
    Other,
}

impl RxClass {
    fn for_name(name: &str) -> Self {
        let host = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let matches_domain = |domain: &str| {
            host == domain
                || host
                    .strip_suffix(domain)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        };
        // speed_test.rs downloads from Cloudflare and only probes latency on YouTube.
        if host == "speed.cloudflare.com"
            || matches_domain("googlevideo.com")
            || matches_domain("gvt1.com")
        {
            Self::Media
        } else if [
            "youtube.com",
            "youtu.be",
            "youtube-nocookie.com",
            "googleapis.com",
            "ytimg.com",
            "ggpht.com",
            "gstatic.com",
        ]
        .into_iter()
        .any(matches_domain)
        {
            Self::Metadata
        } else {
            Self::Other
        }
    }
}

// smoltcp fixes the window scale at creation. Count concurrent SYNs for
// different A records of the same SOCKS request as separate sockets.
#[derive(Default)]
struct RxPool {
    bulk: Vec<(SocketHandle, RxClass)>,
    overflow: Vec<SocketHandle>,
}

impl RxPool {
    fn add(&mut self, sockets: &mut SocketSet<'_>, class: RxClass) -> SocketHandle {
        let capacity = match class {
            RxClass::Metadata => 256 << 10,
            RxClass::Other
                if self
                    .bulk
                    .iter()
                    .filter(|(_, c)| *c == RxClass::Other)
                    .count()
                    >= MAX_OTHER_BULK =>
            {
                DEFAULT_RX
            }
            _ if self.bulk.len() < MAX_BULK => BULK_RX,
            RxClass::Media if self.overflow.len() < MAX_MEDIA_OVERFLOW => MEDIA_RX,
            _ => DEFAULT_RX,
        };
        let buf = |size| tcp::SocketBuffer::new(vec![0; size]);
        let handle = sockets.add(tcp::Socket::new(buf(capacity), buf(TX_SIZE)));
        match capacity {
            BULK_RX => self.bulk.push((handle, class)),
            MEDIA_RX => self.overflow.push(handle),
            _ => {}
        }
        handle
    }

    fn remove(&mut self, sockets: &mut SocketSet<'_>, handle: SocketHandle) {
        sockets.remove(handle);
        self.bulk.retain(|&(id, _)| id != handle);
        self.overflow.retain(|&id| id != handle);
    }
}

// Avoid issuing a whole browser burst of SYNs in a single QUIC flight.
// This limits setup only. Established streams share the normal ACK clock.
const SYN_BATCH: usize = 5;
const SYN_INTERVAL: Duration = Duration::from_millis(35);
// Read only SYN-ACK options. smoltcp still validates and accepts the handshake;
// a window scale of zero is a valid offer and differs from an absent option.
fn syn_scale(packet: &[u8]) -> Option<(u16, bool)> {
    use smoltcp::wire::{Ipv4Packet, TcpPacket, TcpRepr};
    if packet.get(9) != Some(&6) || packet.first()? >> 4 != 4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.payload().get(13)? & 0x12 != 0x12 {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    let repr = TcpRepr::parse(
        &tcp,
        &ip.src_addr().into(),
        &ip.dst_addr().into(),
        &Default::default(),
    )
    .ok()?;
    Some((repr.dst_port, repr.window_scale.is_some()))
}

fn dial(
    pool: &mut RxPool,
    sockets: &mut SocketSet<'_>,
    iface: &mut Interface,
    next_port: &mut u16,
    class: RxClass,
    addr: IpAddress,
    port: u16,
) -> Option<SocketHandle> {
    let handle = pool.add(sockets, class);
    let socket = sockets.get_mut::<tcp::Socket>(handle);
    socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(Some(smoltcp::time::Duration::from_millis(2)));
    *next_port = next_port.checked_add(1).unwrap_or(49152);
    if socket
        .connect(iface.context(), (addr, port), *next_port)
        .is_err()
    {
        pool.remove(sockets, handle);
        return None;
    }
    Some(handle)
}
const MAX_SYN_RETRIES: u8 = 4;
const FAST_SYN_RETRY_MS: u64 = 300;
const PUMP_SLICE_BYTES: usize = 256 * 1024;

struct Flow {
    retry_pending: bool,
    scale_attempts: u8,
    syn_retries: u8,
    syn_ms: Option<u128>,
    low_rx_logged: bool,
    scale_trial: Option<(SocketHandle, std::time::Instant)>,
    class: RxClass,
    original: Option<SocketHandle>,
    alternatives: std::vec::IntoIter<IpAddress>,
    target_addr: IpAddress,
    port: u16,
    client: Client,
    handle: SocketHandle,
    started: std::time::Instant,
    last_dial: std::time::Instant,
    sent: Option<usize>,
    closing: Option<std::time::Instant>,
}
impl Flow {
    fn pump(&mut self, s: &mut tcp::Socket, stats: &Stats, active_flows: usize) -> bool {
        if !s.is_active() && self.sent.is_none() && !s.can_recv() {
            return false;
        }
        if self
            .closing
            .is_some_and(|time| time.elapsed() > Duration::from_secs(30))
        {
            s.abort();
            return false;
        }
        if let Some(sent) = self.sent {
            if self.started.elapsed() > Duration::from_secs(15) || !s.is_active() {
                self.client.fail(
                    5,
                    if s.is_active() {
                        "TCP CONNECT timeout after 15s"
                    } else {
                        "TCP connection closed during CONNECT"
                    },
                );
                return false;
            }
            if s.state() == tcp::State::SynSent {
                return true;
            }
            let response = self.client.success();
            if sent < response.len() {
                match self.client.stream.try_write(&response[sent..]) {
                    Ok(0) => return false,
                    Ok(n) if sent + n < response.len() => {
                        self.sent = Some(sent + n);
                        return true;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return true,
                    Err(_) => return false,
                }
            }
            if let Some(start) = self.client.tcp_started.take() {
                let elapsed = start.elapsed();
                let syn_ms = self.syn_ms.unwrap_or(elapsed.as_millis());
                if elapsed >= Duration::from_millis(500) {
                    log::info!(
                        "In-tunnel TCP CONNECT took {} ms after DNS (syn_ms={}, syn_retries={}, wscale_retries={}, active_flows={})",
                        elapsed.as_millis(),
                        syn_ms,
                        self.syn_retries,
                        self.scale_attempts,
                        active_flows
                    );
                }
            }
            self.sent = None;
        }
        if !self.low_rx_logged && s.recv_capacity() - s.recv_queue() <= u16::MAX as usize {
            if let Some(host) = &self.client.bulk_target {
                log::warn!(
                    "{host} TCP low RX space: {} bytes free of {}",
                    s.recv_capacity() - s.recv_queue(),
                    s.recv_capacity()
                );
                self.low_rx_logged = true;
            }
        }
        let mut rx_budget = PUMP_SLICE_BYTES;
        while s.can_recv() && rx_budget > 0 {
            let mut failed = false;
            let mut wrote = 0usize;
            let _ = s.recv(|buf| match self.client.stream.try_write(buf) {
                Ok(n) => {
                    wrote = n;
                    stats.down.fetch_add(n as u64, Ordering::Relaxed);
                    (n, ())
                }
                Err(e) => {
                    failed = e.kind() != ErrorKind::WouldBlock;
                    if failed {
                        log::warn!("Proxy downstream write failed: {e}");
                    }
                    (0, ())
                }
            });
            if failed {
                s.abort();
                return false;
            }
            if wrote == 0 {
                break;
            }
            rx_budget = rx_budget.saturating_sub(wrote);
        }
        let mut tx_budget = PUMP_SLICE_BYTES;
        while s.can_send() && tx_budget > 0 {
            let mut end = false;
            let mut reset = false;
            let mut read = 0usize;
            let _ = s.send(|buf| match self.client.read_payload(buf) {
                Ok(n) => {
                    read = n;
                    stats.up.fetch_add(n as u64, Ordering::Relaxed);
                    end = n == 0;
                    (n, ())
                }
                Err(e) => {
                    reset = e.kind() != ErrorKind::WouldBlock;
                    if reset {
                        log::warn!("Proxy upstream read failed: {e}");
                    }
                    (0, ())
                }
            });
            if reset {
                s.abort();
                return false;
            }
            if end {
                self.closing = Some(std::time::Instant::now());
                s.close();
                break;
            }
            if read == 0 {
                break;
            }
            tx_budget = tx_budget.saturating_sub(read);
        }
        if !s.may_recv() {
            self.closing.get_or_insert_with(std::time::Instant::now);
            s.close();
            return s.is_active();
        }
        true
    }
}
struct Lookup {
    client: Client,
    queries: [Option<dns::QueryHandle>; 2],
    port: u16,
    name: String,
    backup_started: bool,
    started: std::time::Instant,
}
pub async fn run(
    listener: &TcpListener,
    config: &Config,
    stats: &Stats,
    tx: mpsc::Sender<Bytes>,
    rx: mpsc::Receiver<bytes::Bytes>,
) -> Result<()> {
    run_with_tick(listener, config, stats, tx, rx, Duration::from_millis(1)).await
}

pub(super) async fn run_with_tick(
    listener: &TcpListener,
    config: &Config,
    stats: &Stats,
    tx: mpsc::Sender<Bytes>,
    mut rx: mpsc::Receiver<bytes::Bytes>,
    tick: Duration,
) -> Result<()> {
    let ip = config.ipv4;
    let mut link = Link {
        input: Default::default(),
        output: tx,
        pending_tx: Vec::with_capacity(64),
        scratch: BytesMut::new(),
    };
    let epoch = std::time::Instant::now();
    let now = || Instant::from_millis(epoch.elapsed().as_millis() as i64);
    let mut cfg = smoltcp::iface::Config::new(HardwareAddress::Ip);
    cfg.random_seed =
        std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), ip);
    let mut iface = Interface::new(cfg, &mut link, now());
    let mut added = false;
    iface.update_ip_addrs(|a| added = a.push(IpCidr::new(ip.into(), 32)).is_ok());
    ensure!(added, "no IPv4 address slot");
    iface
        .routes_mut()
        .add_default_ipv4_route(ip)
        .map_err(|_| anyhow::anyhow!("no IPv4 route slot"))?;
    if let Some(IpAddr::V6(addr)) = config.ipv6 {
        iface.update_ip_addrs(|a| added = a.push(IpCidr::new(addr.into(), 128)).is_ok());
        ensure!(added, "no IPv6 address slot");
        iface
            .routes_mut()
            .add_default_ipv6_route(addr)
            .map_err(|_| anyhow::anyhow!("no IPv6 route slot"))?;
    }
    let mut pool = RxPool::default();
    let mut sockets = SocketSet::new(vec![]);
    let dns_id = sockets.add(dns::Socket::new(&[IpAddress::v4(1, 1, 1, 1)], vec![]));
    let backup_id = sockets.add(dns::Socket::new(&[IpAddress::v4(1, 0, 0, 1)], vec![]));
    struct PendingConnect {
        client: Client,
        alternatives: std::vec::IntoIter<IpAddress>,
        port: u16,
        original: Option<SocketHandle>,
        class: RxClass,
        syn_retries: u8,
        started: Option<std::time::Instant>,
    }
    let mut handshakes = JoinSet::new();
    let mut flows: Vec<Flow> = vec![];
    let mut queries: Vec<Lookup> = vec![];
    let mut pending: std::collections::VecDeque<PendingConnect> = std::collections::VecDeque::new();
    let mut batch_start = epoch;
    let mut started = 0;
    let mut retiring = Vec::new();
    let mut scales = Vec::new();
    let mut wscale_cooldown_until: Option<std::time::Instant> = None;
    let mut next_port = 49152
        + (std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), ip)
            as u16
            % 16384);
    loop {
        tokio::select! {
            accepted = listener.accept(), if handshakes.len() + flows.len() + queries.len() + pending.len() < 128 => {
                match accepted {
                    Ok((client, _)) => {
                        handshakes.spawn(timeout(Duration::from_secs(8), negotiate(client)));
                    }
                    Err(e) => {
                        log::warn!("Proxy listener accept error: {e}");
                    }
                }
            }
            Some(result) = handshakes.join_next(), if !handshakes.is_empty() => {
                match result {
                    Err(e) => log::error!("Proxy negotiation task failed: {e}"),
                    Ok(Err(_)) => log::warn!("Proxy handshake timeout after 8s"),
                    Ok(Ok(Err(e))) => log::warn!("Proxy handshake failed: {e:#}"),
                    Ok(Ok(Ok((mut client, target, port)))) => match target {
                        Target::Ip(addr) => {
                            client.bulk_target = Some("IP".into());
                            pending.push_back(PendingConnect {
                                client,
                                alternatives: vec![addr].into_iter(),
                                port,
                                original: None,
                                class: RxClass::Other,
                                syn_retries: 0,
                                started: None,
                            });
                        },
                        Target::Name(name) => {
                            if RxClass::for_name(&name) == RxClass::Media {
                                client.bulk_target = Some(name.escape_default().to_string());
                            }
                            let dns = sockets.get_mut::<dns::Socket>(dns_id);
                            match dns.start_query(iface.context(), &name, DnsQueryType::A) {
                                Ok(q) => queries.push(Lookup{client,queries:[Some(q),None],port,name,backup_started:false,started:std::time::Instant::now()}),
                                Err(_) => { client.fail(4, "DNS query setup failed"); }
                            }
                        }
                    }
                }
            }
            packet = rx.recv(), if link.input.len() < 128 => {
                link.input.push_back(packet.context("tunnel closed")?);
                while link.input.len() < 128 {
                    let Ok(next) = rx.try_recv() else { break };
                    link.input.push_back(next);
                }
            }
            // Wake on browser requests and HTTP/2 flow-control updates, even
            // when the peer is waiting and no tunnel packet will wake us.
            // Only watch writable streams with bytes left to drain. An idle
            // loopback stream is almost always writable.
            _ = std::future::poll_fn(|cx| {
                for f in &flows {
                    if f.sent.is_some() {
                        continue;
                    }
                    let tcp = sockets.get::<tcp::Socket>(f.handle);
                    let stream = &f.client.stream;
                    if (tcp.can_recv() && stream.poll_write_ready(cx).is_ready())
                        || (tcp.can_send() && stream.poll_read_ready(cx).is_ready())
                    {
                        return std::task::Poll::Ready(());
                    }
                }
                std::task::Poll::Pending
            }), if !flows.is_empty() => {}
            _ = tokio::time::sleep(tick),
                if !pending.is_empty() || !flows.is_empty() || !queries.is_empty() || !link.input.is_empty() => {}
        }
        // Preserve RX headroom so smoltcp 0.12.0's `last_scaled_window()` can never
        // underflow (`last_ack + last_win - next_ack`) when a client pauses reading.
        if !link.input.is_empty() && !flows.is_empty() {
            let mut budgets: Vec<(u16, usize, usize)> = Vec::new();
            for f in &flows {
                let s = sockets.get::<tcp::Socket>(f.handle);
                let cap = s.recv_capacity();
                let free = cap.saturating_sub(s.recv_queue());
                let min_free = (cap / 16).clamp(32 * 1024, 64 * 1024);
                if free < min_free + 160 * 1024 {
                    if let Some(local) = s.local_endpoint() {
                        budgets.push((local.port, free, min_free));
                    }
                }
            }
            if !budgets.is_empty() {
                link.input.retain(|pkt| {
                    let Some((dst_port, payload_len)) = tcp_payload_dst_port(pkt) else {
                        return true;
                    };
                    if let Some((_, free, min_free)) = budgets.iter_mut().find(|(p, _, _)| *p == dst_port) {
                        if *free < *min_free + payload_len {
                            return false;
                        }
                        *free -= payload_len;
                    }
                    true
                });
            }
        }
        scales.clear();
        scales.extend(link.input.iter().filter_map(|packet| syn_scale(packet)));
        iface.poll(now(), &mut link, &mut sockets);
        link.flush();
        for i in (0..queries.len()).rev() {
            let q = &mut queries[i];
            let elapsed = q.started.elapsed();
            let cancelled = connect_cancelled(&q.client.stream);
            let mut answer = None;
            for (index, resolver) in [dns_id, backup_id].into_iter().enumerate() {
                let Some(handle) = q.queries[index] else {
                    continue;
                };
                let dns = sockets.get_mut::<dns::Socket>(resolver);
                match dns.get_query_result(handle) {
                    Err(dns::GetQueryResultError::Pending) => continue,
                    Ok(addrs) if !addrs.is_empty() => {
                        answer = Some((index, addrs));
                    }
                    _ => {}
                }
                // get_query_result frees completed queries, including failures.
                q.queries[index] = None;
                if answer.is_some() {
                    break;
                }
            }
            // A late primary is still useful, especially after a TCP stall on H2.
            // Keep both handles live for smoltcp's 1 s UDP retransmission.
            if !cancelled && answer.is_none() && elapsed < Duration::from_secs(4) {
                if !q.backup_started
                    && (q.queries[0].is_none() || elapsed >= Duration::from_millis(350))
                {
                    q.backup_started = true;
                    q.queries[1] = sockets
                        .get_mut::<dns::Socket>(backup_id)
                        .start_query(iface.context(), &q.name, DnsQueryType::A)
                        .ok();
                }
                if q.queries.iter().any(Option::is_some) {
                    continue;
                }
            }
            let q = queries.swap_remove(i);
            for (handle, resolver) in q.queries.into_iter().zip([dns_id, backup_id]) {
                if let Some(handle) = handle {
                    sockets
                        .get_mut::<dns::Socket>(resolver)
                        .cancel_query(handle);
                }
            }
            if cancelled {
                continue;
            }
            if let Some((resolver, addrs)) = answer {
                if q.backup_started || q.name.eq_ignore_ascii_case("www.youtube.com") {
                    log::info!(
                        "Tunnel DNS completed in {} ms (resolver {})",
                        elapsed.as_millis(),
                        resolver + 1
                    );
                }
                let class = RxClass::for_name(&q.name);
                let entry = PendingConnect {
                    client: q.client,
                    alternatives: addrs.into_iter().collect::<Vec<_>>().into_iter(),
                    port: q.port,
                    original: None,
                    class,
                    syn_retries: 0,
                    started: None,
                };
                if class == RxClass::Metadata {
                    pending.push_front(entry);
                } else {
                    pending.push_back(entry);
                }
            } else {
                q.client.fail(4, "tunnel DNS failed or timed out");
            }
        }
        // Retry a different A record only before reporting SOCKS success.
        for i in (0..flows.len()).rev() {
            let f = &mut flows[i];
            if f.sent == Some(0) && connect_cancelled(&f.client.stream) {
                if let Some((trial, _)) = f.scale_trial {
                    pool.remove(&mut sockets, trial);
                }
                pool.remove(&mut sockets, f.handle);
                if let Some(first) = f.original {
                    pool.remove(&mut sockets, first);
                }
                flows.swap_remove(i);
                continue;
            }
            if f.scale_trial.is_some() {
                continue;
            }
            // Allow a delayed first SYN-ACK to win while trying another A record.
            // Keep at most two handshakes per client. Never duplicate application data.
            if let Some(first) = f.original {
                let primary = sockets.get::<tcp::Socket>(first);
                let other = sockets.get::<tcp::Socket>(f.handle);
                if primary.state() == tcp::State::Established
                    || (!other.is_active() && f.alternatives.len() == 0)
                {
                    pool.remove(&mut sockets, f.handle);
                    f.handle = first;
                    f.original = None;
                } else if !primary.is_active()
                    || other.state() != tcp::State::SynSent && other.is_active()
                {
                    pool.remove(&mut sockets, first);
                    f.original = None;
                }
            }
            if f.sent != Some(0) {
                continue;
            }
            let socket = sockets.get::<tcp::Socket>(f.handle);
            if socket.state() != tcp::State::SynSent && f.syn_ms.is_none() {
                f.syn_ms = f.client.tcp_started.map(|s| s.elapsed().as_millis());
            }
            let has_alt = f.alternatives.len() > 0;
            let can_retry_syn = has_alt || f.syn_retries < MAX_SYN_RETRIES;
            if !can_retry_syn {
                continue;
            }
            if !socket.is_active()
                || (socket.state() == tcp::State::SynSent
                    && f.last_dial.elapsed() >= Duration::from_millis(FAST_SYN_RETRY_MS))
            {
                let f = flows.swap_remove(i);
                let original = if f.original.is_none() && socket.is_active() {
                    Some(f.handle)
                } else {
                    pool.remove(&mut sockets, f.handle);
                    f.original
                };
                let alternatives = if has_alt {
                    f.alternatives
                } else {
                    vec![f.target_addr].into_iter()
                };
                let entry = PendingConnect {
                    client: f.client,
                    alternatives,
                    port: f.port,
                    original,
                    class: f.class,
                    syn_retries: f.syn_retries.saturating_add(1),
                    started: Some(f.started),
                };
                if f.class == RxClass::Metadata {
                    pending.push_front(entry);
                } else {
                    pending.push_back(entry);
                }
            }
        }
        if batch_start.elapsed() >= SYN_INTERVAL {
            started = 0;
        }
        // Only before CONNECT success: if the peer declined scaling, a 64 KiB
        // window limits a 25 ms path to ~21 Mbps regardless of QUIC's cwnd.
        // Retain the original until a scaled connection wins. Remember a
        // declined offer across polls when the current SYN batch is full.
        let negotiated = |socket: &tcp::Socket<'_>| {
            let local = socket.local_endpoint()?;
            scales
                .iter()
                .find(|(port, _)| *port == local.port)
                .map(|(_, scaled)| *scaled)
        };
        for f in &mut flows {
            let Some(host) = &f.client.bulk_target else {
                continue;
            };
            if f.sent != Some(0) || f.original.is_some() {
                continue;
            }
            let current = sockets.get::<tcp::Socket>(f.handle);
            if let Some((trial, since)) = f.scale_trial {
                let other = sockets.get::<tcp::Socket>(trial);
                if other.state() == tcp::State::SynSent
                    // Allow smoltcp's first SYN retransmission (~700 ms).
                    && since.elapsed() < Duration::from_millis(1100)
                    && current.is_active()
                {
                    continue;
                }
                let result = (other.state() == tcp::State::Established)
                    .then(|| negotiated(other))
                    .flatten();
                let scaled = result == Some(true);
                if result == Some(false) {
                    log::warn!(
                        "{host} alternate {:?} omitted WSCALE (attempt {}/{SCALE_RETRIES})",
                        other.remote_endpoint(),
                        f.scale_attempts
                    );
                }
                let discard = if scaled || (!current.is_active() && other.is_active()) {
                    std::mem::replace(&mut f.handle, trial)
                } else {
                    trial
                };
                f.retry_pending = result == Some(false)
                    && f.scale_attempts < SCALE_RETRIES
                    && current.is_active();
                sockets.get_mut::<tcp::Socket>(discard).abort();
                retiring.push(discard);
                f.scale_trial = None;
                if !f.retry_pending {
                    if scaled {
                        log::info!("{host} WSCALE restored on attempt {}", f.scale_attempts);
                    } else {
                        wscale_cooldown_until =
                            Some(std::time::Instant::now() + Duration::from_secs(15));
                        log::warn!(
                            "{host} WSCALE retry unsuccessful, keeping available connection (15s retry cooldown)"
                        );
                    }
                    continue;
                }
            }
            let current = sockets.get::<tcp::Socket>(f.handle);
            if current.state() != tcp::State::Established {
                f.retry_pending = false;
                continue;
            }
            let Some(remote) = current.remote_endpoint() else {
                continue;
            };
            if !f.retry_pending {
                match negotiated(current) {
                    Some(false) => {
                        if wscale_cooldown_until
                            .is_some_and(|until| std::time::Instant::now() < until)
                        {
                            log::debug!("{host} {remote} omitted WSCALE during cooldown, keeping connection");
                            continue;
                        }
                        log::warn!("{host} {remote} omitted WSCALE; TCP RX limited to 65535 bytes, retrying before CONNECT");
                        f.retry_pending = true;
                    }
                    Some(true) if f.class == RxClass::Media => {
                        log::info!(
                            "{host} {remote} WSCALE negotiated, RX={} TX={}",
                            current.recv_capacity(),
                            current.send_capacity()
                        );
                        continue;
                    }
                    _ => continue,
                }
            }
            if started >= SYN_BATCH {
                continue;
            }
            f.retry_pending = false;
            // RxPool also provides scaled overflow sockets when all bulk slots are busy.
            let addr = f.alternatives.next().unwrap_or(remote.addr);
            if let Some(trial) = dial(
                &mut pool,
                &mut sockets,
                &mut iface,
                &mut next_port,
                f.class,
                addr,
                f.port,
            ) {
                if started == 0 {
                    batch_start = std::time::Instant::now();
                }
                started += 1;
                f.scale_attempts += 1;
                f.scale_trial = Some((trial, std::time::Instant::now()));
            } else {
                log::warn!("{host} WSCALE retry setup failed");
            }
        }
        while started < SYN_BATCH {
            let Some(PendingConnect {
                mut client,
                mut alternatives,
                port,
                original,
                class,
                syn_retries,
                started: flow_started,
            }) = pending.pop_front()
            else {
                break;
            };
            let Some(addr) = alternatives
                .next()
                .filter(|_| !connect_cancelled(&client.stream))
            else {
                if let Some(first) = original {
                    pool.remove(&mut sockets, first);
                }
                continue;
            };
            if started == 0 {
                batch_start = std::time::Instant::now();
            }
            started += 1;
            let Some(handle) = dial(
                &mut pool,
                &mut sockets,
                &mut iface,
                &mut next_port,
                class,
                addr,
                port,
            ) else {
                if let Some(first) = original {
                    pool.remove(&mut sockets, first);
                }
                client.fail(5, "TCP connect setup failed");
                continue;
            };
            let now_instant = std::time::Instant::now();
            client.tcp_started.get_or_insert(now_instant);
            flows.push(Flow {
                retry_pending: false,
                scale_attempts: 0,
                syn_retries,
                syn_ms: None,
                low_rx_logged: false,
                scale_trial: None,
                original,
                alternatives,
                target_addr: addr,
                port,
                client,
                handle,
                class,
                started: flow_started.unwrap_or(now_instant),
                last_dial: now_instant,
                sent: Some(0),
                closing: None,
            });
        }
        let active_flows = flows.len();
        flows.retain_mut(|f| {
            if f.retry_pending || f.scale_trial.is_some() {
                return true;
            }
            let socket = sockets.get_mut::<tcp::Socket>(f.handle);
            if f.pump(socket, stats, active_flows) {
                true
            } else {
                if let Some(first) = f.original {
                    pool.remove(&mut sockets, first);
                }
                // Dispatch the pending reset before releasing a cancelled flow.
                retiring.push(f.handle);
                false
            }
        });
        iface.poll_egress(now(), &mut link, &mut sockets);
        link.flush();
        for handle in retiring.drain(..) {
            pool.remove(&mut sockets, handle);
        }
    }
}

#[cfg(test)]
mod rx_tests {
    use super::*;

    #[tokio::test]
    async fn connect_check_preserves_pipelined_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        client.write_all(b"early").await.unwrap();
        client.shutdown().await.unwrap();
        server.readable().await.unwrap();
        assert!(!connect_cancelled(&server));
        let mut data = [0; 5];
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"early");
    }

    struct Fixture {
        pool: RxPool,
        sockets: SocketSet<'static>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                pool: RxPool::default(),
                sockets: SocketSet::new(vec![]),
            }
        }

        fn open(&mut self, class: RxClass, expected: usize) -> SocketHandle {
            let handle = self.pool.add(&mut self.sockets, class);
            assert_eq!(
                self.sockets.get::<tcp::Socket>(handle).recv_capacity(),
                expected
            );
            handle
        }
    }

    #[test]
    fn metadata_burst_leaves_all_six_media_slots_free() {
        let mut f = Fixture::new();
        for host in [
            "youtube.com",
            "www.YouTube.com.",
            "i.ytimg.com",
            "yt3.ggpht.com",
            "youtubei.googleapis.com",
            "www.gstatic.com",
            "youtu.be",
            "www.youtube-nocookie.com",
            "m.youtube.com",
            "music.youtube.com",
        ] {
            f.open(RxClass::for_name(host), 256 << 10);
        }
        for host in [
            "r1.googlevideo.com",
            "googlevideo.com",
            "cdn.GVT1.COM.",
            "speed.cloudflare.com",
            "r2.googlevideo.com",
            "r3.googlevideo.com",
        ] {
            f.open(RxClass::for_name(host), 4 << 20);
        }
        f.open(RxClass::for_name("youtube.com"), 256 << 10);
        f.open(RxClass::Media, 1 << 20);
    }

    #[test]
    fn other_and_ip_share_two_slots_and_reserve_four_for_media() {
        let mut f = Fixture::new();
        let ip = f.open(RxClass::Other, 4 << 20);
        f.open(RxClass::for_name("example.org"), 4 << 20);
        for host in [
            "notgooglevideo.com",
            "gvt1.com.example",
            "notyoutube.com",
            "192.0.2.1",
        ] {
            f.open(RxClass::for_name(host), 384 << 10);
        }
        for _ in 0..4 {
            f.open(RxClass::Media, 4 << 20);
        }
        f.open(RxClass::Media, 1 << 20);
        f.pool.remove(&mut f.sockets, ip);
        f.open(RxClass::Other, 4 << 20);
    }

    #[test]
    fn media_overflow_is_bounded_and_both_tiers_release_slots() {
        let mut f = Fixture::new();
        let bulk = f.open(RxClass::Media, 4 << 20);
        for _ in 1..6 {
            f.open(RxClass::Media, 4 << 20);
        }
        f.open(RxClass::Other, 384 << 10);
        let extra = f.open(RxClass::Media, 1 << 20);
        for _ in 1..4 {
            f.open(RxClass::Media, 1 << 20);
        }
        f.open(RxClass::Media, 384 << 10);
        f.pool.remove(&mut f.sockets, extra);
        f.open(RxClass::Media, 1 << 20);
        f.pool.remove(&mut f.sockets, bulk);
        f.open(RxClass::Media, 4 << 20);
    }

    fn make_tcp_pkt(dst_ip: [u8; 4], sp: u16, dp: u16, seq: u32, ack: u32, flags: u8, extra: usize) -> Bytes {
        let mut buf = vec![0u8; 42 + extra];
        buf[2] = 0x45;
        buf[11] = 6;
        buf[18..22].copy_from_slice(&dst_ip);
        buf[22..24].copy_from_slice(&sp.to_be_bytes());
        buf[24..26].copy_from_slice(&dp.to_be_bytes());
        buf[26..30].copy_from_slice(&seq.to_be_bytes());
        buf[30..34].copy_from_slice(&ack.to_be_bytes());
        buf[34] = 0x50;
        buf[35] = flags;
        Bytes::from(buf)
    }

    #[test]
    fn pure_ack_coalescing_keeps_dupacks_flags_and_bounds_span() {
        let mut q = Vec::new();
        // Advancing pure ACKs coalesce in place.
        push_coalesced(&mut q, make_tcp_pkt([1, 2, 3, 4], 50000, 443, 10, 1000, 0x10, 0));
        push_coalesced(&mut q, make_tcp_pkt([1, 2, 3, 4], 50000, 443, 10, 2220, 0x10, 0));
        push_coalesced(&mut q, make_tcp_pkt([1, 2, 3, 4], 50000, 443, 10, 4660, 0x10, 0));
        assert_eq!(q.len(), 1);
        assert_eq!(pure_ipv4_tcp_ack(&q[0]).unwrap().4, 4660);

        // Duplicate ACKs (delta == 0) are preserved for TCP fast retransmit.
        push_coalesced(&mut q, make_tcp_pkt([1, 2, 3, 4], 50000, 443, 10, 4660, 0x10, 0));
        assert_eq!(q.len(), 2);

        // Large ACK jumps (> 32 KiB) start a fresh ACK to keep slow-start healthy.
        push_coalesced(&mut q, make_tcp_pkt([1, 2, 3, 4], 50000, 443, 10, 4660 + 40_000, 0x10, 0));
        assert_eq!(q.len(), 3);

        // Non-ACK flags (FIN/PSH) and payload packets are never coalesced.
        push_coalesced(&mut q, make_tcp_pkt([1, 2, 3, 4], 50000, 443, 10, 4660 + 41_000, 0x18, 0));
        push_coalesced(&mut q, make_tcp_pkt([1, 2, 3, 4], 50000, 443, 10, 4660 + 42_000, 0x10, 12));
        assert_eq!(q.len(), 5);
    }
}
