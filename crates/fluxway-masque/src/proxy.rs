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

struct Link {
    input: std::collections::VecDeque<bytes::Bytes>,
    output: mpsc::Sender<Bytes>,
    scratch: BytesMut,
}
struct Rx(bytes::Bytes);
struct Tx<'a>(mpsc::Permit<'a, Bytes>, &'a mut BytesMut);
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
        self.0.send(packet.freeze());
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
        let permit = self.output.try_reserve().ok()?;
        Some((Rx(self.input.pop_front()?), Tx(permit, &mut self.scratch)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(self.output.try_reserve().ok()?, &mut self.scratch))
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
            stream: s,
            protocol: LocalProtocol::Socks,
        },
        target,
        port,
    ))
}
const DEFAULT_RX: usize = 384 * 1024;
const TX_SIZE: usize = 128 * 1024;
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
struct Flow {
    class: RxClass,
    original: Option<SocketHandle>,
    alternatives: std::vec::IntoIter<IpAddress>,
    port: u16,
    client: Client,
    handle: SocketHandle,
    started: std::time::Instant,
    sent: Option<usize>,
    closing: Option<std::time::Instant>,
}
impl Flow {
    fn pump(&mut self, s: &mut tcp::Socket, stats: &Stats) -> bool {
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
            self.sent = None;
        }
        if s.can_recv() {
            let mut failed = false;
            let _ = s.recv(|buf| match self.client.stream.try_write(buf) {
                Ok(n) => {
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
        }
        if s.can_send() {
            let mut end = false;
            let mut reset = false;
            let _ = s.send(|buf| match self.client.read_payload(buf) {
                Ok(n) => {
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
                s.close()
            }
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
    query: dns::QueryHandle,
    port: u16,
    name: String,
    backup: bool,
    started: std::time::Instant,
}
pub async fn run(
    listener: &TcpListener,
    config: &Config,
    stats: &Stats,
    tx: mpsc::Sender<Bytes>,
    mut rx: mpsc::Receiver<bytes::Bytes>,
) -> Result<()> {
    let ip = config.ipv4;
    let mut link = Link {
        input: Default::default(),
        output: tx,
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
    let mut handshakes = JoinSet::new();
    let mut flows: Vec<Flow> = vec![];
    let mut queries: Vec<Lookup> = vec![];
    let mut pending = std::collections::VecDeque::new();
    let mut batch_start = epoch;
    let mut started = 0;
    let mut retiring = Vec::new();
    let mut next_port = 49152
        + (std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), ip)
            as u16
            % 16384);
    loop {
        tokio::select! {
            accepted = listener.accept(), if handshakes.len() + flows.len() + queries.len() + pending.len() < 96 => {
                let (client, _) = accepted?;
                handshakes.spawn(timeout(Duration::from_secs(8), negotiate(client)));
            }
            Some(result) = handshakes.join_next(), if !handshakes.is_empty() => {
                match result {
                    Err(e) => log::error!("Proxy negotiation task failed: {e}"),
                    Ok(Err(_)) => log::warn!("Proxy handshake timeout after 8s"),
                    Ok(Ok(Err(e))) => log::warn!("Proxy handshake failed: {e:#}"),
                    Ok(Ok(Ok((client, target, port)))) => match target {
                        Target::Ip(addr) => pending.push_back((client,vec![addr].into_iter(),port,None,RxClass::Other)),
                        Target::Name(name) => {
                            let dns = sockets.get_mut::<dns::Socket>(dns_id);
                            match dns.start_query(iface.context(), &name, DnsQueryType::A) {
                                Ok(q) => queries.push(Lookup{client,query:q,port,name,backup:false,started:std::time::Instant::now()}),
                                Err(_) => { client.fail(4, "DNS query setup failed"); }
                            }
                        }
                    }
                }
            }
            packet = rx.recv(), if link.input.is_empty() => {
                link.input.push_back(packet.context("tunnel closed")?);
                while link.input.len()<64 {
                    let Ok(next)=rx.try_recv() else{break};
                    link.input.push_back(next);
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(1)),
                if !pending.is_empty() || !flows.is_empty() || !queries.is_empty() || !link.input.is_empty() => {}
        }
        iface.poll(now(), &mut link, &mut sockets);
        for i in (0..queries.len()).rev() {
            let q = &mut queries[i];
            let dns = sockets.get_mut::<dns::Socket>(if q.backup { backup_id } else { dns_id });
            if connect_cancelled(&q.client.stream) {
                dns.cancel_query(q.query);
                queries.swap_remove(i);
                continue;
            }
            let result = dns.get_query_result(q.query);
            if matches!(result, Err(dns::GetQueryResultError::Pending)) {
                let budget = if q.backup { 1600 } else { 350 };
                if q.started.elapsed() < Duration::from_millis(budget) {
                    continue;
                }
                dns.cancel_query(q.query);
            }
            if let Ok(addrs) = result {
                if !addrs.is_empty() {
                    let ips = addrs.into_iter().collect::<Vec<_>>();
                    let q = queries.swap_remove(i);
                    pending.push_back((
                        q.client,
                        ips.into_iter(),
                        q.port,
                        None,
                        RxClass::for_name(&q.name),
                    ));
                    continue;
                }
            }
            // Both resolvers use the tunnel. Never fall back to the host resolver.
            if !q.backup {
                if let Ok(id) = sockets.get_mut::<dns::Socket>(backup_id).start_query(
                    iface.context(),
                    &q.name,
                    DnsQueryType::A,
                ) {
                    q.query = id;
                    q.backup = true;
                    q.started = std::time::Instant::now();
                    continue;
                }
            }
            queries
                .swap_remove(i)
                .client
                .fail(4, "tunnel DNS failed or timed out");
        }
        // Retry a different A record only before reporting SOCKS success.
        for i in (0..flows.len()).rev() {
            let f = &mut flows[i];
            if f.sent == Some(0) && connect_cancelled(&f.client.stream) {
                pool.remove(&mut sockets, f.handle);
                if let Some(first) = f.original {
                    pool.remove(&mut sockets, first);
                }
                flows.swap_remove(i);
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
            if f.sent != Some(0) || f.alternatives.len() == 0 {
                continue;
            }
            let socket = sockets.get::<tcp::Socket>(f.handle);
            if !socket.is_active()
                || (socket.state() == tcp::State::SynSent
                    && f.started.elapsed() >= Duration::from_millis(480))
            {
                let f = flows.swap_remove(i);
                let original = if f.original.is_none() && socket.is_active() {
                    Some(f.handle)
                } else {
                    pool.remove(&mut sockets, f.handle);
                    f.original
                };
                pending.push_back((f.client, f.alternatives, f.port, original, f.class));
            }
        }
        if batch_start.elapsed() >= SYN_INTERVAL {
            started = 0;
        }
        while started < SYN_BATCH {
            let Some((client, mut alternatives, port, original, class)) = pending.pop_front()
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
            let handle = pool.add(&mut sockets, class);
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
            socket.set_nagle_enabled(false);
            socket.set_ack_delay(Some(smoltcp::time::Duration::from_millis(2)));
            next_port = next_port.checked_add(1).unwrap_or(49152);
            if socket
                .connect(iface.context(), (addr, port), next_port)
                .is_err()
            {
                pool.remove(&mut sockets, handle);
                if let Some(first) = original {
                    pool.remove(&mut sockets, first);
                }
                client.fail(5, "TCP connect setup failed");
                continue;
            }
            flows.push(Flow {
                original,
                alternatives,
                port,
                client,
                handle,
                class,
                started: std::time::Instant::now(),
                sent: Some(0),
                closing: None,
            });
        }
        flows.retain_mut(|f| {
            let socket = sockets.get_mut::<tcp::Socket>(f.handle);
            if f.pump(socket, stats) {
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
}
