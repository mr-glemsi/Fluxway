//! Adapted from usque-transport h2.rs and h3.rs (see LICENSE-usque-app).
use super::*;
use bytes::{Buf, Bytes, BytesMut};
use std::sync::Arc;
use tokio::io::AsyncReadExt;
type Jobs = JoinSet<Result<()>>;
type Input = mpsc::Sender<Bytes>;
type Output = mpsc::Receiver<Bytes>;
const SNI: &str = "consumer-masque.cloudflareclient.com";
const LIMIT: Duration = Duration::from_secs(8);
const SEND_CAP: usize = 8 << 20;
pub async fn connect(
    c: &Config,
    j: &mut Jobs,
    input: Input,
    out: Output,
    stats: &Stats,
) -> Result<(Protocol, Option<quinn::Endpoint>)> {
    let mut first = None;
    if c.force != Some(Protocol::H2) {
        log::info!("H3 endpoint {}", SocketAddr::new(c.h3_ip, c.remote_port));
        match timeout(LIMIT, h3(c))
            .await
            .context("H3 timeout")
            .and_then(|r| r)
        {
            Ok(session) => {
                let endpoint = session.endpoint.clone();
                *stats.quic.lock().unwrap() = Some(session.conn.clone());
                j.spawn(session.run(input, out));
                return Ok((Protocol::H3, Some(endpoint)));
            }
            Err(e) if c.force.is_some() => return Err(e),
            Err(e) => {
                log::warn!("H3 -> H2 fallback: {e:#}");
                first = Some(e);
            }
        }
    }
    timeout(LIMIT, h2_connect(c, j, input, out))
        .await
        .context("H2 timeout")
        .and_then(|r| r)
        .with_context(|| match first {
            Some(e) => format!("H3: {e:#}, H2 failed"),
            None => "H2 failed".into(),
        })?;
    Ok((Protocol::H2, None))
}

async fn h2_connect(c: &Config, j: &mut Jobs, input: Input, mut out: Output) -> Result<()> {
    let endpoint = SocketAddr::new(
        c.h2_ip.unwrap_or(Ipv4Addr::new(162, 159, 198, 2).into()),
        c.remote_port,
    );
    log::info!("H2 endpoint {endpoint}");
    let tcp = tokio::net::TcpStream::connect(endpoint).await?;
    tcp.set_nodelay(true)?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls::client(c, b"h2")?))
        .connect(SNI.try_into()?, tcp)
        .await?;
    ensure!(tls.get_ref().1.alpn_protocol() == Some(b"h2"), "H2 ALPN");
    let (mut client, mut driver) = h2::client::Builder::new()
        .initial_window_size(8 << 20)
        .initial_connection_window_size(32 << 20)
        .handshake(tls)
        .await?;
    let mut ping = driver.ping_pong().context("H2 ping")?;
    j.spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(20)).await;
            timeout(LIMIT, ping.ping(h2::Ping::opaque())).await??;
        }
    });
    j.spawn(async move {
        driver.await?;
        Ok(())
    });
    let (resp, mut send) = client.send_request(connect_request()?, false)?;
    let resp = resp.await?;
    ensure!(resp.status() == 200, "H2 CONNECT {}", resp.status());
    let mut body = resp.into_body();
    j.spawn(async move {
        let mut buf = BytesMut::new();
        while let Some(data) = body.data().await {
            let data = data?;
            body.flow_control().release_capacity(data.len())?;
            buf.extend_from_slice(&data);
            while let Some((kind, packet)) = capsule(&mut buf)? {
                if kind == 0 {
                    input.send(packet).await?;
                }
            }
        }
        Ok(())
    });
    j.spawn(async move {
        let _client = client;
        while let Some(packet) = out.recv().await {
            let packet = &packet[2..];
            let mut b = BytesMut::new();
            encode_varint(0, &mut b)?;
            encode_varint(packet.len() as u64, &mut b)?;
            b.extend_from_slice(packet);
            send.reserve_capacity(b.len());
            while send.capacity() < b.len() {
                std::future::poll_fn(|cx| send.poll_capacity(cx))
                    .await
                    .context("H2 closed")??;
            }
            send.send_data(b.freeze(), false)?;
        }
        Ok(())
    });
    Ok(())
}
pub(super) fn capsule(b: &mut BytesMut) -> Result<Option<(u64, Bytes)>> {
    let Some((kind, a)) = decode_varint(b)? else {
        return Ok(None);
    };
    let Some((len, n)) = decode_varint(&b[a..])? else {
        return Ok(None);
    };
    ensure!(len <= 1_048_576, "oversize capsule");
    if b.len() < a + n + len as usize {
        return Ok(None);
    }
    b.advance(a + n);
    Ok(Some((kind, b.split_to(len as usize).freeze())))
}
struct H3 {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    _control: quinn::SendStream,
    peer_control: quinn::RecvStream,
    _qpack: Vec<quinn::RecvStream>,
    _request: quinn::SendStream,
    response: quinn::RecvStream,
}
pub(super) async fn read_int(s: &mut quinn::RecvStream) -> Result<u64> {
    let mut b = [0; 8];
    b[0] = s.read_u8().await?;
    let n = 1usize << (b[0] >> 6);
    s.read_exact(&mut b[1..n]).await?;
    Ok(decode_varint(&b)?.context("missing QUIC integer")?.0)
}
async fn peer_settings(
    conn: &quinn::Connection,
) -> Result<(quinn::RecvStream, Vec<quinn::RecvStream>)> {
    let mut qpack = Vec::new();
    loop {
        let mut stream = conn.accept_uni().await?;
        match read_int(&mut stream).await? {
            0 => {}
            2 | 3 if qpack.len() < 2 => {
                qpack.push(stream);
                continue;
            }
            _ => anyhow::bail!("unexpected H3 stream"),
        }
        ensure!(read_int(&mut stream).await? == 4, "expected H3 SETTINGS");
        let len = read_int(&mut stream).await?;
        ensure!(len <= 65536, "oversize H3 SETTINGS");
        let mut data = vec![0; len as usize];
        stream.read_exact(&mut data).await?;
        let mut data = Bytes::from(data);
        let mut datagrams = false;
        while !data.is_empty() {
            let id = take_int(&mut data).context("setting id")?;
            let value = take_int(&mut data).context("setting value")?;
            if id == 0x33 {
                datagrams = value == 1;
            }
        }
        ensure!(datagrams, "missing H3_DATAGRAM");
        return Ok((stream, qpack));
    }
}

async fn h3(c: &Config) -> Result<H3> {
    use quinn::{congestion::*, crypto::rustls::QuicClientConfig};
    let bind: std::net::SocketAddr = if c.h3_ip.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()?;
    let udp = std::net::UdpSocket::bind(bind)?;
    let sock = socket2::SockRef::from(&udp);
    sock.set_recv_buffer_size(16 << 20)?;
    sock.set_send_buffer_size(8 << 20)?;
    let endpoint =
        quinn::Endpoint::new(Default::default(), None, udp, Arc::new(quinn::TokioRuntime))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls::client(
        c, b"h3",
    )?)?));
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(1350)
        .stream_receive_window((8u32 << 20).into())
        .receive_window((32u32 << 20).into())
        .datagram_receive_buffer_size(Some(16 << 20))
        .datagram_send_buffer_size(SEND_CAP);
    transport.keep_alive_interval(Some(Duration::from_secs(12)));
    match c.congestion.unwrap_or_default() {
        Congestion::Bbrv3 => transport
            // Quinn reports a single send timestamp for an entire GSO batch.
            .enable_segmentation_offload(false)
            // Tolerate minor UDP reordering/jitter on anycast paths without spurious loss events.
            .packet_threshold(10)
            .time_threshold(1.35)
            .congestion_controller_factory(Arc::new(cc::Factory)),
        Congestion::Reno => {
            transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()))
        }
        Congestion::Cubic => {
            transport.congestion_controller_factory(Arc::new(CubicConfig::default()))
        }
    };
    cfg.transport_config(Arc::new(transport));
    let conn = endpoint
        .connect_with(cfg, (c.h3_ip, c.remote_port).into(), SNI)?
        .await?;
    ensure!(
        conn.max_datagram_size().unwrap_or(0) >= 1282,
        "QUIC datagrams unavailable {:?}",
        conn.max_datagram_size()
    );
    let mut control = conn.open_uni().await?;
    // Control stream, SETTINGS (extended CONNECT and H3_DATAGRAM).
    control.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await?;
    let (peer_control, qpack_streams) = peer_settings(&conn).await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    ensure!(send.id().index() == 0, "expected stream zero");
    let mut headers = Vec::new();
    qpack::encode_stateless(&mut headers, connect_headers())
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let mut frame = BytesMut::new();
    encode_varint(1, &mut frame)?;
    encode_varint(headers.len() as u64, &mut frame)?;
    frame.extend_from_slice(&headers);
    send.write_all(&frame).await?;
    loop {
        let kind = read_int(&mut recv).await?;
        let len = read_int(&mut recv).await?;
        ensure!(len <= 65536, "H3 frame too large");
        let mut data = vec![0; len as usize];
        recv.read_exact(&mut data).await?;
        if kind != 1 {
            ensure!(kind != 0, "missing H3 headers");
            continue;
        }
        let h = qpack::decode_stateless(&mut data.as_slice(), 65536)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let status = h
            .fields
            .iter()
            .find(|f| f.name.as_ref() == b":status")
            .context("missing status")?;
        ensure!(
            status.value.as_ref() == b"200",
            "H3 CONNECT {:?}",
            status.value
        );
        break;
    }
    Ok(H3 {
        endpoint,
        conn,
        _control: control,
        peer_control,
        _qpack: qpack_streams,
        _request: send,
        response: recv,
    })
}
impl H3 {
    async fn run(mut self, input: Input, mut out: Output) -> Result<()> {
        let conn_rx = self.conn.clone();
        let conn_tx = self.conn.clone();
        let rx_task = async move {
            loop {
                let mut data = match conn_rx.read_datagram().await {
                    Ok(data) => data,
                    Err(e) => {
                        log::error!("H3 QUIC connection dropped while reading datagram: {e}");
                        return Err(anyhow::Error::new(e).context("H3 read_datagram"));
                    }
                };
                if take_int(&mut data) == Some(0) && take_int(&mut data) == Some(0) {
                    input.send(data).await?;
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        };
        let tx_task = async move {
            let send_one = |packet: Bytes| -> Result<()> {
                match conn_tx.send_datagram(packet) {
                    Ok(()) => Ok(()),
                    Err(quinn::SendDatagramError::TooLarge) => {
                        log::warn!("H3 outgoing datagram exceeded max_datagram_size; dropping packet");
                        Ok(())
                    }
                    Err(e) => {
                        log::error!("H3 QUIC connection dropped while sending datagram: {e}");
                        Err(anyhow::Error::new(e).context("H3 send_datagram"))
                    }
                }
            };
            while let Some(first) = out.recv().await {
                send_one(first)?;
                for _ in 0..63 {
                    match out.try_recv() {
                        Ok(packet) => send_one(packet)?,
                        Err(_) => break,
                    }
                }
            }
            Err::<(), anyhow::Error>(anyhow::anyhow!("stack stopped"))
        };
        let ctrl_task = async move {
            loop {
                tokio::select! {
                    chunk = self.response.read_chunk(16384, true) => {
                        chunk?.context("H3 CONNECT ended")?;
                    }
                    chunk = self.peer_control.read_chunk(4096, true) => {
                        chunk?.context("H3 control closed")?;
                    }
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        };
        tokio::try_join!(rx_task, tx_task, ctrl_task)?;
        Ok(())
    }
}
fn take_int(b: &mut Bytes) -> Option<u64> {
    let (v, n) = decode_varint(b).ok()??;
    b.advance(n);
    Some(v)
}
use http::{Method, Request, Version};
const CONNECT_URI: &str = "https://cloudflareaccess.com/";
fn connect_request() -> Result<Request<()>, http::Error> {
    Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .uri(CONNECT_URI)
        .header("user-agent", "")
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .body(())
}
fn decode_varint(buffer: &[u8]) -> Result<Option<(u64, usize)>, anyhow::Error> {
    let Some(first) = buffer.first().copied() else {
        return Ok(None);
    };
    let length = 1usize << (first >> 6);
    if buffer.len() < length {
        return Ok(None);
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &buffer[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok(Some((value, length)))
}

pub(super) fn encode_varint(value: u64, target: &mut BytesMut) -> Result<(), anyhow::Error> {
    let (length, prefix) = match value {
        0..=63 => (1, 0b00),
        64..=16_383 => (2, 0b01),
        16_384..=1_073_741_823 => (4, 0b10),
        1_073_741_824..=4_611_686_018_427_387_903 => (8, 0b11),
        _ => return Err(anyhow::anyhow!("invalid varint")),
    };
    let mut encoded = value;
    let mut bytes = [0u8; 8];
    for index in (0..length).rev() {
        bytes[index] = encoded as u8;
        encoded >>= 8;
    }
    bytes[0] |= prefix << 6;
    target.extend_from_slice(&bytes[..length]);
    Ok(())
}

const CONNECT_AUTHORITY: &[u8] = b"cloudflareaccess.com";
const CONNECT_PATH: &[u8] = b"/";
const CONNECT_PROTOCOL: &[u8] = b"cf-connect-ip";
const CAPSULE_PROTOCOL_HEADER: &[u8] = b"capsule-protocol";
const CAPSULE_PROTOCOL_VALUE: &[u8] = b"?1";
fn connect_headers() -> Vec<qpack::HeaderField> {
    vec![
        qpack::HeaderField::new(b":method", b"CONNECT"),
        qpack::HeaderField::new(b":scheme", b"https"),
        qpack::HeaderField::new(b":authority", CONNECT_AUTHORITY),
        qpack::HeaderField::new(b":path", CONNECT_PATH),
        qpack::HeaderField::new(b":protocol", CONNECT_PROTOCOL),
        qpack::HeaderField::new(b"user-agent", b""),
        qpack::HeaderField::new(CAPSULE_PROTOCOL_HEADER, CAPSULE_PROTOCOL_VALUE),
    ]
}
