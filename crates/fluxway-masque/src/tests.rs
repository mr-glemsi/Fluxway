use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
fn fixture(proto: Protocol) -> Result<(String, rustls::ServerConfig)> {
    let key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::default().self_signed(&key)?;
    let json=serde_json::json!({"endpoint_v4":"127.0.0.1","endpoint_h2_v4":"127.0.0.1","ipv4":"172.16.0.2",
 "private_key":STANDARD.encode(rcgen::KeyPair::generate()?.serialize_der()),
 "endpoint_pub_key":format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(key.public_key_der()))}).to_string();
    let mut tls = rustls::ServerConfig::builder_with_provider(tls::provider().into())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    tls.alpn_protocols = vec![match proto {
        Protocol::H3 => b"h3",
        Protocol::H2 => b"h2",
    }
    .to_vec()];
    Ok((json, tls))
}
// Synthetic IPv4 TCP peer. Respond to SYN and echo one payload.
fn echo(packet: &[u8]) -> Option<Vec<u8>> {
    use smoltcp::wire::*;
    let cap = smoltcp::phy::ChecksumCapabilities::default();
    let ip = Ipv4Packet::new_checked(packet).unwrap();
    let mut header = Ipv4Repr::parse(&ip, &cap).unwrap();
    if header.next_header == IpProtocol::Udp {
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(udp.dst_port(), 53);
        // Reproduce an unresponsive resolver, followed by a black-holed first A record.
        if header.dst_addr == Ipv4Addr::new(1, 1, 1, 1) {
            return None;
        }
        assert_eq!(header.dst_addr, Ipv4Addr::new(1, 0, 0, 1));
        let mut dns = udp.payload().to_vec();
        assert_eq!(&dns[12..], b"\x04echo\x04test\x00\x00\x01\x00\x01");
        dns[2..4].copy_from_slice(&[0x81, 0x80]);
        dns[7] = 2;
        dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 99]);
        dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        std::mem::swap(&mut header.src_addr, &mut header.dst_addr);
        header.payload_len = dns.len() + 8;
        let mut data = vec![0; 20 + header.payload_len];
        header.emit(&mut Ipv4Packet::new_unchecked(&mut data[..]), &cap);
        let mut answer = UdpPacket::new_unchecked(&mut data[20..]);
        answer.set_src_port(53);
        answer.set_dst_port(udp.src_port());
        answer.set_len(header.payload_len as u16);
        answer.payload_mut().copy_from_slice(&dns);
        answer.fill_checksum(&header.src_addr.into(), &header.dst_addr.into());
        return Some(data);
    }
    if header.dst_addr == Ipv4Addr::new(192, 0, 2, 99) {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    let mut seg =
        TcpRepr::parse(&tcp, &header.src_addr.into(), &header.dst_addr.into(), &cap).unwrap();
    if seg.control != TcpControl::Syn && seg.payload.is_empty() {
        return None;
    }
    std::mem::swap(&mut header.src_addr, &mut header.dst_addr);
    std::mem::swap(&mut seg.src_port, &mut seg.dst_port);
    let seq = seg.seq_number;
    seg.seq_number = seg.ack_number.unwrap_or(TcpSeqNumber(100));
    seg.ack_number = Some(seq + seg.segment_len());
    header.payload_len = seg.buffer_len();
    let mut data = vec![0; 20 + header.payload_len];
    header.emit(&mut Ipv4Packet::new_unchecked(&mut data[..]), &cap);
    seg.emit(
        &mut TcpPacket::new_unchecked(&mut data[20..]),
        &header.src_addr.into(),
        &header.dst_addr.into(),
        &cap,
    );
    Some(data)
}
async fn server3(endpoint: quinn::Endpoint) -> Result<()> {
    let conn = endpoint.accept().await.unwrap().await?;
    let mut control = conn.open_uni().await?;
    control.write_all(&[0, 4, 4, 8, 1, 51, 1]).await?;
    let (mut tx, mut rx) = conn.accept_bi().await?;
    assert_eq!(wire::read_int(&mut rx).await?, 1);
    let mut frame = vec![0; wire::read_int(&mut rx).await? as usize];
    rx.read_exact(&mut frame).await?;
    let headers = qpack::decode_stateless(&mut frame.as_slice(), 4096).unwrap();
    assert!(headers
        .fields
        .iter()
        .any(|h| h.name.as_ref() == b":protocol" && h.value.as_ref() == b"cf-connect-ip"));
    tx.write_all(&[1, 3, 0, 0, 0xd9]).await?;
    loop {
        let data = conn.read_datagram().await?;
        assert_eq!(&data[..2], &[0, 0]);
        if let Some(p) = echo(&data[2..]) {
            conn.send_datagram([&[0, 0][..], &p].concat().into())?;
        }
    }
}
async fn server2(listener: TcpListener, tls: rustls::ServerConfig) -> Result<()> {
    let s = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
        .accept(listener.accept().await?.0)
        .await?;
    let mut conn = h2::server::handshake(s).await?;
    let (req, mut resp) = conn.accept().await.unwrap()?;
    assert_eq!(req.headers()["cf-connect-proto"], "cf-connect-ip");
    let mut tx = resp.send_response(http::Response::new(()), false)?;
    let mut rx = req.into_body();
    loop {
        tokio::select! {
        _=conn.accept()=>break,
        d=rx.data()=>{
        let data=d.unwrap()?;
        let mut frame = bytes::BytesMut::from(&data[..]);
        let (kind, packet) = wire::capsule(&mut frame)?.unwrap();
        assert_eq!(kind, 0);
        if let Some(p) = echo(&packet) {
            wire::encode_varint(0, &mut frame)?;
            wire::encode_varint(p.len() as u64, &mut frame)?;
            frame.extend_from_slice(&p);
            tx.send_data(frame.freeze(), false)?;
        }
        }
        }
    }
    Ok(())
}
fn endpoint(tls: rustls::ServerConfig) -> Result<quinn::Endpoint> {
    let cfg = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    Ok(quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(cfg)),
        "127.0.0.1:0".parse()?,
    )?)
}
async fn exercise(proto: Protocol) -> Result<()> {
    let (json, tls) = fixture(proto)?;
    let mut c = Config::from_json(&json, 0)?;
    let server = match proto {
        Protocol::H3 => {
            let ep = endpoint(tls)?;
            c.remote_port = ep.local_addr()?.port();
            c.congestion = Some(Congestion::Bbrv3);
            tokio::spawn(server3(ep))
        }
        Protocol::H2 => {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            c.remote_port = listener.local_addr()?.port();
            c.h3_ip = "0.0.0.0".parse()?;
            tokio::spawn(server2(listener, tls))
        }
    };
    let engine = tokio::task::spawn_blocking(move || start(c)).await??;
    assert_eq!(engine.protocol(), Some(proto));
    assert_eq!(engine.quic_rtt().is_some(), proto == Protocol::H3);
    let addr = engine.local_addr();
    let mut s = TcpStream::connect(addr).await?;
    if proto == Protocol::H3 {
        s.write_all(b"\x05\x01\x00\x05\x01\x00\x03\x09echo.test\x00\x50")
            .await?;
    } else {
        s.write_all(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 1, 0, 80])
            .await?;
    }
    let mut response = [0; 12];
    s.read_exact(&mut response).await?;
    assert_eq!(&response[..4], &[5, 0, 5, 0]);
    s.write_all(b"test").await?;
    let mut echo = [0; 4];
    s.read_exact(&mut echo).await?;
    assert_eq!(&echo, b"test");
    let mut http = TcpStream::connect(addr).await?;
    http.write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\nearly")
        .await?;
    let expected = b"HTTP/1.1 200 Connection Established\r\n\r\nearly";
    let mut actual = vec![0; expected.len()];
    http.read_exact(&mut actual).await?;
    assert_eq!(actual, expected);
    let mut get = TcpStream::connect(addr).await?;
    get.write_all(b"GET http://echo.test/media HTTP/1.1\r\nHost: echo.test\r\n\r\n")
        .await?;
    let expected = b"GET /media HTTP/1.1\r\nHost: echo.test\r\nConnection: close\r\n\r\n";
    actual.resize(expected.len(), 0);
    get.read_exact(&mut actual).await?;
    assert_eq!(actual, expected);
    engine.shutdown()?;
    assert!(TcpStream::connect(addr).await.is_err());
    let _rebound = TcpListener::bind(addr).await?;
    server.abort();
    Ok(())
}
#[tokio::test]
async fn cancelled_socks_connect_stops_syn_retransmission() -> Result<()> {
    let (json, _) = fixture(Protocol::H3)?;
    let config = Config::from_json(&json, 0)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, mut packets) = mpsc::channel(16);
    let (_input, rx) = mpsc::channel(16);
    let task =
        tokio::spawn(
            async move { proxy::run(&listener, &config, &Stats::default(), tx, rx).await },
        );
    let mut client = TcpStream::connect(addr).await?;
    client
        .write_all(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 1, 0, 80])
        .await?;
    let first = timeout(Duration::from_secs(2), packets.recv())
        .await?
        .unwrap();
    assert_ne!(first[2 + 33] & 2, 0);
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 0]);
    drop(client);
    // No peer replies. A lingering smoltcp socket retries after about 700 ms.
    assert!(timeout(Duration::from_secs(1), packets.recv())
        .await
        .is_err());
    assert!(!task.is_finished());
    task.abort();
    Ok(())
}

#[tokio::test]
async fn quic_socks() -> Result<()> {
    timeout(Duration::from_secs(6), exercise(Protocol::H3)).await?
}
#[tokio::test]
async fn fallback_socks() -> Result<()> {
    timeout(Duration::from_secs(14), exercise(Protocol::H2)).await?
}

#[tokio::test]
async fn pin_mismatch() -> Result<()> {
    let (json, _) = fixture(Protocol::H3)?;
    let (_, tls) = fixture(Protocol::H3)?;
    let ep = endpoint(tls)?;
    let mut c = Config::from_json(&json, 0)?;
    c.force = Some(Protocol::H3);
    c.remote_port = ep.local_addr()?.port();
    let server = tokio::spawn(server3(ep));
    let err = tokio::task::spawn_blocking(move || start(c))
        .await?
        .err()
        .context("accepted wrong key")?;
    assert!(format!("{err:#}").contains("SPKI mismatch"), "{err:#}");
    server.abort();
    Ok(())
}

#[tokio::test]
async fn reconnect_and_cancel_backoff() -> Result<()> {
    let (json, tls) = fixture(Protocol::H2)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let mut config = Config::from_json(&json, 0)?;
    config.force = Some(Protocol::H2);
    config.remote_port = address.port();
    let first = tokio::spawn(server2(listener, tls.clone()));
    let engine = tokio::task::spawn_blocking(move || start(config)).await??;
    let local = engine.local_addr();
    first.abort();
    let _ = first.await;
    timeout(Duration::from_secs(3), async {
        while engine.protocol().is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let server = tokio::spawn(server2(TcpListener::bind(address).await?, tls));
    timeout(Duration::from_secs(6), async {
        while engine.protocol().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert_eq!(engine.local_addr(), local);
    assert_eq!(engine.protocol(), Some(Protocol::H2));
    server.abort();
    timeout(Duration::from_secs(3), async {
        while engine.protocol().is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    engine.shutdown()?;
    let _ = TcpListener::bind(local).await?;
    Ok(())
}

#[test]
fn validate_tunnel_addresses() -> Result<()> {
    let (template, _) = fixture(Protocol::H3)?;
    let mut data: serde_json::Value = serde_json::from_str(&template)?;
    for (field, addr) in [
        ("ipv4", "224.0.0.1"),
        ("ipv4", "255.255.255.255"),
        ("ipv6", "ff02::1"),
        ("ipv6", "192.0.2.1"),
    ] {
        let mut invalid = data.clone();
        invalid[field] = addr.into();
        assert!(Config::from_json(&invalid.to_string(), 0).is_err());
    }
    for addr in ["", "2606:4700::1"] {
        data["ipv6"] = addr.into();
        Config::from_json(&data.to_string(), 0)?;
    }
    Ok(())
}
