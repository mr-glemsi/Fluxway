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
    peer_response(packet, false)
}
fn peer_response(packet: &[u8], primary: bool) -> Option<Vec<u8>> {
    respond(packet, primary, false)
}
fn respond(packet: &[u8], primary: bool, unscaled: bool) -> Option<Vec<u8>> {
    use smoltcp::wire::*;
    let cap = smoltcp::phy::ChecksumCapabilities::default();
    let ip = Ipv4Packet::new_checked(packet).unwrap();
    let mut header = Ipv4Repr::parse(&ip, &cap).unwrap();
    if header.next_header == IpProtocol::Udp {
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(udp.dst_port(), 53);
        // Reproduce an unresponsive resolver, followed by a black-holed first A record.
        if (header.dst_addr == Ipv4Addr::new(1, 1, 1, 1)) != primary {
            return None;
        }
        if !primary {
            assert_eq!(header.dst_addr, Ipv4Addr::new(1, 0, 0, 1));
        }
        let mut dns = udp.payload().to_vec();
        let media = dns[12..].starts_with(b"\x05speed") || dns[12..].starts_with(b"\x03rr4");
        if !media {
            assert_eq!(&dns[12..], b"\x04echo\x04test\x00\x00\x01\x00\x01");
        }
        dns[2..4].copy_from_slice(&[0x81, 0x80]);
        dns[7] = if media { 1 } else { 2 };
        if !media {
            dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 99]);
        }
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
    if unscaled {
        seg.window_scale = None;
    }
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
    h2_peer(listener, tls, false).await
}
async fn h2_peer(listener: TcpListener, tls: rustls::ServerConfig, late: bool) -> Result<()> {
    let mut held: Option<bytes::BytesMut> = None;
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
        if late && packet[9]==17 && packet[16..20]==[1,0,0,1] {
            if let Some(mut response) = held.take() {
                // Deliver the primary answer only after the secondary query is on the wire.
                tx.send_data(response.split_to(2).freeze(),false)?;
                tx.send_data(response.freeze(),false)?;
            }
            continue;
        }
        if let Some(p) = peer_response(&packet,late) {
            wire::encode_varint(0, &mut frame)?;
            wire::encode_varint(p.len() as u64, &mut frame)?;
            frame.extend_from_slice(&p);
            if late && packet[9]==17 {held=Some(frame);} else {tx.send_data(frame.freeze(), false)?;}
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

#[tokio::test]
async fn h2_dns_accepts_fragmented_late_primary_after_backup_starts() -> Result<()> {
    let (json, tls) = fixture(Protocol::H2)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut c = Config::from_json(&json, 0)?;
    c.force = Some(Protocol::H2);
    c.remote_port = listener.local_addr()?.port();
    let server = tokio::spawn(h2_peer(listener, tls, true));
    let engine = tokio::task::spawn_blocking(move || start(c)).await??;
    let mut client = TcpStream::connect(engine.local_addr()).await?;
    client
        .write_all(b"\x05\x01\x00\x05\x01\x00\x03\x09echo.test\x00\x50")
        .await?;
    let mut reply = [0; 12];
    timeout(Duration::from_secs(5), client.read_exact(&mut reply)).await??;
    assert_eq!(&reply[..4], &[5, 0, 5, 0]);
    engine.shutdown()?;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn media_prefers_scaled_connection_before_forwarding_payload() -> Result<()> {
    exercise_media_scale(true).await
}

#[tokio::test]
async fn media_preserves_first_connection_when_alternate_stalls() -> Result<()> {
    exercise_media_scale(false).await
}

async fn exercise_media_scale(reply_to_trial: bool) -> Result<()> {
    use smoltcp::wire::{Ipv4Packet, TcpPacket};
    let (json, _) = fixture(Protocol::H3)?;
    let config = Config::from_json(&json, 0)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, mut out) = mpsc::channel(16);
    let (input, rx) = mpsc::channel(16);
    let runner =
        tokio::spawn(
            async move { proxy::run(&listener, &config, &Stats::default(), tx, rx).await },
        );
    let mut client = TcpStream::connect(addr).await?;
    client
        .write_all(b"CONNECT speed.cloudflare.com:443 HTTP/1.1\r\n\r\nmedia")
        .await?;
    let mut syns = Vec::new();
    loop {
        let packet = timeout(Duration::from_secs(2), out.recv()).await?.unwrap();
        let ip = Ipv4Packet::new_checked(&packet[2..]).unwrap();
        if packet[11] == 6 {
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            if tcp.syn() {
                if syns.last() != Some(&tcp.src_port()) {
                    syns.push(tcp.src_port());
                }
                if syns.len() == 2 && !reply_to_trial {
                    continue;
                }
            }
            if !tcp.payload().is_empty() {
                assert_eq!(syns.len(), 2);
                assert_eq!(tcp.src_port(), syns[usize::from(reply_to_trial)]);
                assert_eq!(tcp.payload(), b"media");
                break;
            }
        }
        if let Some(p) = respond(&packet[2..], true, syns.len() == 1) {
            input.send(p.into()).await?;
        }
    }
    runner.abort();
    Ok(())
}

#[tokio::test]
async fn browser_payload_wakes_established_flow_without_timer_or_tunnel_traffic() -> Result<()> {
    let (json, _) = fixture(Protocol::H3)?;
    let config = Config::from_json(&json, 0)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, mut packets) = mpsc::channel(16);
    let (input, rx) = mpsc::channel(16);
    // Isolate local readiness from the periodic protocol timer.
    let task = tokio::spawn(async move {
        proxy::run_with_tick(
            &listener,
            &config,
            &Stats::default(),
            tx,
            rx,
            Duration::from_secs(5),
        )
        .await
    });
    let mut client = TcpStream::connect(addr).await?;
    client
        .write_all(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 1, 1, 187])
        .await?;
    let syn = timeout(Duration::from_secs(2), packets.recv())
        .await?
        .unwrap();
    input
        .send(respond(&syn[2..], true, false).unwrap().into())
        .await?;
    let mut reply = [0; 12];
    timeout(Duration::from_secs(2), client.read_exact(&mut reply)).await??;
    assert_eq!(&reply[..4], &[5, 0, 5, 0]);
    for payload in [b"request".as_slice(), b"window update"] {
        client.write_all(payload).await?;
        timeout(Duration::from_millis(500), async {
            loop {
                let packet = packets.recv().await.unwrap();
                if packet.ends_with(payload) {
                    input
                        .send(respond(&packet[2..], true, false).unwrap().into())
                        .await
                        .unwrap();
                    break;
                }
            }
        })
        .await?;
        let mut echo = vec![0; payload.len()];
        timeout(Duration::from_millis(500), client.read_exact(&mut echo)).await??;
        assert_eq!(echo, payload);
    }
    task.abort();
    Ok(())
}

#[tokio::test]
async fn socks_googlevideo_retries_without_free_bulk_slots() -> Result<()> {
    use smoltcp::wire::{Ipv4Packet, TcpPacket, TcpRepr};
    let (json, _) = fixture(Protocol::H3)?;
    let config = Config::from_json(&json, 0)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, mut out) = mpsc::channel(32);
    let (input, rx) = mpsc::channel(32);
    let runner =
        tokio::spawn(
            async move { proxy::run(&listener, &config, &Stats::default(), tx, rx).await },
        );
    let mut clients = Vec::new();
    for index in 0..7 {
        let mut client = TcpStream::connect(addr).await?;
        client
            .write_all(b"\x05\x01\x00\x05\x01\x00\x03\x13rr4.googlevideo.com\x01\xbbmedia")
            .await?;
        let mut ports = Vec::new();
        loop {
            let packet = timeout(Duration::from_secs(2), out.recv()).await?.unwrap();
            let ip = Ipv4Packet::new_checked(&packet[2..]).unwrap();
            if packet[11] == 6 {
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                if tcp.syn() {
                    let repr = TcpRepr::parse(
                        &tcp,
                        &ip.src_addr().into(),
                        &ip.dst_addr().into(),
                        &Default::default(),
                    )
                    .unwrap();
                    assert!(repr.window_scale.is_some_and(|shift| shift > 0));
                    ports.push(tcp.src_port());
                }
                if !tcp.payload().is_empty() {
                    assert_eq!(ports.len(), if index == 6 { 3 } else { 1 });
                    assert_eq!(Some(&tcp.src_port()), ports.last());
                    assert_eq!(tcp.payload(), b"media");
                    break;
                }
            }
            if let Some(p) = respond(&packet[2..], true, index == 6 && ports.len() < 3) {
                input.send(p.into()).await?;
            }
        }
        clients.push(client);
    }
    runner.abort();
    Ok(())
}

#[tokio::test]
async fn h3_survives_mpv_http_connect_resets_and_concurrent_ranges() -> Result<()> {
    let (json, tls) = fixture(Protocol::H3)?;
    let mut cfg_srv = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));
    let mut tp = quinn::TransportConfig::default();
    tp.datagram_receive_buffer_size(Some(1 << 20));
    cfg_srv.transport_config(Arc::new(tp));
    let endpoint = quinn::Endpoint::server(cfg_srv, "127.0.0.1:0".parse()?)?;
    let remote_port = endpoint.local_addr()?.port();
    let srv = tokio::spawn(server3(endpoint));

    let mut cfg = Config::from_json(&json, 0)?;
    cfg.remote_port = remote_port;
    cfg.force = Some(Protocol::H3);
    cfg.congestion = Some(Congestion::Bbrv3);
    let engine = tokio::task::spawn_blocking(move || start(cfg)).await??;
    let addr = engine.local_addr();

    // 1. Rapid HTTP CONNECT + abrupt RST (SO_LINGER=0) and malformed HTTP requests.
    for i in 0..12 {
        let mut s = TcpStream::connect(addr).await?;
        let _ = socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO));
        if i % 2 == 0 {
            let _ = s
                .write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
                .await;
        } else {
            let _ = s.write_all(b"BAD_METHOD /broken HTTP/1.1\r\n\r\n").await;
        }
        drop(s);
    }

    // 2. Concurrent mpv-style HTTP CONNECT streams carrying Range requests.
    let mut tasks = JoinSet::new();
    for _ in 0..6 {
        tasks.spawn(async move {
            let mut s = TcpStream::connect(addr).await?;
            s.write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
                .await?;
            let mut hdr = [0u8; 39];
            timeout(Duration::from_secs(4), s.read_exact(&mut hdr)).await??;
            assert!(hdr.starts_with(b"HTTP/1.1 200"));
            let req = b"GET /video HTTP/1.1\r\nRange: bytes=0-65535\r\n\r\n";
            s.write_all(req).await?;
            let mut reply = vec![0u8; req.len()];
            timeout(Duration::from_secs(4), s.read_exact(&mut reply)).await??;
            assert_eq!(reply, req);
            Ok::<(), anyhow::Error>(())
        });
    }
    while let Some(res) = tasks.join_next().await {
        res??;
    }

    // 3. Engine must still be on H3 and accepting fresh connections cleanly.
    assert_eq!(engine.protocol(), Some(Protocol::H3));
    let mut probe = TcpStream::connect(addr).await?;
    probe
        .write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
        .await?;
    let mut hdr = [0u8; 39];
    timeout(Duration::from_secs(4), probe.read_exact(&mut hdr)).await??;
    assert!(hdr.starts_with(b"HTTP/1.1 200"));

    engine.shutdown()?;
    srv.abort();
    Ok(())
}

#[tokio::test]
async fn low_rx_backpressure_prevents_smoltcp_window_underflow_panic() -> Result<()> {
    use smoltcp::wire::*;
    let (json, _) = fixture(Protocol::H3)?;
    let cfg = Config::from_json(&json, 0)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let stats = Arc::new(Stats::default());
    let (tx, mut out) = mpsc::channel(4096);
    let (input, rx) = mpsc::channel(4096);
    let runner = tokio::spawn(async move { proxy::run(&listener, &cfg, &stats, tx, rx).await });

    // Open a 4 MiB bulk flow (WSCALE=7 -> 128-byte window quantum) and stop reading.
    let mut client = TcpStream::connect(addr).await?;
    client
        .write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
        .await?;

    let (client_port, peer_seq_start, client_seq) = loop {
        let packet = timeout(Duration::from_secs(2), out.recv()).await?.unwrap();
        let ip = Ipv4Packet::new_checked(&packet[2..]).unwrap();
        if ip.next_header() == IpProtocol::Udp {
            if let Some(p) = respond(&packet[2..], true, false) {
                input.send(p.into()).await?;
            }
            continue;
        }
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        if tcp.syn() && !tcp.ack() {
            if let Some(p) = respond(&packet[2..], true, false) {
                let sp = tcp.src_port();
                let cseq = tcp.seq_number() + 1;
                input.send(p.into()).await?;
                break (sp, TcpSeqNumber(101), cseq);
            }
        }
    };

    // Wait for HTTP 200 Connection Established, then intentionally DO NOT read payload.
    let mut hdr = [0u8; 39];
    timeout(Duration::from_secs(2), client.read_exact(&mut hdr)).await??;
    assert!(hdr.starts_with(b"HTTP/1.1 200"));

    // Flood > 4.2 MiB of incoming 1200-byte TCP segments while client is stalled.
    // Without RX headroom protection, smoltcp 0.12.0 panics in `last_scaled_window()`.
    let cap = smoltcp::phy::ChecksumCapabilities::default();
    let payload = [0xABu8; 1200];
    let mut seq = peer_seq_start;
    for _ in 0..3700 {
        while out.try_recv().is_ok() {}
        let mut hdr_ip = Ipv4Repr {
            src_addr: Ipv4Addr::new(192, 0, 2, 1),
            dst_addr: Ipv4Addr::new(172, 16, 0, 2),
            next_header: IpProtocol::Tcp,
            payload_len: 20 + payload.len(),
            hop_limit: 64,
        };
        let seg = TcpRepr {
            src_port: 443,
            dst_port: client_port,
            control: TcpControl::None,
            seq_number: seq,
            ack_number: Some(client_seq),
            window_len: 65535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &payload,
        };
        hdr_ip.payload_len = seg.buffer_len();
        let mut raw = vec![0u8; 20 + hdr_ip.payload_len];
        hdr_ip.emit(&mut Ipv4Packet::new_unchecked(&mut raw[..]), &cap);
        seg.emit(
            &mut TcpPacket::new_unchecked(&mut raw[20..]),
            &hdr_ip.src_addr.into(),
            &hdr_ip.dst_addr.into(),
            &cap,
        );
        input.send(raw.into()).await?;
        seq += payload.len();
    }

    // Drain some bytes from client and verify proxy::run is STILL alive (did not panic).
    let mut sink = vec![0u8; 64 * 1024];
    let n = timeout(Duration::from_secs(2), client.read(&mut sink)).await??;
    assert!(n > 0);
    assert!(!runner.is_finished(), "proxy::run panicked under low RX space");

    runner.abort();
    Ok(())
}

#[tokio::test]
async fn concurrent_connect_stays_fast_under_bulk_load_and_dropped_syn() -> Result<()> {
    use smoltcp::wire::*;
    let (json, _) = fixture(Protocol::H3)?;
    let cfg = Config::from_json(&json, 0)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let stats = Arc::new(Stats::default());
    let (tx, mut out) = mpsc::channel(4096);
    let (input, rx) = mpsc::channel(4096);
    let runner = tokio::spawn(async move { proxy::run(&listener, &cfg, &stats, tx, rx).await });

    // Background network simulator: responds to DNS & TCP SYNs (intentionally dropping the
    // very first probe SYN to verify fast ~300ms single-IP SYN retry) while flooding bulk RX.
    let input_sim = input.clone();
    let sim = tokio::spawn(async move {
        let mut bulk_port: Option<(u16, TcpSeqNumber, TcpSeqNumber)> = None;
        let mut dropped_first_probe_syn = false;
        let cap = smoltcp::phy::ChecksumCapabilities::default();
        let payload = [0xCDu8; 1200];
        let mut ticker = tokio::time::interval(Duration::from_millis(2));
        loop {
            tokio::select! {
                Some(packet) = out.recv() => {
                    let raw = &packet[2..];
                    let Ok(ip) = Ipv4Packet::new_checked(raw) else { continue };
                    if ip.next_header() == IpProtocol::Udp {
                        if let Some(p) = respond(raw, true, false) {
                            let _ = input_sim.send(p.into()).await;
                        }
                        continue;
                    }
                    if ip.next_header() == IpProtocol::Tcp {
                        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else { continue };
                        if tcp.syn() && !tcp.ack() {
                            if bulk_port.is_none() {
                                if let Some(p) = respond(raw, true, false) {
                                    bulk_port = Some((tcp.src_port(), TcpSeqNumber(101), tcp.seq_number() + 1));
                                    let _ = input_sim.send(p.into()).await;
                                }
                            } else if !dropped_first_probe_syn {
                                // Drop the first probe SYN to verify ~300ms fast SYN retry.
                                dropped_first_probe_syn = true;
                            } else if let Some(p) = respond(raw, true, false) {
                                let _ = input_sim.send(p.into()).await;
                            }
                        }
                    }
                }
                _ = ticker.tick(), if bulk_port.is_some() => {
                    let (bp, seq, cseq) = bulk_port.as_mut().unwrap();
                    for _ in 0..16 {
                        let mut hdr_ip = Ipv4Repr {
                            src_addr: Ipv4Addr::new(192, 0, 2, 1),
                            dst_addr: Ipv4Addr::new(172, 16, 0, 2),
                            next_header: IpProtocol::Tcp,
                            payload_len: 20 + payload.len(),
                            hop_limit: 64,
                        };
                        let seg = TcpRepr {
                            src_port: 443,
                            dst_port: *bp,
                            control: TcpControl::None,
                            seq_number: *seq,
                            ack_number: Some(*cseq),
                            window_len: 65535,
                            window_scale: None,
                            max_seg_size: None,
                            sack_permitted: false,
                            sack_ranges: [None, None, None],
                            timestamp: None,
                            payload: &payload,
                        };
                        hdr_ip.payload_len = seg.buffer_len();
                        let mut raw = vec![0u8; 20 + hdr_ip.payload_len];
                        hdr_ip.emit(&mut Ipv4Packet::new_unchecked(&mut raw[..]), &cap);
                        seg.emit(
                            &mut TcpPacket::new_unchecked(&mut raw[20..]),
                            &hdr_ip.src_addr.into(),
                            &hdr_ip.dst_addr.into(),
                            &cap,
                        );
                        if input_sim.try_send(raw.into()).is_err() {
                            break;
                        }
                        *seq += payload.len();
                    }
                }
            }
        }
    });

    // 1. Start bulk download stream and continuously drain it (simulating mpv streaming).
    let mut bulk = TcpStream::connect(addr).await?;
    bulk.write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
        .await?;
    let mut hdr = [0u8; 39];
    timeout(Duration::from_secs(2), bulk.read_exact(&mut hdr)).await??;
    assert!(hdr.starts_with(b"HTTP/1.1 200"));
    let bulk_drainer = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match bulk.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });

    // 2. First probe has its initial SYN dropped; fast ~300ms SYN retry must recover well under 900ms.
    let t0 = std::time::Instant::now();
    let mut p0 = TcpStream::connect(addr).await?;
    p0.write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
        .await?;
    timeout(Duration::from_secs(2), p0.read_exact(&mut hdr)).await??;
    assert!(hdr.starts_with(b"HTTP/1.1 200"));
    let retry_elapsed = t0.elapsed();
    assert!(
        retry_elapsed < Duration::from_millis(900),
        "fast SYN retry under bulk load took {:?} (expected <900ms)",
        retry_elapsed
    );

    // 3. Subsequent concurrent probes under bulk load must stay under 500ms.
    for idx in 0..4 {
        let t = std::time::Instant::now();
        let mut probe = TcpStream::connect(addr).await?;
        probe
            .write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
            .await?;
        timeout(Duration::from_secs(2), probe.read_exact(&mut hdr)).await??;
        assert!(hdr.starts_with(b"HTTP/1.1 200"));
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "probe {idx} under bulk load took {:?} (expected <500ms)",
            t.elapsed()
        );
    }

    bulk_drainer.abort();
    sim.abort();
    runner.abort();
    Ok(())
}

#[tokio::test]
async fn extreme_connection_storm_and_malformed_protocol_fuzzing() -> Result<()> {
    let (json, tls) = fixture(Protocol::H3)?;
    let mut cfg_srv = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));
    let mut tp = quinn::TransportConfig::default();
    tp.datagram_receive_buffer_size(Some(1 << 20));
    cfg_srv.transport_config(Arc::new(tp));
    let endpoint = quinn::Endpoint::server(cfg_srv, "127.0.0.1:0".parse()?)?;
    let remote_port = endpoint.local_addr()?.port();
    let srv = tokio::spawn(server3(endpoint));

    let mut cfg = Config::from_json(&json, 0)?;
    cfg.remote_port = remote_port;
    cfg.force = Some(Protocol::H3);
    cfg.congestion = Some(Congestion::Bbrv3);
    let engine = tokio::task::spawn_blocking(move || start(cfg)).await??;
    let addr = engine.local_addr();

    // 1. Blast 180 concurrent adversarial / malformed / RST / valid clients (> 128 accept cap).
    let oversized_hdr = format!(
        "CONNECT echo.test:443 HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
        "A".repeat(40_000)
    );
    let adversarial_payloads: Vec<Vec<u8>> = vec![
        oversized_hdr.into_bytes(),
        b"CONNECT echo.test HTTP/1.1\r\n\r\n".to_vec(),
        b"CONNECT user@echo.test:443 HTTP/1.1\r\n\r\n".to_vec(),
        b"POST http://echo.test/ HTTP/1.1\r\nContent-Length: 99\r\n\r\n".to_vec(),
        b"GET http://echo.test/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
        b"GET http://echo.test/".to_vec(),
        vec![0x05, 0x01, 0x02],
        vec![0x05, 0x01, 0x00, 0x05, 0x02, 0x00, 0x01, 1, 1, 1, 1, 0, 80],
        vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x99, 1, 2, 3, 4],
        vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 0x04, 0xFF, 0xFE, 0xFD, 0xFC, 0, 80],
        vec![0xFF, 0x00, 0x13, 0x37],
        vec![],
    ];

    let mut tasks = JoinSet::new();
    for i in 0..180usize {
        let payload = adversarial_payloads[i % adversarial_payloads.len()].clone();
        tasks.spawn(async move {
            let Ok(Ok(mut s)) = timeout(Duration::from_secs(3), TcpStream::connect(addr)).await
            else {
                return;
            };
            if i % 3 == 0 {
                let _ = socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO));
            }
            if !payload.is_empty() {
                let _ = s.write_all(&payload).await;
            }
            if i % 4 == 0 {
                let mut sink = [0u8; 64];
                let _ = timeout(Duration::from_millis(40), s.read(&mut sink)).await;
            }
        });
    }
    while tasks.join_next().await.is_some() {}

    // 2. Engine must still be on H3 and immediately serve a clean end-to-end echo.
    assert_eq!(engine.protocol(), Some(Protocol::H3));
    let mut probe = timeout(Duration::from_secs(3), TcpStream::connect(addr)).await??;
    probe
        .write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
        .await?;
    let mut hdr = [0u8; 39];
    timeout(Duration::from_secs(3), probe.read_exact(&mut hdr)).await??;
    assert!(hdr.starts_with(b"HTTP/1.1 200"));
    probe.write_all(b"post-storm-ok").await?;
    let mut reply = [0u8; 13];
    timeout(Duration::from_secs(3), probe.read_exact(&mut reply)).await??;
    assert_eq!(&reply, b"post-storm-ok");

    engine.shutdown()?;
    srv.abort();
    Ok(())
}

#[tokio::test]
async fn extreme_rx_ooo_corrupt_packets_and_zero_window_chaos() -> Result<()> {
    use smoltcp::wire::*;
    let (json, _) = fixture(Protocol::H3)?;
    let cfg = Config::from_json(&json, 0)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let stats = Arc::new(Stats::default());
    let (tx, mut out) = mpsc::channel(4096);
    let (input, rx) = mpsc::channel(4096);
    let runner = tokio::spawn(async move { proxy::run(&listener, &cfg, &stats, tx, rx).await });

    // Open a stalled bulk client (never reads after 200 OK).
    let mut client = TcpStream::connect(addr).await?;
    client
        .write_all(b"CONNECT echo.test:443 HTTP/1.1\r\nHost: echo.test:443\r\n\r\n")
        .await?;
    let (client_port, peer_seq_start, client_seq) = loop {
        let packet = timeout(Duration::from_secs(2), out.recv()).await?.unwrap();
        let ip = Ipv4Packet::new_checked(&packet[2..]).unwrap();
        if ip.next_header() == IpProtocol::Udp {
            if let Some(p) = respond(&packet[2..], true, false) {
                input.send(p.into()).await?;
            }
            continue;
        }
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        if tcp.syn() && !tcp.ack() {
            if let Some(p) = respond(&packet[2..], true, false) {
                let sp = tcp.src_port();
                let cseq = tcp.seq_number() + 1;
                input.send(p.into()).await?;
                break (sp, TcpSeqNumber(101), cseq);
            }
        }
    };
    let mut hdr = [0u8; 39];
    timeout(Duration::from_secs(2), client.read_exact(&mut hdr)).await??;
    assert!(hdr.starts_with(b"HTTP/1.1 200"));

    // 1. Inject truncated, garbage, and bad-version IP packets into link.input.
    for junk in [
        vec![],
        vec![0x45],
        vec![0x45; 19],
        vec![0x60; 39],
        vec![0xFF; 64],
        vec![0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 6, 0, 0, 1, 1, 1, 1, 172, 16, 0, 2],
    ] {
        input.send(junk.into()).await?;
    }

    // 2. Flood out-of-order + gap-filling + overlapping TCP segments up to and past 4 MiB RX cap.
    let cap = smoltcp::phy::ChecksumCapabilities::default();
    let payload = [0x5Au8; 1200];
    let make_seg = |seq: TcpSeqNumber, data: &[u8]| -> Vec<u8> {
        let mut hdr_ip = Ipv4Repr {
            src_addr: Ipv4Addr::new(192, 0, 2, 1),
            dst_addr: Ipv4Addr::new(172, 16, 0, 2),
            next_header: IpProtocol::Tcp,
            payload_len: 20 + data.len(),
            hop_limit: 64,
        };
        let seg = TcpRepr {
            src_port: 443,
            dst_port: client_port,
            control: TcpControl::None,
            seq_number: seq,
            ack_number: Some(client_seq),
            window_len: 65535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: data,
        };
        hdr_ip.payload_len = seg.buffer_len();
        let mut raw = vec![0u8; 20 + hdr_ip.payload_len];
        hdr_ip.emit(&mut Ipv4Packet::new_unchecked(&mut raw[..]), &cap);
        seg.emit(
            &mut TcpPacket::new_unchecked(&mut raw[20..]),
            &hdr_ip.src_addr.into(),
            &hdr_ip.dst_addr.into(),
            &cap,
        );
        raw
    };

    // Send 3800 segments with deliberate out-of-order pairs & gap fills near the 4 MiB boundary.
    let mut seq = peer_seq_start;
    for chunk in 0..1900usize {
        while out.try_recv().is_ok() {}
        let s1 = seq;
        let s2 = seq + payload.len();
        if chunk % 5 == 0 {
            input.send(make_seg(s2, &payload).into()).await?;
            input.send(make_seg(s1, &payload).into()).await?;
            input.send(make_seg(s1, &payload[..600]).into()).await?;
        } else {
            input.send(make_seg(s1, &payload).into()).await?;
            input.send(make_seg(s2, &payload).into()).await?;
        }
        seq += payload.len() * 2;
    }

    // Verify proxy::run did NOT panic and client can still drain buffered data cleanly.
    let mut sink = vec![0u8; 64 * 1024];
    let n = timeout(Duration::from_secs(2), client.read(&mut sink)).await??;
    assert!(n > 0);
    assert!(
        !runner.is_finished(),
        "proxy::run panicked under out-of-order / corrupt packet chaos"
    );

    runner.abort();
    Ok(())
}
