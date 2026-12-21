//! Local HTTP/1 proxy requests. DNS is always handled by the embedded IP stack.
use anyhow::{ensure, Context, Result};
use http::{uri::Authority, Uri};
use tokio::{io::AsyncReadExt, net::TcpStream};

pub async fn is_socks5(stream: &TcpStream) -> std::io::Result<bool> {
    let mut byte = [0];
    if stream.peek(&mut byte).await? == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(byte[0] == 5)
}

pub struct Request {
    pub host: String,
    pub port: u16,
    pub raw: Vec<u8>,
    pub(crate) forward: Option<Vec<u8>>,
}

pub async fn read_request(stream: &mut TcpStream) -> Result<Request> {
    // Consume only the header. A TLS ClientHello may share its last segment.
    let mut raw = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = stream.peek(&mut buf).await?;
        ensure!(n > 0, "truncated HTTP request");
        let old = raw.len();
        raw.extend_from_slice(&buf[..n]);
        let end = raw[old.saturating_sub(3)..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| old.saturating_sub(3) + i + 4);
        raw.truncate(end.unwrap_or(raw.len()));
        ensure!(raw.len() <= 32768, "HTTP header too large");
        stream.read_exact(&mut raw[old..]).await?;
        if end.is_some() {
            return parse(raw);
        }
    }
}

fn parse(raw: Vec<u8>) -> Result<Request> {
    let mut headers = [httparse::EMPTY_HEADER; 96];
    let mut req = httparse::Request::new(&mut headers);
    ensure!(req.parse(&raw)?.is_complete(), "incomplete request");
    let method = req.method.context("missing method")?;
    let target = req.path.context("missing target")?;
    let (authority, forward) = if method == "CONNECT" {
        let authority = target.parse::<Authority>()?;
        ensure!(authority.port_u16().is_some(), "missing CONNECT port");
        (authority, None)
    } else {
        // One bodyless origin request per connection. Never relay proxy credentials
        // or a subsequent absolute-form request to this origin.
        ensure!(matches!(method, "GET" | "HEAD"), "unsupported HTTP method");
        let uri = target.parse::<Uri>()?;
        ensure!(uri.scheme_str() == Some("http"), "expected http URL");
        let authority = uri.authority().context("missing host")?.clone();
        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        let mut out =
            format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n")
                .into_bytes();
        for h in req.headers.iter() {
            let key = h.name.to_ascii_lowercase();
            ensure!(
                key != "transfer-encoding" && (key != "content-length" || h.value == b"0"),
                "unexpected body"
            );
            if matches!(
                key.as_str(),
                "host" | "connection" | "keep-alive" | "upgrade" | "te" | "trailer"
            ) || key.starts_with("proxy-")
            {
                continue;
            }
            out.extend_from_slice(h.name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        (authority, Some(out))
    };
    let host = authority.host().trim_matches(['[', ']']).to_owned();
    ensure!(
        !host.is_empty() && !authority.as_str().contains('@'),
        "invalid host"
    );
    let port = authority.port_u16().unwrap_or(80);
    ensure!(
        port != 0 && (authority.port().is_some() || authority.as_str() == authority.host()),
        "invalid port"
    );
    Ok(Request {
        host,
        port,
        raw,
        forward,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    #[tokio::test]
    async fn peek_preserves_socks_and_http_data() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        for byte in [5, b'C', b'G'] {
            let mut sender = TcpStream::connect(listener.local_addr()?).await?;
            let (mut receiver, _) = listener.accept().await?;
            sender.write_all(&[byte]).await?;
            assert_eq!(is_socks5(&receiver).await?, byte == 5);
            assert_eq!(receiver.read_u8().await?, byte);
        }
        Ok(())
    }

    #[test]
    fn http_targets_and_proxy_headers() -> Result<()> {
        let request = parse(b"CONNECT [::1]:443 HTTP/1.0\r\n\r\n".to_vec())?;
        assert_eq!((request.host.as_str(), request.port), ("::1", 443));
        assert!(parse(b"CONNECT host HTTP/1.1\r\n\r\n".to_vec()).is_err());
        let get = parse(b"GET http://echo.test/a?q=1 HTTP/1.1\r\nProxy-Authorization: private\r\nRange: bytes=0-1\r\n\r\n".to_vec())?;
        assert_eq!(get.forward.unwrap(), b"GET /a?q=1 HTTP/1.1\r\nHost: echo.test\r\nConnection: close\r\nRange: bytes=0-1\r\n\r\n");
        Ok(())
    }
}
