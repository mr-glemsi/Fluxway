use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::core::settings::sanitize_domain;
use crate::network::ports::allocate_port;

pub const DEFAULT_YOUTUBE_DOMAINS: &[&str] = &[
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "youtu.be",
];

pub fn generate_pac_script(socks_port: u16, custom_domains: &[String]) -> String {
    let mut domains: Vec<String> = DEFAULT_YOUTUBE_DOMAINS
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    for raw in custom_domains {
        if let Some(d) = sanitize_domain(raw) {
            if !domains.contains(&d) {
                domains.push(d);
            }
        }
    }

    let js_list = domains
        .iter()
        .map(|d| format!("    \"{d}\""))
        .collect::<Vec<_>>()
        .join(",\n");

    format!(
        r#"function FindProxyForURL(url, host) {{
  var h = (host || "").toLowerCase();
  var domains = [
{js_list}
  ];
  for (var i = 0; i < domains.length; i++) {{
    var d = domains[i];
    if (h === d || dnsDomainIs(h, "." + d)) {{
      return "SOCKS5 127.0.0.1:{socks_port}; DIRECT";
    }}
  }}
  return "DIRECT";
}}
"#
    )
}

const NOT_FOUND_RESP: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";

fn build_pac_http_response(socks_port: u16, custom_domains: &[String]) -> Arc<Vec<u8>> {
    let body = generate_pac_script(socks_port, custom_domains);
    let resp = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/x-ns-proxy-autoconfig\r\n\
         Cache-Control: no-store, no-cache\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        body
    );
    Arc::new(resp.into_bytes())
}

pub struct PacServer {
    port: u16,
    response: Arc<RwLock<Arc<Vec<u8>>>>,
    stop_flag: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PacServer {
    pub fn start(
        preferred_port: u16,
        socks_port: u16,
        custom_domains: &[String],
    ) -> Result<Self, String> {
        let mut port = allocate_port(preferred_port)?;
        let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(l) => l,
            Err(_) => {
                port = allocate_port(0)?;
                TcpListener::bind((Ipv4Addr::LOCALHOST, port))
                    .map_err(|e| format!("Failed to bind PAC server on port {port}: {e}"))?
            }
        };

        let response = Arc::new(RwLock::new(build_pac_http_response(
            socks_port,
            custom_domains,
        )));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let resp_bg = Arc::clone(&response);
        let stop_bg = Arc::clone(&stop_flag);

        let thread = thread::Builder::new()
            .name("pac-server".to_string())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        continue;
                    };
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    handle_client(stream, &resp_bg);
                }
            })
            .map_err(|e| format!("Failed to spawn PAC server thread: {e}"))?;

        Ok(Self {
            port,
            response,
            stop_flag,
            thread: Some(thread),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/proxy.pac", self.port)
    }

    pub fn update_config(&self, socks_port: u16, custom_domains: &[String]) {
        let new_resp = build_pac_http_response(socks_port, custom_domains);
        if let Ok(mut guard) = self.response.write() {
            *guard = new_resp;
        }
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        // Wake blocking accept() loop cleanly.
        let _ = TcpStream::connect_timeout(
            &(Ipv4Addr::LOCALHOST, self.port).into(),
            Duration::from_millis(200),
        );
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PacServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_client(mut stream: TcpStream, response: &Arc<RwLock<Arc<Vec<u8>>>>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));

    let mut req_buf = [0u8; 512];
    let n = match stream.read(&mut req_buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let line_end = req_buf[..n]
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(n);
    let first_line = &req_buf[..line_end];
    let path = first_line
        .split(|&b| b == b' ' || b == b'\t')
        .filter(|s| !s.is_empty())
        .nth(1)
        .unwrap_or(b"/");
    let path = path.split(|&b| b == b'?').next().unwrap_or(b"/");

    if path.eq_ignore_ascii_case(b"/proxy.pac") {
        let cached = response.read().ok().map(|g| Arc::clone(&*g));
        if let Some(bytes) = cached {
            let _ = stream.write_all(&bytes);
        } else {
            let _ = stream.write_all(NOT_FOUND_RESP);
        }
    } else {
        let _ = stream.write_all(NOT_FOUND_RESP);
    }
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}
