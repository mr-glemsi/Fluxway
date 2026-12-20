use std::time::Duration;

use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

/// Builds a `ureq::Agent` explicitly configured with Windows `NativeTls` (SChannel)
/// and platform root certificates. `ureq 3` defaults to `Rustls` even when only
/// `native-tls` is compiled in, so every HTTPS caller MUST go through this helper.
pub fn build_http_agent(
    timeout_global: Duration,
    timeout_connect: Option<Duration>,
    socks_port: Option<u16>,
) -> Result<ureq::Agent, String> {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();

    let mut builder = ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout_global));

    if let Some(conn_timeout) = timeout_connect {
        builder = builder.timeout_connect(Some(conn_timeout));
    }

    if let Some(port) = socks_port {
        // Use `socks5h://` so DNS resolves inside the tunnel and Traffic Log sees real hostnames.
        let proxy_uri = format!("socks5h://127.0.0.1:{port}");
        let proxy =
            ureq::Proxy::new(&proxy_uri).map_err(|e| format!("Invalid SOCKS5 proxy URI: {e}"))?;
        builder = builder.proxy(Some(proxy));
    } else {
        builder = builder.proxy(None);
    }

    Ok(builder.build().new_agent())
}
