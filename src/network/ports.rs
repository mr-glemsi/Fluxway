use std::net::{Ipv4Addr, TcpListener};

/// Attempts to bind `127.0.0.1:<preferred>`, falling back to an OS-assigned ephemeral port.
pub fn allocate_port(preferred: u16) -> Result<u16, String> {
    if preferred > 0 {
        if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, preferred)) {
            let port = listener
                .local_addr()
                .map_err(|e| format!("local_addr failed: {e}"))?
                .port();
            return Ok(port);
        }
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("Failed to allocate ephemeral port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?
        .port();
    Ok(port)
}

/// Allocates `count` distinct localhost TCP ports simultaneously so they do not collide.
pub fn allocate_distinct_ports(
    count: usize,
    preferred_first: Option<u16>,
) -> Result<Vec<u16>, String> {
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);

    for i in 0..count {
        let listener = if i == 0 {
            if let Some(pref) = preferred_first.filter(|&p| p > 0) {
                match TcpListener::bind((Ipv4Addr::LOCALHOST, pref)) {
                    Ok(l) => l,
                    Err(_) => TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                        .map_err(|e| format!("Failed to bind fallback port: {e}"))?,
                }
            } else {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                    .map_err(|e| format!("Failed to bind ephemeral port: {e}"))?
            }
        } else {
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .map_err(|e| format!("Failed to bind distinct ephemeral port: {e}"))?
        };
        let port = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?
            .port();
        listeners.push(listener);
        ports.push(port);
    }

    drop(listeners);
    Ok(ports)
}
