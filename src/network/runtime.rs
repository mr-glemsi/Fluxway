use std::sync::OnceLock;

use tokio::runtime::{Builder, Runtime};

/// Shared lightweight Tokio runtime (2 worker threads) for non-blocking async
/// SOCKS5 routing and multiplex relaying with large 128 KB buffers.
pub fn network_runtime() -> Result<&'static Runtime, String> {
    static RT: OnceLock<Result<Runtime, String>> = OnceLock::new();
    RT.get_or_init(|| {
        Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(2)
            .thread_stack_size(512 * 1024)
            .enable_io()
            .enable_time()
            .thread_name("fluxway-net")
            .build()
            .map_err(|e| format!("Network runtime initialization failed: {e}"))
    })
    .as_ref()
    .map_err(Clone::clone)
}
