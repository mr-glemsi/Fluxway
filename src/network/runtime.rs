use std::sync::OnceLock;

use tokio::runtime::{Builder, Runtime};

/// Shared lightweight Tokio runtime (2 worker threads) for non-blocking async
/// SOCKS5 routing and multiplex relaying with large 128 KB buffers.
pub fn network_runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        Builder::new_multi_thread()
            .worker_threads(2)
            .enable_io()
            .enable_time()
            .thread_name("fluxway-net")
            .build()
            .expect("Failed to initialize Tokio network runtime")
    })
}
