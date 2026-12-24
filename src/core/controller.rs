use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::NetworkManagement::IpHelper::NotifyAddrChange;

use crate::core::diagnostics::copy_diagnostics_to_clipboard;
use crate::core::logger::Logger;
use crate::core::masque::{MasqueManager, MasqueStartOptions};
use crate::core::paths::AppPaths;
use crate::core::settings::{
    ActiveProtocol, ProtocolMode, RoutingMode, Settings, IDENTITY_REGEN_COOLDOWN_SECS,
};
use crate::core::state::{AppSnapshot, TelemetrySnapshot, TrayIconColor, TunnelStatus};
use crate::network::connectivity::{is_network_ready, probe_socks5_health, wait_for_network};
use crate::network::pac_server::PacServer;
use crate::network::ports::allocate_port;
use crate::network::socks_router::SocksRouter;
use crate::network::speed_test::{run_youtube_comparison, TunnelTestResult};
use crate::network::traffic_log::TrafficLog;
use crate::win32::autostart::set_autostart;
use crate::win32::proxy::{apply_system_pac, cleanup_pac_if_owned, is_manual_proxy_enabled};
use crate::win32::util::unix_now_secs;

const WATCHDOG_INTERVAL: Duration = Duration::from_secs(15);
const STARTUP_PROBE_TIMEOUT: Duration = Duration::from_secs(7);
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(12);
const PROXY_CHECK_INTERVAL: Duration = Duration::from_secs(10);

const VERIFY_BACKOFF: Duration = Duration::from_secs(2);
const VERIFY_LIMIT: u32 = 3;
const SLOW_H3_MS: u32 = 1_000;
const HEALTHY_QUIC_RTT_MS: u32 = 300;
const SLOW_QUIC_RTT_MS: u32 = 800;

#[derive(Debug, PartialEq)]
enum PathDecision {
    Ready(u32),
    Fallback(String),
    Restart(String),
}

// Keep slow successful CONNECTs separate from outright failures. The callback
// receives the backoff flag and returns None if this generation was cancelled.
fn verify_path(
    protocol: ActiveProtocol,
    mut warmup: bool,
    mut probe: impl FnMut(bool) -> Option<Result<(u32, Option<u32>), String>>,
) -> Option<PathDecision> {
    let mut failures = 0;
    let mut slow = 0;
    let mut retry = false;
    loop {
        match probe(retry)? {
            Ok((ms, quic_ms)) => {
                let warming = std::mem::take(&mut warmup);
                let recovered = failures > 0;
                failures = 0;
                // When QUIC RTT is healthy (<300 ms), slow remote TCP CONNECT is NOT H3
                // degradation (e.g. remote SYN throttling or heavy media load). Only fall
                // back from H3 to H2 when QUIC RTT itself degrades (>800 ms) or QUIC RTT
                // is unavailable/elevated alongside slow CONNECT (>1000 ms).
                let healthy_quic = quic_ms.is_some_and(|rtt| rtt < HEALTHY_QUIC_RTT_MS);
                let is_slow_h3 = protocol == ActiveProtocol::Http3
                    && (quic_ms.is_some_and(|rtt| rtt > SLOW_QUIC_RTT_MS)
                        || (!healthy_quic && ms > SLOW_H3_MS));
                if is_slow_h3 {
                    slow += 1;
                    log::warn!("Slow H3 path {slow}/{VERIFY_LIMIT}: CONNECT {ms} ms, QUIC RTT (ms) {quic_ms:?}");
                    if slow == VERIFY_LIMIT {
                        return Some(PathDecision::Fallback(format!(
                            "{slow} consecutive H3 probes degraded (CONNECT {ms} ms, QUIC ms {quic_ms:?})"
                        )));
                    }
                    // A late success breaks a failure streak. Don't make a
                    // usable path wait forever on alternating timeouts and delays.
                    if recovered && !warming {
                        return Some(PathDecision::Ready(ms));
                    }
                    retry = true;
                } else if warming {
                    retry = false;
                } else {
                    if protocol == ActiveProtocol::Http3 && ms > SLOW_H3_MS {
                        log::info!(
                            "Keeping H3 active despite slow remote CONNECT ({ms} ms): QUIC RTT healthy ({quic_ms:?} ms)"
                        );
                    }
                    return Some(PathDecision::Ready(ms));
                }
            }
            Err(error) => {
                slow = 0;
                failures += 1;
                log::warn!(
                    "{} MASQUE path verification failed {failures}/{VERIFY_LIMIT}: {error}",
                    protocol.short_label()
                );
                if failures == VERIFY_LIMIT {
                    return Some(if protocol == ActiveProtocol::Http3 {
                        PathDecision::Fallback(error)
                    } else {
                        PathDecision::Restart(error)
                    });
                }
                retry = true;
            }
        }
    }
}

pub type StateListener = Arc<dyn Fn(TrayIconColor, String) + Send + Sync>;

struct Inner {
    settings: Settings,
    status: TunnelStatus,
    masque: MasqueManager,
    socks_router: Option<SocksRouter>,
    pac_server: Option<PacServer>,
    socks_port: u16,
    pac_port: u16,
    telemetry: TelemetrySnapshot,
    last_io: Option<(u64, u64, Instant)>,
    last_test: Option<TunnelTestResult>,
    should_stay_connected: bool,
    consecutive_failures: u32,
    fallback_active: bool,
    active_protocol: ActiveProtocol,
    pause_generation: u64,
    connect_generation: u64,
    session: tokio::sync::watch::Sender<()>,
    test_running: bool,
    masque_version: String,
    manual_proxy_conflict: bool,
    last_proxy_check: Instant,
}

pub struct Controller {
    paths: AppPaths,
    logger: Logger,
    inner: Mutex<Inner>,
    // Acquire before inner when both locks are needed. Never hold across a tunnel handshake.
    pac_update: Mutex<()>,
    wake_cv: Condvar,
    shutdown_flag: AtomicBool,

    internal_socks_port: Arc<AtomicU16>,
    traffic_log: TrafficLog,
    listeners: Mutex<Vec<StateListener>>,
}

impl Inner {
    fn next_session(&mut self) -> u64 {
        self.session = tokio::sync::watch::channel(()).0;
        self.connect_generation += 1;
        self.connect_generation
    }

    fn new(settings: Settings, initial_proxy_conflict: bool) -> Self {
        let initial_socks = settings.preferred_socks_port;
        let initial_pac = settings.preferred_pac_port;
        Self {
            settings,
            status: TunnelStatus::Disconnected,
            masque: MasqueManager::new(),
            socks_router: None,
            pac_server: None,
            socks_port: initial_socks,
            pac_port: initial_pac,
            telemetry: TelemetrySnapshot::default(),
            last_io: None,
            last_test: None,
            should_stay_connected: false,
            consecutive_failures: 0,
            fallback_active: false,
            active_protocol: ActiveProtocol::Http3,
            pause_generation: 0,
            connect_generation: 0,
            session: tokio::sync::watch::channel(()).0,
            test_running: false,
            masque_version: fluxway_masque::VERSION.into(),
            manual_proxy_conflict: initial_proxy_conflict,
            last_proxy_check: Instant::now(),
        }
    }

    fn record_benchmark(&mut self, generation: u64, result: TunnelTestResult) {
        // The status pill measures SOCKS CONNECT. HTTP TTFB belongs to the
        // benchmark panel, and a reconnect invalidates the old measurement.
        if generation == self.connect_generation {
            self.last_test = Some(result);
        }
    }
}

impl Controller {
    pub fn new(paths: AppPaths, settings: Settings, logger: Logger) -> Arc<Self> {
        let ctrl = Self::without_workers(paths, settings, logger, is_manual_proxy_enabled());
        Self::spawn_watchdog(Arc::clone(&ctrl));
        Self::spawn_network_watcher(Arc::clone(&ctrl));
        ctrl
    }
    fn without_workers(
        paths: AppPaths,
        settings: Settings,
        logger: Logger,
        initial_proxy_conflict: bool,
    ) -> Arc<Self> {
        let initial_traffic_enabled = settings.traffic_logging_enabled;
        let traffic_log = TrafficLog::new();
        traffic_log.set_enabled(initial_traffic_enabled);
        Arc::new(Self {
            paths,
            logger,
            inner: Mutex::new(Inner::new(settings, initial_proxy_conflict)),
            pac_update: Mutex::new(()),
            wake_cv: Condvar::new(),
            shutdown_flag: AtomicBool::new(false),

            internal_socks_port: Arc::new(AtomicU16::new(0)),
            traffic_log,
            listeners: Mutex::new(Vec::new()),
        })
    }

    pub fn add_state_listener(&self, listener: StateListener) {
        if let Ok(mut guard) = self.listeners.lock() {
            guard.push(listener);
        }
        self.notify_listener();
    }

    pub fn is_test_running(&self) -> bool {
        self.inner.lock().map(|g| g.test_running).unwrap_or(false)
    }

    pub fn traffic_log(&self) -> &TrafficLog {
        &self.traffic_log
    }

    /// Switches between Sniffer Mode (Tokio 128 KB SocksRouter) and Direct Bypass Mode
    /// (the embedded engine directly on external `socks_port`, zero proxy hop).
    pub fn set_traffic_logging_enabled(&self, enabled: bool) {
        let was_enabled = self.traffic_log.is_enabled();
        self.traffic_log.set_enabled(enabled);
        if was_enabled == enabled {
            return;
        }

        let (generation, proto, fallback, settings) = match self.inner.lock() {
            Ok(mut g) => {
                g.settings.traffic_logging_enabled = enabled;
                let _ = g.settings.save(&self.paths.settings_json());
                (
                    (g.should_stay_connected && g.status.is_connected()).then(|| g.next_session()),
                    g.active_protocol,
                    g.fallback_active,
                    g.settings.clone(),
                )
            }
            Err(_) => return,
        };

        if let Some(generation) = generation {
            let mode_label = if enabled {
                "Sniffer (128KB async SOCKS5)"
            } else {
                "Direct Bypass (MASQUE)"
            };
            self.logger
                .info(&format!("Traffic log toggled -> switching to {mode_label}"));
            self.run_pipeline(generation, proto, fallback, &settings);
        }
        self.notify_listener();
    }

    pub fn logger(&self) -> &Logger {
        &self.logger
    }

    pub fn settings(&self) -> Settings {
        self.inner
            .lock()
            .map(|g| g.settings.clone())
            .unwrap_or_default()
    }

    pub fn snapshot(&self) -> AppSnapshot {
        let (
            status,
            socks_port,
            pac_port,
            telemetry,
            last_test,
            masque_version,
            mut manual_proxy_conflict,
            needs_proxy_refresh,
        ) = match self.inner.lock() {
            Ok(g) => (
                if g.status.is_connected() {
                    match g.masque.protocol() {
                        Some(protocol) => TunnelStatus::Connected {
                            protocol,
                            fallback: protocol == ActiveProtocol::Http2
                                && g.settings.protocol_mode != ProtocolMode::Http2,
                        },
                        None => TunnelStatus::Reconnecting { attempt: 1 },
                    }
                } else {
                    g.status.clone()
                },
                g.socks_port,
                g.pac_port,
                g.telemetry,
                g.last_test.clone(),
                g.masque_version.clone(),
                g.manual_proxy_conflict,
                g.last_proxy_check.elapsed() >= PROXY_CHECK_INTERVAL,
            ),
            Err(_) => (
                TunnelStatus::Error("state poisoned".to_string()),
                0,
                0,
                TelemetrySnapshot::default(),
                None,
                "missing".to_string(),
                false,
                false,
            ),
        };

        if needs_proxy_refresh {
            manual_proxy_conflict = is_manual_proxy_enabled();
            if let Ok(mut g) = self.inner.lock() {
                g.manual_proxy_conflict = manual_proxy_conflict;
                g.last_proxy_check = Instant::now();
            }
        }

        let pac_url = format!("http://127.0.0.1:{pac_port}/proxy.pac");

        AppSnapshot {
            status,
            socks_port,
            pac_port,
            pac_url,
            manual_proxy_conflict,
            telemetry,
            masque_version,
            last_test,
        }
    }

    pub fn notify_listener(&self) {
        let listeners = self.listeners.lock().map(|g| g.clone()).unwrap_or_default();
        if listeners.is_empty() {
            return;
        }
        let (color, summary) = match self.inner.lock() {
            Ok(g) => (
                g.status.tray_color(),
                g.status.short_summary(g.telemetry.latency_ms),
            ),
            Err(_) => (TrayIconColor::Gray, "Fluxway".to_string()),
        };
        for cb in listeners {
            cb(color, summary.clone());
        }
    }

    fn set_status(&self, generation: u64, status: TunnelStatus) {
        let Ok(mut g) = self.inner.lock() else { return };
        if g.connect_generation != generation {
            return;
        }
        if let TunnelStatus::Error(reason) = &status {
            self.logger.error(&format!("Tunnel error: {reason}"));
        }
        g.status = status;
        drop(g);
        self.notify_listener();
    }

    // Only a receiver is retained by workers. Replacing the sender while holding
    // the state lock wakes every pending probe even if reconnect follows immediately.
    fn during_session<T>(
        &self,
        generation: u64,
        work: impl std::future::Future<Output = T>,
    ) -> Option<T> {
        let mut cancelled = {
            let g = self.inner.lock().ok()?;
            if g.connect_generation != generation || !g.should_stay_connected {
                return None;
            }
            g.session.subscribe()
        };
        let result = crate::network::runtime::network_runtime()
            .ok()?
            .block_on(async {
                tokio::select! {
                    biased;
                    _ = cancelled.changed() => None,
                    value = work => Some(value),
                }
            });
        result.filter(|_| !self.is_connect_cancelled(generation))
    }

    fn wait_retry(&self, generation: u64) -> bool {
        self.during_session(generation, async {
            tokio::time::sleep(VERIFY_BACKOFF).await
        })
        .is_some()
    }

    pub fn connect_async(self: &Arc<Self>, wait_for_smart_boot: bool) {
        self.connect_if_current(None, wait_for_smart_boot);
    }

    fn connect_if_current(self: &Arc<Self>, expected: Option<u64>, wait_for_smart_boot: bool) {
        let gen = match self.inner.lock() {
            Ok(mut g) => {
                if expected.is_some_and(|generation| generation != g.connect_generation)
                    || self.shutdown_flag.load(Ordering::Acquire)
                {
                    return;
                }
                g.pause_generation = g.pause_generation.wrapping_add(1);
                g.next_session();
                g.should_stay_connected = true;
                g.consecutive_failures = 0;
                g.fallback_active = false;
                g.connect_generation
            }
            Err(_) => return,
        };
        self.wake_cv.notify_all();

        let ctrl = Arc::clone(self);
        if let Err(error) = thread::Builder::new()
            .name("fluxway-connect".to_string())
            .spawn(move || {
                ctrl.connect_worker(gen, wait_for_smart_boot);
            })
        {
            if !self.is_connect_cancelled(gen) {
                self.set_status(
                    gen,
                    TunnelStatus::Error(format!("Cannot start tunnel worker: {error}")),
                );
            }
        }
    }

    fn is_connect_cancelled(&self, gen: u64) -> bool {
        if self.shutdown_flag.load(Ordering::Acquire) {
            return true;
        }
        self.inner
            .lock()
            .map(|g| g.connect_generation != gen || !g.should_stay_connected)
            .unwrap_or(true)
    }

    fn connect_worker(&self, gen: u64, wait_for_smart_boot: bool) {
        if wait_for_smart_boot && !is_network_ready() {
            self.set_status(gen, TunnelStatus::WaitingForNetwork);
            if !wait_for_network(|| self.is_connect_cancelled(gen), &self.logger) {
                return;
            }
            if self.is_connect_cancelled(gen) {
                return;
            }
        }

        if !self.paths.config_json().exists() {
            if self.is_connect_cancelled(gen) {
                return;
            }
            self.set_status(gen, TunnelStatus::RegisteringWarp);
            if let Err(e) = MasqueManager::register_warp_identity(&self.paths, &self.logger, false)
            {
                self.set_status(gen, TunnelStatus::Error(e));
                return;
            }
            if self.is_connect_cancelled(gen) {
                return;
            }
        }

        let settings = self.settings();
        let initial_proto = match settings.protocol_mode {
            ProtocolMode::Auto | ProtocolMode::Http3 => ActiveProtocol::Http3,
            ProtocolMode::Http2 => ActiveProtocol::Http2,
        };

        self.set_status(gen, TunnelStatus::Connecting);
        self.run_pipeline(gen, initial_proto, false, &settings);
    }

    fn run_pipeline(
        &self,
        generation: u64,
        protocol: ActiveProtocol,
        fallback: bool,
        settings: &Settings,
    ) {
        let result = self.start_pipeline(generation, protocol, fallback, settings);
        self.finish_pipeline(generation, result);
    }

    fn finish_pipeline(&self, generation: u64, result: Result<(), String>) {
        let Ok(mut g) = self.inner.lock() else { return };
        if g.connect_generation != generation
            || !g.should_stay_connected
            || self.shutdown_flag.load(Ordering::Acquire)
        {
            return;
        }
        g.status = match result {
            Ok(()) => {
                self.logger.info(&format!(
                    "Tunnel active ({}, routing={:?})",
                    g.active_protocol.short_label(),
                    g.settings.routing_mode
                ));
                TunnelStatus::Connected {
                    protocol: g.active_protocol,
                    fallback: g.fallback_active,
                }
            }
            Err(error) => {
                self.logger.error(&format!("Tunnel error: {error}"));
                TunnelStatus::Error(error)
            }
        };
        drop(g);
        self.wake_cv.notify_all();
        self.notify_listener();
    }

    fn start_pipeline(
        &self,
        generation: u64,
        protocol: ActiveProtocol,
        fallback: bool,
        settings: &Settings,
    ) -> Result<(), String> {
        let g = self
            .inner
            .lock()
            .map_err(|_| "Controller state poisoned".to_string())?;
        if g.connect_generation != generation || !g.should_stay_connected {
            return Err("Connection cancelled".into());
        }
        let result = self.try_start_pipeline(g, protocol, fallback, settings);
        if result.is_err() {
            // A failed PAC bind or registry write must not leave the tunnel running.
            // A newer connect request owns its own listeners.
            self.stop_pipeline_if_current(generation);
        }
        result
    }

    fn try_start_pipeline(
        &self,
        mut g: std::sync::MutexGuard<'_, Inner>,
        protocol: ActiveProtocol,
        fallback: bool,
        settings: &Settings,
    ) -> Result<(), String> {
        let logging_enabled = self.traffic_log.is_enabled();
        g.masque.stop();
        // In Direct Bypass mode the embedded listener owns the
        // external `socks_port` with zero Rust proxy hop in between.
        let (socks_port, masque_port) = if logging_enabled {
            let internal_port = allocate_port(0)?;
            let public_port = match g.socks_router.as_ref() {
                Some(router) => router.public_port(),
                None => {
                    let router = SocksRouter::start(
                        settings.preferred_socks_port,
                        Arc::clone(&self.internal_socks_port),
                        self.traffic_log.clone(),
                    )?;
                    let port = router.public_port();
                    g.socks_router = Some(router);
                    port
                }
            };
            (public_port, internal_port)
        } else {
            if let Some(mut router) = g.socks_router.take() {
                router.stop();
                // Allow Tokio's aborted listener task to release preferred_socks_port.
                thread::sleep(Duration::from_millis(20));
            }
            let direct_port = allocate_port(settings.preferred_socks_port)?;
            (direct_port, direct_port)
        };

        let generation = g.connect_generation;
        g.telemetry.latency_ms = None;
        g.last_test = None;
        if g.status.is_connected() {
            g.status = TunnelStatus::Reconnecting { attempt: 1 };
        }
        drop(g);
        // An accepted CONNECT-IP stream alone does not establish that the IP path works.
        // Keep network waits outside the UI mutex. Publish only a verified generation.
        let mut candidate = MasqueManager::new();
        let allow_h2_fallback = settings.protocol_mode == ProtocolMode::Auto && !fallback;
        let mut requested = protocol;
        let mut attempts = 0;
        let mut h3_resets: u8 = 0;
        let mut avoid_h3_ip = None;
        let (actual, rtt) = loop {
            if self.is_connect_cancelled(generation) {
                return Err("Connection cancelled".into());
            }
            let active = match candidate.start(MasqueStartOptions {
                // Keep H3 strict during H3 attempts so transient QUIC hiccups retry
                // H3 instead of silently dropping to H2 inside a single handshake.
                auto: false,
                congestion: settings.congestion_control,
                paths: &self.paths,
                public_socks_port: masque_port,
                protocol: requested,
                multiplex: settings.multiplex,
                ipv6_enabled: settings.ipv6_enabled,
                custom_endpoint: &settings.custom_endpoint,
                logger: &self.logger,
                avoid_h3_ip,
            }) {
                Ok(active) => active,
                Err(error) => {
                    if requested == ActiveProtocol::Http3 {
                        avoid_h3_ip = candidate.last_h3_ip();
                    }
                    candidate.stop();
                    if self.is_connect_cancelled(generation) {
                        return Err("Connection cancelled".into());
                    }
                    attempts += 1;
                    if attempts >= VERIFY_LIMIT {
                        if requested == ActiveProtocol::Http2 || !allow_h2_fallback {
                            return Err(format!("MASQUE start failed: {error}"));
                        }
                        self.logger
                            .warn(&format!("H3 -> H2 fallback after {VERIFY_LIMIT} H3 start failures: {error}"));
                        requested = ActiveProtocol::Http2;
                        attempts = 0;
                    } else {
                        self.logger.warn(&format!("Retrying MASQUE start after attempt {attempts}/{VERIFY_LIMIT}: {error}"));
                        if !self.wait_retry(generation) {
                            return Err("Connection cancelled".into());
                        }
                    }
                    continue;
                }
            };
            if self.is_connect_cancelled(generation) {
                return Err("Connection cancelled".into());
            }
            if active != requested {
                self.logger
                    .warn("H3 -> H2 fallback during MASQUE handshake");
            }
            // Retry on the same live engine with a tighter startup timeout (5s) so a
            // blackholed WARP backend worker is rotated quickly instead of stalling UI.
            let decision = verify_path(active, true, |retry| {
                self.path_probe_with_timeout(generation, masque_port, retry, STARTUP_PROBE_TIMEOUT)
                    .map(|result| {
                        result.and_then(|ms| {
                            if candidate.protocol() == Some(active) {
                                Ok((ms, candidate.quic_rtt_ms()))
                            } else {
                                Err("Tunnel changed during verification".into())
                            }
                        })
                    })
            });
            match decision {
                Some(PathDecision::Ready(ms)) => {
                    // If idle startup CONNECT is >1500ms on the first H3 session, we
                    // likely landed on a SYN-throttled WARP worker; rotate once to
                    // the alternate official H3 endpoint for a clean fast worker.
                    if active == ActiveProtocol::Http3 && ms > 1_500 && h3_resets == 0 {
                        avoid_h3_ip = candidate.last_h3_ip();
                        candidate.stop();
                        h3_resets += 1;
                        attempts = 0;
                        self.logger.warn(&format!(
                            "Idle H3 startup CONNECT slow ({ms} ms); rotating to alternate H3 endpoint..."
                        ));
                        continue;
                    }
                    let display_ms = match candidate.quic_rtt_ms() {
                        Some(q) if q < HEALTHY_QUIC_RTT_MS && ms > SLOW_H3_MS => q,
                        _ => ms,
                    };
                    break (active, display_ms);
                }
                Some(PathDecision::Fallback(error)) => {
                    avoid_h3_ip = candidate.last_h3_ip();
                    candidate.stop();
                    if requested == ActiveProtocol::Http3 && h3_resets < 2 {
                        h3_resets += 1;
                        attempts = 0;
                        self.logger.warn(&format!(
                            "H3 path verification failed ({error}); resetting and rotating H3 endpoint (attempt {h3_resets}/2)..."
                        ));
                        continue;
                    }
                    if !allow_h2_fallback {
                        return Err(format!("H3 path verification failed after reset: {error}"));
                    }
                    self.logger.warn(&format!(
                        "H3 -> H2 fallback after H3 reset failed: {error}"
                    ));
                    requested = ActiveProtocol::Http2;
                    attempts = 0;
                }
                Some(PathDecision::Restart(error)) => {
                    return Err(format!("MASQUE path verification failed: {error}"));
                }
                None => return Err("Connection cancelled".into()),
            }
        };
        let mut g = self
            .inner
            .lock()
            .map_err(|_| "Controller state poisoned".to_string())?;
        if g.connect_generation != generation
            || !g.should_stay_connected
            || self.shutdown_flag.load(Ordering::Acquire)
        {
            return Err("Connection cancelled".into());
        }
        g.masque = candidate;
        g.telemetry.latency_ms = Some(rtt);

        // Atomically point Watchdog (and SocksRouter when enabled) to the active `masque` port.
        self.internal_socks_port
            .store(masque_port, Ordering::Release);

        let pac_url = match g.pac_server.as_ref() {
            Some(server) => {
                server.update_config(socks_port, &settings.custom_domains);
                server.url()
            }
            None => {
                let server = PacServer::start(
                    settings.preferred_pac_port,
                    socks_port,
                    &settings.custom_domains,
                )?;
                let url = server.url();
                g.pac_port = server.port();
                g.pac_server = Some(server);
                url
            }
        };

        g.socks_port = socks_port;
        self.logger.info(&format!("Verified {} path in {rtt} ms; local SOCKS5/HTTP=127.0.0.1:{socks_port}, engine={masque_port}, PAC={}",actual.short_label(),g.pac_port));
        g.active_protocol = actual;
        g.fallback_active = fallback
            || (actual == ActiveProtocol::Http2 && settings.protocol_mode != ProtocolMode::Http2);
        g.last_io = None;
        g.telemetry.down_bytes_per_sec = 0.0;
        g.telemetry.up_bytes_per_sec = 0.0;
        drop(g);

        let _pac = self.pac_update.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_connect_cancelled(generation) {
            return Err("Connection cancelled".into());
        }
        match settings.routing_mode {
            RoutingMode::AutoSystemPac => {
                apply_system_pac(&self.paths, &pac_url)?;
                let conflict = is_manual_proxy_enabled();
                if let Ok(mut g) = self.inner.lock() {
                    if g.connect_generation != generation {
                        return Err("Connection cancelled".into());
                    }
                    g.manual_proxy_conflict = conflict;
                    g.last_proxy_check = Instant::now();
                }
                if conflict {
                    self.logger
                        .warn("Manual proxy (ProxyEnable=1) is active; PAC may be overridden.");
                }
            }
            RoutingMode::ManualFoxyProxy => {
                if !cfg!(test) {
                    let _ = cleanup_pac_if_owned(&self.paths);
                }
                let conflict = is_manual_proxy_enabled();
                if let Ok(mut g) = self.inner.lock() {
                    if g.connect_generation != generation {
                        return Err("Connection cancelled".into());
                    }
                    g.manual_proxy_conflict = conflict;
                    g.last_proxy_check = Instant::now();
                }
            }
        }

        Ok(())
    }

    fn stop_pipeline_if_current(&self, generation: u64) {
        let pac = self.pac_update.lock().unwrap_or_else(|e| e.into_inner());
        let resources = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if generation != g.connect_generation {
                return;
            }
            self.internal_socks_port.store(0, Ordering::Release);
            g.last_io = None;
            g.telemetry = TelemetrySnapshot::default();
            (
                std::mem::take(&mut g.masque),
                g.socks_router.take(),
                g.pac_server.take(),
            )
        };
        if !cfg!(test) {
            let _ = cleanup_pac_if_owned(&self.paths);
        }
        drop(pac);
        // Joining the engine and PAC threads can block. Keep the UI mutex free.
        drop(resources);
    }

    fn begin_disconnect(&self) -> u64 {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.should_stay_connected = false;
        g.pause_generation = g.pause_generation.wrapping_add(1);
        g.consecutive_failures = 0;
        g.fallback_active = false;
        g.last_io = None;
        g.telemetry = TelemetrySnapshot::default();
        g.status = TunnelStatus::Disconnected;
        let generation = g.next_session();
        self.logger.info("Tunnel disconnected.");
        drop(g);
        self.wake_cv.notify_all();
        self.notify_listener();
        generation
    }

    pub fn disconnect(&self) {
        let generation = self.begin_disconnect();
        self.stop_pipeline_if_current(generation);
    }

    pub fn disconnect_async(self: &Arc<Self>) {
        let generation = self.begin_disconnect();
        let ctrl = Arc::clone(self);
        if thread::Builder::new()
            .name("fluxway-disconnect".to_string())
            .spawn(move || {
                ctrl.stop_pipeline_if_current(generation);
            })
            .is_err()
        {
            self.stop_pipeline_if_current(generation);
        }
    }

    pub fn toggle(self: &Arc<Self>) {
        let connected_or_active = self
            .inner
            .lock()
            .map(|g| g.should_stay_connected || g.status.is_connected())
            .unwrap_or(false);
        if connected_or_active {
            self.disconnect_async();
        } else {
            self.connect_async(false);
        }
    }

    pub fn pause_for(self: &Arc<Self>, duration: Duration) {
        let resume_at = unix_now_secs().saturating_add(duration.as_secs());
        let (pause_gen, generation) = match self.inner.lock() {
            Ok(mut g) => {
                g.should_stay_connected = false;
                g.next_session();
                g.pause_generation = g.pause_generation.wrapping_add(1);
                g.last_io = None;
                g.telemetry = TelemetrySnapshot::default();
                (g.pause_generation, g.connect_generation)
            }
            Err(_) => return,
        };
        self.set_status(
            generation,
            TunnelStatus::Paused {
                resume_at_epoch: resume_at,
            },
        );
        self.logger.info(&format!(
            "Tunnel paused for {} min.",
            duration.as_secs() / 60
        ));
        self.wake_cv.notify_all();

        let ctrl = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("fluxway-pause".to_string())
            .spawn(move || {
                ctrl.stop_pipeline_if_current(generation);
                let deadline = Instant::now() + duration;
                loop {
                    let now = Instant::now();
                    if now >= deadline || ctrl.shutdown_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    let guard = match ctrl.inner.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    if guard.pause_generation != pause_gen || !guard.status.is_paused() {
                        return;
                    }
                    let (g, _) = match ctrl.wake_cv.wait_timeout(guard, remaining) {
                        Ok(pair) => pair,
                        Err(_) => return,
                    };
                    if ctrl.shutdown_flag.load(Ordering::Acquire)
                        || g.pause_generation != pause_gen
                        || !g.status.is_paused()
                    {
                        return;
                    }
                }
                let should_resume = ctrl
                    .inner
                    .lock()
                    .map(|g| g.pause_generation == pause_gen && g.status.is_paused())
                    .unwrap_or(false);
                if should_resume && !ctrl.shutdown_flag.load(Ordering::Acquire) {
                    ctrl.logger.info("Pause ended; reconnecting...");
                    ctrl.connect_if_current(Some(generation), true);
                }
            });
    }

    pub fn on_system_wake(self: &Arc<Self>) {
        let Some(generation) = self.active_generation() else {
            return;
        };
        let ctrl = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("fluxway-wake".into())
            .spawn(move || {
                if ctrl.wait_retry(generation) {
                    ctrl.refresh_tunnel(generation, "system_wake");
                }
            });
    }

    fn active_generation(&self) -> Option<u64> {
        let g = self.inner.lock().ok()?;
        (g.should_stay_connected && !g.status.is_paused()).then_some(g.connect_generation)
    }

    fn refresh_tunnel(&self, expected: u64, reason: &str) {
        let (generation, proto, fallback, settings) = {
            let Ok(mut g) = self.inner.lock() else { return };
            if g.connect_generation != expected
                || !g.should_stay_connected
                || self.shutdown_flag.load(Ordering::Acquire)
            {
                return;
            }
            self.logger
                .info(&format!("Refreshing tunnel ({reason})..."));
            let proto = match g.settings.protocol_mode {
                ProtocolMode::Http2 => ActiveProtocol::Http2,
                _ => ActiveProtocol::Http3,
            };
            g.status = TunnelStatus::Reconnecting { attempt: 1 };
            (
                g.next_session(),
                proto,
                false,
                g.settings.clone(),
            )
        };
        self.notify_listener();
        if wait_for_network(|| self.is_connect_cancelled(generation), &self.logger) {
            self.run_pipeline(generation, proto, fallback, &settings);
        }
    }

    pub fn regenerate_warp_identity_manual(self: &Arc<Self>) -> Result<(), String> {
        self.logger
            .info("Manual WARP identity regeneration requested...");
        let (was_connected, generation) = {
            let mut g = self.inner.lock().map_err(|_| "Controller state poisoned")?;
            (g.should_stay_connected, g.next_session())
        };
        if was_connected {
            self.stop_pipeline_if_current(generation);
        }
        self.set_status(generation, TunnelStatus::RegisteringWarp);

        MasqueManager::register_warp_identity(&self.paths, &self.logger, true)?;

        if let Ok(mut g) = self.inner.lock() {
            if g.connect_generation != generation {
                return Ok(());
            }
            g.settings.last_identity_regen_epoch = unix_now_secs();
            let _ = g.settings.save(&self.paths.settings_json());
        }

        if was_connected {
            self.connect_if_current(Some(generation), false);
        } else {
            self.set_status(generation, TunnelStatus::Disconnected);
        }
        Ok(())
    }

    pub fn update_settings(self: &Arc<Self>, new_settings: Settings) -> Result<(), String> {
        let clean = new_settings.sanitized();
        let old = self.settings();
        clean.save(&self.paths.settings_json())?;

        if old.start_with_windows != clean.start_with_windows {
            if let Err(e) = set_autostart(&self.paths.exe_path, clean.start_with_windows) {
                self.logger.warn(&format!("Autostart update failed: {e}"));
            }
        }

        let routing_changed = old.routing_mode != clean.routing_mode;
        let transport_changed = old.protocol_mode != clean.protocol_mode
            || old.congestion_control != clean.congestion_control
            || old.multiplex != clean.multiplex
            || old.ipv6_enabled != clean.ipv6_enabled
            || old.custom_endpoint != clean.custom_endpoint;
        let (proto, fallback, pac_url, gen, needs_restart) = {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "Controller state poisoned".to_string())?;
            g.settings = clean.clone();
            let connected = g.should_stay_connected;
            let pac_url = g.pac_server.as_ref().map(|s| {
                s.update_config(g.socks_port, &clean.custom_domains);
                s.url()
            });
            let needs_restart = transport_changed || (routing_changed && !g.status.is_connected());
            let gen = (connected && (routing_changed || needs_restart)).then(|| {
                if needs_restart {
                    g.next_session();
                }
                g.connect_generation
            });
            (
                g.active_protocol,
                g.fallback_active,
                pac_url,
                gen,
                needs_restart,
            )
        };

        if let Some(reconfig_gen) = gen {
            let ctrl = Arc::clone(self);
            let _ = thread::Builder::new()
                .name("fluxway-reconfig".to_string())
                .spawn(move || {
                    if ctrl.is_connect_cancelled(reconfig_gen) {
                        return;
                    }
                    if routing_changed {
                        let _pac = ctrl.pac_update.lock().unwrap_or_else(|e| e.into_inner());
                        if ctrl.is_connect_cancelled(reconfig_gen) {
                            return;
                        }
                        match clean.routing_mode {
                            RoutingMode::AutoSystemPac => {
                                if let Some(url) = pac_url {
                                    let _ = apply_system_pac(&ctrl.paths, &url);
                                }
                            }
                            RoutingMode::ManualFoxyProxy => {
                                let _ = cleanup_pac_if_owned(&ctrl.paths);
                            }
                        }
                        let conflict = is_manual_proxy_enabled();
                        if let Ok(mut g) = ctrl.inner.lock() {
                            if g.connect_generation != reconfig_gen {
                                return;
                            }
                            g.manual_proxy_conflict = conflict;
                            g.last_proxy_check = Instant::now();
                        }
                    }

                    if needs_restart && !ctrl.is_connect_cancelled(reconfig_gen) {
                        let _ = (proto, fallback);
                        let target_proto = match clean.protocol_mode {
                            ProtocolMode::Auto | ProtocolMode::Http3 => ActiveProtocol::Http3,
                            ProtocolMode::Http2 => ActiveProtocol::Http2,
                        };
                        ctrl.run_pipeline(reconfig_gen, target_proto, false, &clean);
                    } else {
                        ctrl.notify_listener();
                    }
                });
        }

        self.notify_listener();
        Ok(())
    }

    pub fn run_youtube_test_async(self: &Arc<Self>) -> bool {
        let (socks_port, generation) = {
            let Ok(mut g) = self.inner.lock() else {
                return false;
            };
            if g.test_running {
                return false;
            }
            g.test_running = true;
            (
                g.status.is_connected().then_some(g.socks_port),
                g.connect_generation,
            )
        };

        let ctrl = Arc::clone(self);
        if let Err(error) = thread::Builder::new()
            .name("yt-bench".to_string())
            .spawn(move || {
                struct ResetTestFlag<'a>(&'a Controller);
                impl Drop for ResetTestFlag<'_> {
                    fn drop(&mut self) {
                        if let Ok(mut g) = self.0.inner.lock() {
                            g.test_running = false;
                        }
                        self.0.notify_listener();
                    }
                }
                let _reset = ResetTestFlag(&ctrl);

                ctrl.logger
                    .info("Running YouTube Direct vs. Tunnel test...");
                let result = run_youtube_comparison(socks_port);
                ctrl.logger.info(&format!(
                    "YouTube test done: {:?} ({})",
                    result.verdict, result.detail
                ));
                if let Ok(mut g) = ctrl.inner.lock() {
                    g.record_benchmark(generation, result);
                }
            })
        {
            if let Ok(mut g) = self.inner.lock() {
                g.test_running = false;
            }
            self.logger
                .error(&format!("Cannot start speed test: {error}"));
            self.notify_listener();
            return false;
        }
        true
    }

    /// Reads live byte rates from either the async `SocksRouter` exact counters (Traffic Log ON)
    /// or directly from the embedded engine via SOCKS5 byte counters (Direct Bypass, zero proxy hop).
    /// Called ONLY while the Slint window is open (zero overhead when dropped to tray).
    pub fn sample_telemetry_if_window_open(&self) -> TelemetrySnapshot {
        let Ok(mut g) = self.inner.lock() else {
            return TelemetrySnapshot::default();
        };
        if !g.status.is_connected() {
            g.last_io = None;
            g.telemetry.down_bytes_per_sec = 0.0;
            g.telemetry.up_bytes_per_sec = 0.0;
            return g.telemetry;
        }

        let (down_total, up_total) = if g.socks_router.is_some() {
            self.traffic_log.byte_totals()
        } else {
            g.masque.byte_totals()
        };

        let now = Instant::now();
        if let Some((prev_down, prev_up, prev_t)) = g.last_io {
            if down_total < prev_down || up_total < prev_up {
                // Counter reset (engine restart or mode switch): re-anchor cleanly.
                g.last_io = Some((down_total, up_total, now));
                return g.telemetry;
            }
            let dt = now.duration_since(prev_t).as_secs_f64();
            if dt >= 0.2 {
                let inst_down = (down_total - prev_down) as f64 / dt;
                let inst_up = (up_total - prev_up) as f64 / dt;
                // Fast-attack, smooth-decay so brief 2-3 MB bursts appear immediately
                // and stay readable instead of flashing back to 0 KB/s between ticks.
                let smooth = |prev: f64, inst: f64| -> f64 {
                    if inst >= prev {
                        inst
                    } else {
                        let next = prev * 0.50 + inst * 0.50;
                        if next < 1024.0 {
                            0.0
                        } else {
                            next
                        }
                    }
                };
                g.telemetry.down_bytes_per_sec = smooth(g.telemetry.down_bytes_per_sec, inst_down);
                g.telemetry.up_bytes_per_sec = smooth(g.telemetry.up_bytes_per_sec, inst_up);
                g.last_io = Some((down_total, up_total, now));
            }
        } else {
            g.last_io = Some((down_total, up_total, now));
        }
        g.telemetry
    }

    pub fn copy_diagnostics(&self) -> Result<String, String> {
        let settings = self.settings();
        let snapshot = self.snapshot();
        copy_diagnostics_to_clipboard(&self.paths, &settings, &snapshot, &self.logger)
    }

    /// Fast synchronous PAC cleanup for `WM_QUERYENDSESSION` / `WM_ENDSESSION`.
    pub fn emergency_shutdown_pac(&self) {
        if !cfg!(test) {
            let _ = cleanup_pac_if_owned(&self.paths);
        }
    }

    pub fn shutdown(&self) {
        if !self.shutdown_flag.swap(true, Ordering::AcqRel) {
            self.logger.info("Fluxway shutting down");
            self.disconnect();
            self.logger.flush_file();
        }
    }

    fn spawn_watchdog(ctrl: Arc<Self>) {
        let _ = thread::Builder::new()
            .name("fluxway-watchdog".to_string())
            .spawn(move || {
                while !ctrl.shutdown_flag.load(Ordering::Acquire) {
                    let guard = match ctrl.inner.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    let (mut _g, timeout) =
                        match ctrl.wake_cv.wait_timeout(guard, WATCHDOG_INTERVAL) {
                            Ok(pair) => pair,
                            Err(_) => return,
                        };
                    if ctrl.shutdown_flag.load(Ordering::Acquire) {
                        return;
                    }
                    // A connect notification already follows two successful probes.
                    // Let the new tunnel idle before starting periodic checks.
                    if !timeout.timed_out() || _g.test_running {
                        continue;
                    }
                    if let Some(active) = _g.masque.protocol() {
                        if active == ActiveProtocol::Http2
                            && _g.active_protocol == ActiveProtocol::Http3
                        {
                            ctrl.logger
                                .warn("H3 -> H2 fallback during embedded reconnect");
                        }
                        _g.active_protocol = active;
                        _g.fallback_active = active == ActiveProtocol::Http2
                            && _g.settings.protocol_mode != ProtocolMode::Http2;
                    }
                    let should_check = _g.should_stay_connected && _g.status.is_connected();
                    let should_auto_recover =
                        _g.should_stay_connected && matches!(_g.status, TunnelStatus::Error(_));
                    let generation = _g.connect_generation;
                    let protocol = _g.active_protocol;
                    let fallback_port = _g.socks_port;
                    drop(_g);

                    if should_auto_recover {
                        if is_network_ready() {
                            ctrl.refresh_tunnel(generation, "watchdog_error_recovery");
                        }
                        continue;
                    }

                    if !should_check {
                        continue;
                    }

                    // Probe internal `masque` port directly so watchdog probes do not pollute traffic log.
                    let internal = ctrl.internal_socks_port.load(Ordering::Acquire);
                    let probe_port = if internal > 0 {
                        internal
                    } else {
                        fallback_port
                    };

                    let decision = verify_path(protocol, false, |retry| {
                        if retry && !ctrl.watchdog_current(generation, protocol, probe_port) {
                            return None;
                        }
                        let result = ctrl.path_probe(generation, probe_port, retry)?;
                        if !ctrl.watchdog_current(generation, protocol, probe_port) {
                            return None;
                        }
                        let ms = match result {
                            Ok(ms) => ms,
                            Err(error) => return Some(Err(error)),
                        };
                        {
                            let mut g = ctrl.inner.lock().ok()?;
                            if g.connect_generation != generation || !g.status.is_connected() {
                                return None;
                            }
                            g.consecutive_failures = 0;
                            let quic_ms = g.masque.quic_rtt_ms();
                            g.telemetry.latency_ms = Some(match quic_ms {
                                Some(rtt) if rtt < HEALTHY_QUIC_RTT_MS && ms > SLOW_H3_MS => rtt,
                                _ => ms,
                            });
                            drop(g);
                            ctrl.notify_listener();
                            Some(Ok((ms, quic_ms)))
                        }
                    });
                    match decision {
                        Some(PathDecision::Fallback(reason)) => {
                            ctrl.recover_h3_session(generation, &reason)
                        }
                        Some(PathDecision::Restart(reason)) => {
                            ctrl.handle_watchdog_failure(generation, &reason)
                        }
                        _ => {}
                    }
                }
            });
    }

    fn path_probe(&self, generation: u64, port: u16, retry: bool) -> Option<Result<u32, String>> {
        self.path_probe_with_timeout(generation, port, retry, HEALTH_PROBE_TIMEOUT)
    }

    fn path_probe_with_timeout(
        &self,
        generation: u64,
        port: u16,
        retry: bool,
        timeout: Duration,
    ) -> Option<Result<u32, String>> {
        self.during_session(generation, async {
            if retry {
                self.logger.info(&format!(
                    "Retrying path probe in {}s on port {port}",
                    VERIFY_BACKOFF.as_secs()
                ));
                tokio::time::sleep(VERIFY_BACKOFF).await;
            }
            probe_socks5_health(port, timeout).await
        })
    }

    fn watchdog_current(&self, generation: u64, protocol: ActiveProtocol, port: u16) -> bool {
        self.inner.lock().is_ok_and(|g| {
            g.connect_generation == generation
                && g.should_stay_connected
                && g.status.is_connected()
                && g.masque.protocol().unwrap_or(g.active_protocol) == protocol
                && self.internal_socks_port.load(Ordering::Acquire) == port
        })
    }

    fn recover_h3_session(&self, generation: u64, reason: &str) {
        let (next_gen, settings) = {
            let Ok(mut g) = self.inner.lock() else { return };
            if g.connect_generation != generation
                || !g.should_stay_connected
                || !g.status.is_connected()
                || g.masque.protocol() == Some(ActiveProtocol::Http2)
            {
                return;
            }
            let settings = g.settings.clone();
            self.logger.warn(&format!(
                "Watchdog H3 drop ({reason}); resetting and reconnecting H3..."
            ));
            g.status = TunnelStatus::Reconnecting { attempt: 1 };
            (g.next_session(), settings)
        };
        self.notify_listener();
        if wait_for_network(|| self.is_connect_cancelled(next_gen), &self.logger) {
            self.run_pipeline(next_gen, ActiveProtocol::Http3, false, &settings);
        }
    }

    fn handle_watchdog_failure(&self, generation: u64, err: &str) {
        let (failures, settings) = {
            let Ok(mut g) = self.inner.lock() else {
                return;
            };
            if g.connect_generation != generation
                || !g.should_stay_connected
                || !g.status.is_connected()
            {
                return;
            }
            g.consecutive_failures = g.consecutive_failures.saturating_add(1);
            (g.consecutive_failures, g.settings.clone())
        };

        self.logger.warn(&format!(
            "Watchdog verification failed after {VERIFY_LIMIT} probes (round {failures}): {err}"
        ));
        // Preserve the identity cooldown, counting exhausted verification rounds.
        if failures < 3 {
            self.refresh_tunnel(generation, "watchdog_restart");
        } else {
            let now = unix_now_secs();
            let elapsed = now.saturating_sub(settings.last_identity_regen_epoch);
            if elapsed >= IDENTITY_REGEN_COOLDOWN_SECS {
                self.logger.warn(
                    "Persistent failures; regenerating WARP identity (45m cooldown elapsed).",
                );
                self.stop_pipeline_if_current(generation);
                if self.is_connect_cancelled(generation) {
                    return;
                }
                self.set_status(generation, TunnelStatus::RegisteringWarp);
                if let Err(e) =
                    MasqueManager::register_warp_identity(&self.paths, &self.logger, true)
                {
                    if self.is_connect_cancelled(generation) {
                        return;
                    }
                    self.logger.error(&format!("Auto WARP regen failed: {e}"));
                } else if let Ok(mut g) = self.inner.lock() {
                    if g.connect_generation != generation {
                        return;
                    }
                    g.settings.last_identity_regen_epoch = now;
                    g.consecutive_failures = 0;
                    let _ = g.settings.save(&self.paths.settings_json());
                }
                self.refresh_tunnel(generation, "auto_identity_regen");
            } else {
                let remaining_mins = (IDENTITY_REGEN_COOLDOWN_SECS - elapsed) / 60;
                self.logger.warn(&format!(
                    "WARP regen cooldown active ({remaining_mins} min left); restarting engine."
                ));
                self.refresh_tunnel(generation, "watchdog_backoff_restart");
            }
        }
    }

    fn spawn_network_watcher(ctrl: Arc<Self>) {
        let _ = thread::Builder::new()
            .name("fluxway-netwatch".to_string())
            .spawn(move || {
                while !ctrl.shutdown_flag.load(Ordering::Acquire) {
                    let mut handle: *mut std::ffi::c_void = std::ptr::null_mut();
                    // Safety: blocking synchronous Wait for IP address table change (0% CPU idle).
                    let rc = unsafe { NotifyAddrChange(&mut handle, std::ptr::null()) };
                    if ctrl.shutdown_flag.load(Ordering::Acquire) {
                        return;
                    }
                    if rc == 0 {
                        if let Some(generation) = ctrl.active_generation() {
                            if ctrl.wait_retry(generation) {
                                // Windows fires NotifyAddrChange on benign local/virtual interface
                                // churn. Keep an active tunnel if a quick probe still succeeds.
                                let probe_port = ctrl.internal_socks_port.load(Ordering::Acquire);
                                let still_healthy = probe_port > 0
                                    && matches!(
                                        ctrl.path_probe_with_timeout(
                                            generation,
                                            probe_port,
                                            false,
                                            Duration::from_secs(2),
                                        ),
                                        Some(Ok(_))
                                    );
                                if still_healthy {
                                    ctrl.logger.info(
                                        "Network change ignored: active tunnel still healthy",
                                    );
                                } else {
                                    ctrl.refresh_tunnel(generation, "network_change");
                                }
                            }
                        }
                    } else {
                        // Avoid busy loop if NotifyAddrChange returns an error.
                        thread::sleep(Duration::from_secs(10));
                    }
                }
            });
    }
}

#[cfg(test)]
mod latency_tests {
    use super::*;
    use crate::network::speed_test::TestVerdict;

    #[test]
    fn probe_allows_congested_connections() {
        assert!(HEALTH_PROBE_TIMEOUT >= Duration::from_secs(12));
    }

    #[test]
    fn timeout_streaks_retry_before_fallback() {
        use ActiveProtocol::*;
        let timeout = || Err("SOCKS5 CONNECT read: os error 10060".to_string());
        for warmup in [true, false] {
            let mut waits = Vec::new();
            let decision = verify_path(Http3, warmup, |wait| {
                waits.push(wait);
                Some(timeout())
            });
            assert_eq!(waits, [false, true, true]);
            assert!(matches!(decision, Some(PathDecision::Fallback(_))));
        }
        let mut probes = [
            timeout(),
            timeout(),
            Ok((91, None)),
            timeout(),
            timeout(),
            Ok((70, None)),
        ]
        .into_iter();
        assert_eq!(
            verify_path(Http3, true, |_| probes.next()),
            Some(PathDecision::Ready(70))
        );
        assert!(matches!(
            verify_path(Http2, false, |_| Some(timeout())),
            Some(PathDecision::Restart(_))
        ));
        assert_eq!(verify_path(Http3, false, |_| None), None);
    }

    #[test]
    fn slow_h3_requires_three_consecutive_samples() {
        use ActiveProtocol::*;
        let mut high_rtt = [1100, 1500, 1300].into_iter();
        assert!(matches!(
            verify_path(Http3, false, |_| high_rtt
                .next()
                .map(|rtt| Ok((90, Some(rtt))))),
            Some(PathDecision::Fallback(_))
        ));
        let mut samples = [2001, 1001, 1000].into_iter();
        assert_eq!(
            verify_path(Http3, false, |_| samples.next().map(|ms| Ok((ms, None)))),
            Some(PathDecision::Ready(1000))
        );
        for warmup in [true, false] {
            let mut samples = [2001, 1001, 1500].into_iter();
            assert!(matches!(
                verify_path(Http3, warmup, |_| samples.next().map(|ms| Ok((ms, None)))),
                Some(PathDecision::Fallback(_))
            ));
        }
        assert_eq!(
            verify_path(Http2, false, |_| Some(Ok((2000, None)))),
            Some(PathDecision::Ready(2000))
        );
        // Healthy QUIC RTT (<300 ms) under active mpv/browser load must NEVER fall back
        // to H2 based on slow remote CONNECT (even 8-10s), on both warmup and periodic checks.
        assert_eq!(
            verify_path(Http3, false, |_| Some(Ok((9877, Some(29))))),
            Some(PathDecision::Ready(9877))
        );
        assert_eq!(
            verify_path(Http3, true, |_| Some(Ok((8196, Some(27))))),
            Some(PathDecision::Ready(8196))
        );
        // Degraded QUIC RTT (>800 ms for 3 consecutive probes) triggers H3 -> H2 fallback.
        let mut degraded_quic = [850, 920, 810].into_iter();
        assert!(matches!(
            verify_path(Http3, false, |_| degraded_quic
                .next()
                .map(|rtt| Ok((120, Some(rtt))))),
            Some(PathDecision::Fallback(_))
        ));
    }

    #[test]
    fn cancelled_probe_cannot_revert_a_reconnected_tunnel() {
        use std::io::{Read, Write};
        let controller = Controller::without_workers(
            AppPaths {
                mode: crate::core::paths::AppMode::Portable,
                exe_path: Default::default(),
                data_dir: Default::default(),
            },
            Settings::default(),
            Logger::default(),
            false,
        );
        let generation = {
            let mut state = controller.inner.lock().unwrap();
            state.should_stay_connected = true;
            state.next_session()
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let ctrl = controller.clone();
        let worker = thread::spawn(move || ctrl.path_probe(generation, port, false));
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut greeting = [0; 3];
        peer.read_exact(&mut greeting).unwrap();
        peer.write_all(&[5, 0]).unwrap();
        let mut request = [0; 22];
        peer.read_exact(&mut request).unwrap();

        let ctrl = controller.clone();
        let (ready, started) = std::sync::mpsc::channel();
        let backoff = thread::spawn(move || {
            ctrl.during_session(generation, async {
                ready.send(()).unwrap();
                tokio::time::sleep(VERIFY_BACKOFF).await;
            })
        });
        started.recv_timeout(Duration::from_secs(2)).unwrap();
        let start = Instant::now();
        controller.disconnect();
        let current = {
            let mut state = controller.inner.lock().unwrap();
            state.should_stay_connected = true;
            state.next_session()
        };
        controller
            .internal_socks_port
            .store(49810, Ordering::Release);
        controller.finish_pipeline(current, Ok(()));
        assert!(worker.join().unwrap().is_none());
        assert!(backoff.join().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(1));
        match peer.read(&mut greeting) {
            Ok(n) => assert_eq!(n, 0),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset),
        }
        let version = controller.logger.version();
        controller.finish_pipeline(generation, Err("Connection cancelled".into()));
        controller.set_status(generation, TunnelStatus::Error("stale timeout".into()));
        controller.stop_pipeline_if_current(generation);
        controller.recover_h3_session(generation, "stale");
        assert!(controller.inner.lock().unwrap().status.is_connected());
        assert_eq!(
            controller.internal_socks_port.load(Ordering::Acquire),
            49810
        );
        assert_eq!(controller.logger.version(), version);
    }

    fn benchmark() -> TunnelTestResult {
        TunnelTestResult {
            direct_latency_ms: 42,
            direct_mbps: 500.0,
            tunnel_latency_ms: Some(1_012),
            tunnel_mbps: Some(300.0),
            verdict: TestVerdict::DirectClean,
            detail: String::new(),
        }
    }

    #[test]
    fn http_benchmark_keeps_socks_connect_latency() {
        let mut state = Inner::new(Settings::default(), false);
        state.telemetry.latency_ms = Some(117);
        state.record_benchmark(state.connect_generation, benchmark());
        assert_eq!(state.telemetry.latency_ms, Some(117));
        assert_eq!(state.last_test.unwrap().tunnel_latency_ms, Some(1_012));
    }

    #[test]
    fn late_benchmark_cannot_repopulate_reconnected_session() {
        let mut state = Inner::new(Settings::default(), false);
        let previous = state.connect_generation;
        state.connect_generation += 1;
        state.record_benchmark(previous, benchmark());
        assert!(state.last_test.is_none());
        assert!(state.telemetry.latency_ms.is_none());
    }
}
