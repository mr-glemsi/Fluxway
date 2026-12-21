use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::NetworkManagement::IpHelper::NotifyAddrChange;

use crate::core::diagnostics::copy_diagnostics_to_clipboard;
use crate::core::logger::Logger;
use crate::core::paths::AppPaths;
use crate::core::settings::{
    ActiveProtocol, ProtocolMode, RoutingMode, Settings, IDENTITY_REGEN_COOLDOWN_SECS,
};
use crate::core::state::{AppSnapshot, TelemetrySnapshot, TrayIconColor, TunnelStatus};
use crate::core::masque::{MasqueManager, MasqueStartOptions};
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
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const PROXY_CHECK_INTERVAL: Duration = Duration::from_secs(10);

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
    cancel_connect: AtomicBool,
    internal_socks_port: Arc<AtomicU16>,
    traffic_log: TrafficLog,
    listeners: Mutex<Vec<StateListener>>,
}

impl Inner {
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
        let initial_traffic_enabled = settings.traffic_logging_enabled;
        let initial_proxy_conflict = is_manual_proxy_enabled();
        let traffic_log = TrafficLog::new();
        traffic_log.set_enabled(initial_traffic_enabled);
        let ctrl = Arc::new(Self {
            paths,
            logger,
            inner: Mutex::new(Inner::new(settings, initial_proxy_conflict)),
            pac_update: Mutex::new(()),
            wake_cv: Condvar::new(),
            shutdown_flag: AtomicBool::new(false),
            cancel_connect: AtomicBool::new(false),
            internal_socks_port: Arc::new(AtomicU16::new(0)),
            traffic_log,
            listeners: Mutex::new(Vec::new()),
        });

        Self::spawn_watchdog(Arc::clone(&ctrl));
        Self::spawn_network_watcher(Arc::clone(&ctrl));
        ctrl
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

        let (connected, proto, fallback, settings) = match self.inner.lock() {
            Ok(mut g) => {
                g.settings.traffic_logging_enabled = enabled;
                let _ = g.settings.save(&self.paths.settings_json());
                (
                    g.should_stay_connected && g.status.is_connected(),
                    g.active_protocol,
                    g.fallback_active,
                    g.settings.clone(),
                )
            }
            Err(_) => return,
        };

        if connected {
            let mode_label = if enabled {
                "Sniffer (128KB async SOCKS5)"
            } else {
                "Direct Bypass (MASQUE)"
            };
            self.logger
                .info(&format!("Traffic log toggled -> switching to {mode_label}"));
            if let Ok(mut g) = self.inner.lock() {
                g.masque.stop();
                if let Some(mut router) = g.socks_router.take() {
                    router.stop();
                }
            }
            if let Err(e) = self.start_pipeline(proto, fallback, &settings) {
                self.logger
                    .error(&format!("Traffic mode switch failed: {e}"));
                self.set_status(TunnelStatus::Error(e));
                return;
            }
            self.report_connected();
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
                                && g.settings.protocol_mode == ProtocolMode::Auto,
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

    fn set_status(&self, status: TunnelStatus) {
        if let Ok(mut g) = self.inner.lock() {
            g.status = status;
        }
        self.notify_listener();
    }

    pub fn connect_async(self: &Arc<Self>, wait_for_smart_boot: bool) {
        let gen = match self.inner.lock() {
            Ok(mut g) => {
                g.pause_generation = g.pause_generation.wrapping_add(1);
                g.connect_generation = g.connect_generation.wrapping_add(1);
                g.should_stay_connected = true;
                g.consecutive_failures = 0;
                g.fallback_active = false;
                g.connect_generation
            }
            Err(_) => return,
        };
        self.cancel_connect.store(false, Ordering::Release);
        self.wake_cv.notify_all();

        let ctrl = Arc::clone(self);
        if let Err(error) = thread::Builder::new()
            .name("fluxway-connect".to_string())
            .spawn(move || {
                ctrl.connect_worker(gen, wait_for_smart_boot);
            })
        {
            if !self.is_connect_cancelled(gen) {
                self.set_status(TunnelStatus::Error(format!("Cannot start tunnel worker: {error}")));
            }
        }
    }

    fn is_connect_cancelled(&self, gen: u64) -> bool {
        if self.shutdown_flag.load(Ordering::Acquire) || self.cancel_connect.load(Ordering::Acquire)
        {
            return true;
        }
        self.inner
            .lock()
            .map(|g| g.connect_generation != gen)
            .unwrap_or(true)
    }

    fn connect_worker(&self, gen: u64, wait_for_smart_boot: bool) {
        if wait_for_smart_boot && !is_network_ready() {
            self.set_status(TunnelStatus::WaitingForNetwork);
            if !wait_for_network(&self.cancel_connect, &self.logger) {
                return;
            }
            if self.is_connect_cancelled(gen) {
                return;
            }
        }

        if !self.paths.config_json().exists() {
            self.set_status(TunnelStatus::RegisteringWarp);
            if let Err(e) = MasqueManager::register_warp_identity(&self.paths, &self.logger, false) {
                self.logger.error(&format!("WARP registration failed: {e}"));
                self.set_status(TunnelStatus::Error(e));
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

        self.set_status(TunnelStatus::Connecting);
        if let Err(e) = self.start_pipeline(initial_proto, false, &settings) {
            if self.is_connect_cancelled(gen) {
                return;
            }
            self.logger.error(&format!("Connect failed: {e}"));
            self.set_status(TunnelStatus::Error(e));
            return;
        }

        if self.is_connect_cancelled(gen) {
            self.stop_pipeline_if_current(Some(gen));
            return;
        }

        self.logger.info(&format!(
            "Tunnel active ({}, routing={:?})",
            self.inner
                .lock()
                .map(|g| g.active_protocol.short_label())
                .unwrap_or("unknown"),
            settings.routing_mode
        ));
        self.report_connected();
        self.wake_cv.notify_all();
    }

    fn report_connected(&self) {
        let (protocol, fallback) = {
            let Ok(g) = self.inner.lock() else { return };
            (g.active_protocol, g.fallback_active)
        };
        self.set_status(TunnelStatus::Connected { protocol, fallback });
    }
    fn start_pipeline(
        &self,
        protocol: ActiveProtocol,
        fallback: bool,
        settings: &Settings,
    ) -> Result<(), String> {
        let g = self
            .inner
            .lock()
            .map_err(|_| "Controller state poisoned".to_string())?;
        let generation = g.connect_generation;
        let result = self.try_start_pipeline(g, protocol, fallback, settings);
        if result.is_err() {
            // A failed PAC bind or registry write must not leave the tunnel running.
            // A newer connect request owns its own listeners.
            self.stop_pipeline_if_current(Some(generation));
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
        let auto = settings.protocol_mode == ProtocolMode::Auto && !fallback;
        let mut attempt = 0;
        let (actual, rtt) = loop {
            if self.is_connect_cancelled(generation) {
                return Err("Connection cancelled".into());
            }
            let force_h2 = auto && attempt == 2;
            let result = candidate
                .start(MasqueStartOptions {
                    auto: auto && !force_h2,
                    congestion: settings.congestion_control,
                    paths: &self.paths,
                    public_socks_port: masque_port,
                    protocol: if force_h2 {
                        ActiveProtocol::Http2
                    } else {
                        protocol
                    },
                    multiplex: settings.multiplex,
                    ipv6_enabled: settings.ipv6_enabled,
                    custom_endpoint: &settings.custom_endpoint,
                    logger: &self.logger,
                })
                .and_then(|active| {
                    probe_socks5_health(masque_port, HEALTH_PROBE_TIMEOUT)?;
                    let warm = probe_socks5_health(masque_port, HEALTH_PROBE_TIMEOUT)?;
                    if candidate.protocol() != Some(active) {
                        return Err("Tunnel closed during verification".into());
                    }
                    Ok((active, warm))
                });
            match result {
                Ok(pair) => break pair,
                Err(error) => {
                    candidate.stop();
                    if self.is_connect_cancelled(generation) {
                        return Err("Connection cancelled".into());
                    }
                    if attempt >= if auto { 2 } else { 1 } {
                        return Err(format!("MASQUE path verification failed: {error}"));
                    }
                    attempt += 1;
                    self.logger.warn(&format!("Retrying MASQUE path ({error})"));
                    thread::sleep(Duration::from_millis(300));
                }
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
        g.active_protocol = actual;
        g.fallback_active = fallback
            || (actual == ActiveProtocol::Http2 && settings.protocol_mode == ProtocolMode::Auto);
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
                    g.manual_proxy_conflict = conflict;
                    g.last_proxy_check = Instant::now();
                }
            }
        }

        Ok(())
    }

    fn stop_pipeline(&self) {
        self.stop_pipeline_if_current(None);
    }

    fn stop_pipeline_if_current(&self, generation: Option<u64>) {
        let pac = self.pac_update.lock().unwrap_or_else(|e| e.into_inner());
        let resources = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if generation.is_some_and(|expected| expected != g.connect_generation) {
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

    pub fn disconnect(&self) {
        self.cancel_connect.store(true, Ordering::Release);
        if let Ok(mut g) = self.inner.lock() {
            g.should_stay_connected = false;
            g.pause_generation = g.pause_generation.wrapping_add(1);
            g.connect_generation = g.connect_generation.wrapping_add(1);
            g.consecutive_failures = 0;
            g.fallback_active = false;
        }
        self.stop_pipeline();
        self.set_status(TunnelStatus::Disconnected);
        self.wake_cv.notify_all();
        self.logger.info("Tunnel disconnected.");
    }

    pub fn disconnect_async(self: &Arc<Self>) {
        self.cancel_connect.store(true, Ordering::Release);
        let generation = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.should_stay_connected = false;
            g.pause_generation = g.pause_generation.wrapping_add(1);
            g.connect_generation = g.connect_generation.wrapping_add(1);
            g.consecutive_failures = 0;
            g.fallback_active = false;
            g.last_io = None;
            g.telemetry = TelemetrySnapshot::default();
            g.connect_generation
        };
        self.set_status(TunnelStatus::Disconnected);
        self.wake_cv.notify_all();

        let ctrl = Arc::clone(self);
        if thread::Builder::new()
            .name("fluxway-disconnect".to_string())
            .spawn(move || {
                ctrl.stop_pipeline_if_current(Some(generation));
                ctrl.logger.info("Tunnel disconnected.");
            })
            .is_err()
        {
            self.stop_pipeline_if_current(Some(generation));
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
        self.cancel_connect.store(true, Ordering::Release);
        let resume_at = unix_now_secs().saturating_add(duration.as_secs());
        let (pause_gen, generation) = match self.inner.lock() {
            Ok(mut g) => {
                g.should_stay_connected = false;
                g.connect_generation = g.connect_generation.wrapping_add(1);
                g.pause_generation = g.pause_generation.wrapping_add(1);
                g.last_io = None;
                g.telemetry = TelemetrySnapshot::default();
                (g.pause_generation, g.connect_generation)
            }
            Err(_) => return,
        };
        self.set_status(TunnelStatus::Paused {
            resume_at_epoch: resume_at,
        });
        self.logger.info(&format!(
            "Tunnel paused for {} min.",
            duration.as_secs() / 60
        ));
        self.wake_cv.notify_all();

        let ctrl = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("fluxway-pause".to_string())
            .spawn(move || {
                ctrl.stop_pipeline_if_current(Some(generation));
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
                    ctrl.connect_async(true);
                }
            });
    }

    pub fn on_system_wake(self: &Arc<Self>) {
        let should_refresh = self
            .inner
            .lock()
            .map(|g| g.should_stay_connected && !g.status.is_paused())
            .unwrap_or(false);
        if !should_refresh {
            return;
        }
        let ctrl = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("fluxway-wake".to_string())
            .spawn(move || {
                ctrl.logger
                    .info("System resumed from sleep; refreshing tunnel...");
                thread::sleep(Duration::from_secs(2));
                if ctrl.shutdown_flag.load(Ordering::Acquire) {
                    return;
                }
                let stay = ctrl
                    .inner
                    .lock()
                    .map(|g| g.should_stay_connected && !g.status.is_paused())
                    .unwrap_or(false);
                if stay {
                    ctrl.refresh_tunnel("system_wake");
                }
            });
    }

    pub fn refresh_tunnel(&self, reason: &str) {
        let (generation, should_stay, proto, fallback, settings) = match self.inner.lock() {
            Ok(g) => (
                g.connect_generation,
                g.should_stay_connected,
                g.active_protocol,
                g.fallback_active,
                g.settings.clone(),
            ),
            Err(_) => return,
        };
        if !should_stay || self.shutdown_flag.load(Ordering::Acquire) {
            return;
        }

        self.logger
            .info(&format!("Refreshing tunnel ({reason})..."));
        self.set_status(TunnelStatus::Reconnecting { attempt: 1 });
        if !wait_for_network(&self.shutdown_flag, &self.logger)
            || self.is_connect_cancelled(generation)
        {
            return;
        }

        let result = self.start_pipeline(proto, fallback, &settings);
        if self.is_connect_cancelled(generation) {
            return;
        }
        if let Err(e) = result {
            self.logger
                .error(&format!("Refresh failed ({reason}): {e}"));
            self.set_status(TunnelStatus::Error(e));
            return;
        }

        self.report_connected();
        self.logger.info(&format!("Tunnel refreshed ({reason})."));
    }

    pub fn regenerate_warp_identity_manual(self: &Arc<Self>) -> Result<(), String> {
        self.logger
            .info("Manual WARP identity regeneration requested...");
        let was_connected = self
            .inner
            .lock()
            .map(|g| g.should_stay_connected)
            .unwrap_or(false);

        if was_connected {
            self.stop_pipeline();
        }
        self.set_status(TunnelStatus::RegisteringWarp);

        MasqueManager::register_warp_identity(&self.paths, &self.logger, true)?;

        if let Ok(mut g) = self.inner.lock() {
            g.settings.last_identity_regen_epoch = unix_now_secs();
            let _ = g.settings.save(&self.paths.settings_json());
        }

        if was_connected {
            self.connect_async(false);
        } else {
            self.set_status(TunnelStatus::Disconnected);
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

        let (connected, proto, fallback, pac_url, gen) = {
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
            let needs_bg = connected
                && (old.routing_mode != clean.routing_mode
                    || old.protocol_mode != clean.protocol_mode
                    || old.congestion_control != clean.congestion_control
                    || old.multiplex != clean.multiplex
                    || old.ipv6_enabled != clean.ipv6_enabled
                    || old.custom_endpoint != clean.custom_endpoint);
            let gen = if needs_bg {
                g.connect_generation = g.connect_generation.wrapping_add(1);
                Some(g.connect_generation)
            } else {
                None
            };
            (
                connected,
                g.active_protocol,
                g.fallback_active,
                pac_url,
                gen,
            )
        };

        if connected {
            if let Some(reconfig_gen) = gen {
                let routing_changed = old.routing_mode != clean.routing_mode;
                let needs_restart = old.protocol_mode != clean.protocol_mode
                    || old.congestion_control != clean.congestion_control
                    || old.multiplex != clean.multiplex
                    || old.ipv6_enabled != clean.ipv6_enabled
                    || old.custom_endpoint != clean.custom_endpoint;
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
                                g.manual_proxy_conflict = conflict;
                                g.last_proxy_check = Instant::now();
                            }
                        }

                        if needs_restart && !ctrl.is_connect_cancelled(reconfig_gen) {
                            let target_proto = match clean.protocol_mode {
                                ProtocolMode::Auto => proto,
                                ProtocolMode::Http3 => ActiveProtocol::Http3,
                                ProtocolMode::Http2 => ActiveProtocol::Http2,
                            };
                            let target_fallback =
                                clean.protocol_mode == ProtocolMode::Auto && fallback;
                            if let Err(e) =
                                ctrl.start_pipeline(target_proto, target_fallback, &clean)
                            {
                                ctrl.set_status(TunnelStatus::Error(e));
                                return;
                            }
                            if !ctrl.is_connect_cancelled(reconfig_gen) {
                                ctrl.report_connected();
                            }
                        } else {
                            ctrl.notify_listener();
                        }
                    });
            }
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
            self.logger.error(&format!("Cannot start speed test: {error}"));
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
            let dt = now.duration_since(prev_t).as_secs_f64();
            if dt >= 0.2 {
                g.telemetry.down_bytes_per_sec = down_total.saturating_sub(prev_down) as f64 / dt;
                g.telemetry.up_bytes_per_sec = up_total.saturating_sub(prev_up) as f64 / dt;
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
        self.shutdown_flag.store(true, Ordering::Release);
        self.disconnect();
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
                        _g.active_protocol = active;
                        _g.fallback_active = active == ActiveProtocol::Http2
                            && _g.settings.protocol_mode == ProtocolMode::Auto;
                    }
                    let should_check = _g.should_stay_connected && _g.status.is_connected();
                    let generation = _g.connect_generation;
                    let fallback_port = _g.socks_port;
                    drop(_g);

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

                    match probe_socks5_health(probe_port, HEALTH_PROBE_TIMEOUT) {
                        Ok(rtt_ms) => {
                            if let Ok(mut g) = ctrl.inner.lock() {
                                if g.connect_generation != generation || !g.status.is_connected() {
                                    continue;
                                }
                                g.consecutive_failures = 0;
                                g.telemetry.latency_ms = Some(rtt_ms);
                            }
                            ctrl.notify_listener();
                        }
                        Err(err) => {
                            ctrl.handle_watchdog_failure(generation, &err);
                        }
                    }
                }
            });
    }

    fn handle_watchdog_failure(&self, generation: u64, err: &str) {
        let (failures, proto, settings) = {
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
            (
                g.consecutive_failures,
                g.active_protocol,
                g.settings.clone(),
            )
        };

        self.logger
            .warn(&format!("Watchdog probe failed (#{failures}): {err}"));

        // Step 2: Auto mode falls back from HTTP/3 to HTTP/2 after 2 consecutive failures.
        if settings.protocol_mode == ProtocolMode::Auto
            && proto == ActiveProtocol::Http3
            && failures >= 2
        {
            self.logger
                .warn("Switching HTTP/3 -> HTTP/2 fallback due to repeated failures.");
            self.set_status(TunnelStatus::Reconnecting { attempt: failures });
            if let Err(e) = self.start_pipeline(ActiveProtocol::Http2, true, &settings) {
                self.logger
                    .error(&format!("H2 fallback restart failed: {e}"));
                return;
            }
            if let Ok(mut g) = self.inner.lock() {
                g.consecutive_failures = 0;
            }
            self.set_status(TunnelStatus::Connected {
                protocol: ActiveProtocol::Http2,
                fallback: true,
            });
            return;
        }

        // Step 1: First failure restarts engine on current protocol.
        if failures == 1 {
            self.refresh_tunnel("watchdog_restart");
            return;
        }

        // Step 3: Persistent failure -> silent WARP identity regeneration with 45-min cooldown.
        if failures >= 3 {
            let now = unix_now_secs();
            let elapsed = now.saturating_sub(settings.last_identity_regen_epoch);
            if elapsed >= IDENTITY_REGEN_COOLDOWN_SECS {
                self.logger.warn(
                    "Persistent failures; regenerating WARP identity (45m cooldown elapsed).",
                );
                self.stop_pipeline();
                self.set_status(TunnelStatus::RegisteringWarp);
                if let Err(e) =
                    MasqueManager::register_warp_identity(&self.paths, &self.logger, true)
                {
                    self.logger.error(&format!("Auto WARP regen failed: {e}"));
                } else if let Ok(mut g) = self.inner.lock() {
                    g.settings.last_identity_regen_epoch = now;
                    g.consecutive_failures = 0;
                    let _ = g.settings.save(&self.paths.settings_json());
                }
                self.refresh_tunnel("auto_identity_regen");
            } else {
                let remaining_mins = (IDENTITY_REGEN_COOLDOWN_SECS - elapsed) / 60;
                self.logger.warn(&format!(
                    "WARP regen cooldown active ({remaining_mins} min left); restarting engine."
                ));
                self.refresh_tunnel("watchdog_backoff_restart");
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
                        let should_refresh = ctrl
                            .inner
                            .lock()
                            .map(|g| g.should_stay_connected && !g.status.is_paused())
                            .unwrap_or(false);
                        if should_refresh {
                            thread::sleep(Duration::from_secs(2));
                            if !ctrl.shutdown_flag.load(Ordering::Acquire) {
                                ctrl.refresh_tunnel("network_change");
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
