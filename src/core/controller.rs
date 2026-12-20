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
use crate::core::usque::{UsqueManager, UsqueStartOptions};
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
    usque: UsqueManager,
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
    usque_version: String,
    manual_proxy_conflict: bool,
    last_proxy_check: Instant,
}

pub struct Controller {
    paths: AppPaths,
    logger: Logger,
    inner: Mutex<Inner>,
    wake_cv: Condvar,
    shutdown_flag: AtomicBool,
    cancel_connect: AtomicBool,
    internal_socks_port: Arc<AtomicU16>,
    traffic_log: TrafficLog,
    listeners: Mutex<Vec<StateListener>>,
}

impl Controller {
    pub fn new(paths: AppPaths, settings: Settings, logger: Logger) -> Arc<Self> {
        let initial_socks = settings.preferred_socks_port;
        let initial_pac = settings.preferred_pac_port;
        let initial_traffic_enabled = settings.traffic_logging_enabled;
        let initial_usque_ver =
            UsqueManager::installed_version(&paths).unwrap_or_else(|| "missing".to_string());
        let initial_proxy_conflict = is_manual_proxy_enabled();
        let traffic_log = TrafficLog::new();
        traffic_log.set_enabled(initial_traffic_enabled);
        let ctrl = Arc::new(Self {
            paths,
            logger,
            inner: Mutex::new(Inner {
                settings,
                status: TunnelStatus::Disconnected,
                usque: UsqueManager::new(),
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
                usque_version: initial_usque_ver,
                manual_proxy_conflict: initial_proxy_conflict,
                last_proxy_check: Instant::now(),
            }),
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
    /// (`usque.exe` directly on external `socks_port`, zero proxy hop).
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
                "Direct Bypass (pure usque)"
            };
            self.logger
                .info(&format!("Traffic log toggled -> switching to {mode_label}"));
            if let Ok(mut g) = self.inner.lock() {
                g.usque.stop();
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

    pub fn refresh_usque_version_cache(&self) {
        let ver = UsqueManager::installed_version(&self.paths)
            .unwrap_or_else(|| "missing".to_string());
        if let Ok(mut g) = self.inner.lock() {
            g.usque_version = ver;
        }
    }

    pub fn snapshot(&self) -> AppSnapshot {
        let (status, socks_port, pac_port, telemetry, last_test, usque_version, mut manual_proxy_conflict, needs_proxy_refresh) =
            match self.inner.lock() {
                Ok(g) => (
                    g.status.clone(),
                    g.socks_port,
                    g.pac_port,
                    g.telemetry,
                    g.last_test.clone(),
                    g.usque_version.clone(),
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
            usque_version,
            last_test,
        }
    }

    pub fn notify_listener(&self) {
        let listeners = self
            .listeners
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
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
        let _ = thread::Builder::new()
            .name("fluxway-connect".to_string())
            .spawn(move || {
                ctrl.connect_worker(gen, wait_for_smart_boot);
            });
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

        if !self.paths.usque_exe().exists() {
            self.set_status(TunnelStatus::DownloadingEngine { progress: 0.0 });
            let res = UsqueManager::ensure_installed(&self.paths, &self.logger, |p| {
                self.set_status(TunnelStatus::DownloadingEngine { progress: p });
            });
            if let Err(e) = res {
                self.logger.error(&format!("usque auto-install failed: {e}"));
                self.set_status(TunnelStatus::Error(e));
                return;
            }
            self.refresh_usque_version_cache();
            if self.is_connect_cancelled(gen) {
                return;
            }
        }

        if !self.paths.config_json().exists() {
            self.set_status(TunnelStatus::RegisteringWarp);
            if let Err(e) = UsqueManager::register_warp_identity(&self.paths, &self.logger, false) {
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
            self.logger.error(&format!("Connect failed: {e}"));
            self.set_status(TunnelStatus::Error(e));
            return;
        }

        if self.is_connect_cancelled(gen) {
            self.stop_pipeline();
            return;
        }

        // Probe the internal usque SOCKS5 port briefly so initial RTT displays immediately.
        let internal_port = self.internal_socks_port.load(Ordering::Acquire);
        if internal_port > 0 {
            let mut initial_rtt = None;
            for _ in 0..12 {
                if self.is_connect_cancelled(gen) {
                    self.stop_pipeline();
                    return;
                }
                if let Ok(rtt) = probe_socks5_health(internal_port, Duration::from_secs(2)) {
                    initial_rtt = Some(rtt);
                    break;
                }
                thread::sleep(Duration::from_millis(350));
            }
            // First probe absorbs the cold QUIC/TLS handshake; always run one warm follow-up for real RTT.
            if initial_rtt.is_some() && !self.is_connect_cancelled(gen) {
                if let Ok(warm_rtt) = probe_socks5_health(internal_port, Duration::from_secs(2)) {
                    initial_rtt = Some(warm_rtt);
                }
            }
            if let Ok(mut g) = self.inner.lock() {
                g.telemetry.latency_ms = initial_rtt;
            }
        }

        self.logger.info(&format!(
            "Tunnel active ({}, routing={:?})",
            initial_proto.short_label(),
            settings.routing_mode
        ));
        self.set_status(TunnelStatus::Connected {
            protocol: initial_proto,
            fallback: false,
        });
        self.wake_cv.notify_all();
    }

    fn start_pipeline(
        &self,
        protocol: ActiveProtocol,
        fallback: bool,
        settings: &Settings,
    ) -> Result<(), String> {
        let logging_enabled = self.traffic_log.is_enabled();

        let mut g = self
            .inner
            .lock()
            .map_err(|_| "Controller state poisoned".to_string())?;

        // Direct Bypass mode: when Traffic Log is OFF, bind `usque.exe` directly on
        // external `socks_port` with zero Rust proxy hop in between.
        let (socks_port, usque_port) = if logging_enabled {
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

        g.usque.start(UsqueStartOptions {
            paths: &self.paths,
            public_socks_port: usque_port,
            protocol,
            multiplex: settings.multiplex,
            ipv6_enabled: settings.ipv6_enabled,
            custom_endpoint: &settings.custom_endpoint,
            logger: &self.logger,
        })?;

        // Atomically point Watchdog (and SocksRouter when enabled) to the active `usque` port.
        self.internal_socks_port.store(usque_port, Ordering::Release);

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
        g.active_protocol = protocol;
        g.fallback_active = fallback;
        g.last_io = None;
        g.telemetry.down_bytes_per_sec = 0.0;
        g.telemetry.up_bytes_per_sec = 0.0;
        drop(g);

        match settings.routing_mode {
            RoutingMode::AutoSystemPac => {
                apply_system_pac(&self.paths, &pac_url)?;
                let conflict = is_manual_proxy_enabled();
                if let Ok(mut g) = self.inner.lock() {
                    g.manual_proxy_conflict = conflict;
                    g.last_proxy_check = Instant::now();
                }
                if conflict {
                    self.logger.warn("Manual proxy (ProxyEnable=1) is active; PAC may be overridden.");
                }
            }
            RoutingMode::ManualFoxyProxy => {
                let _ = cleanup_pac_if_owned(&self.paths);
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
        self.internal_socks_port.store(0, Ordering::Release);
        let _ = cleanup_pac_if_owned(&self.paths);
        if let Ok(mut g) = self.inner.lock() {
            g.usque.stop();
            if let Some(mut router) = g.socks_router.take() {
                router.stop();
            }
            if let Some(mut srv) = g.pac_server.take() {
                srv.stop();
            }
            g.last_io = None;
            g.telemetry = TelemetrySnapshot::default();
        }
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
        if let Ok(mut g) = self.inner.lock() {
            g.should_stay_connected = false;
            g.pause_generation = g.pause_generation.wrapping_add(1);
            g.connect_generation = g.connect_generation.wrapping_add(1);
            g.consecutive_failures = 0;
            g.fallback_active = false;
            g.last_io = None;
            g.telemetry = TelemetrySnapshot::default();
        }
        self.set_status(TunnelStatus::Disconnected);
        self.wake_cv.notify_all();

        let ctrl = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("fluxway-disconnect".to_string())
            .spawn(move || {
                ctrl.stop_pipeline();
                ctrl.logger.info("Tunnel disconnected.");
            });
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
        let pause_gen = match self.inner.lock() {
            Ok(mut g) => {
                g.should_stay_connected = false;
                g.connect_generation = g.connect_generation.wrapping_add(1);
                g.pause_generation = g.pause_generation.wrapping_add(1);
                g.last_io = None;
                g.telemetry = TelemetrySnapshot::default();
                g.pause_generation
            }
            Err(_) => return,
        };
        self.set_status(TunnelStatus::Paused {
            resume_at_epoch: resume_at,
        });
        self.logger
            .info(&format!("Tunnel paused for {} min.", duration.as_secs() / 60));
        self.wake_cv.notify_all();

        let ctrl = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("fluxway-pause".to_string())
            .spawn(move || {
                ctrl.stop_pipeline();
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
                ctrl.logger.info("System resumed from sleep; refreshing tunnel...");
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
        let (should_stay, proto, fallback, settings) = match self.inner.lock() {
            Ok(g) => (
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

        self.logger.info(&format!("Refreshing tunnel ({reason})..."));
        self.set_status(TunnelStatus::Reconnecting { attempt: 1 });
        if !wait_for_network(&self.shutdown_flag, &self.logger) {
            return;
        }

        if let Err(e) = self.start_pipeline(proto, fallback, &settings) {
            self.logger.error(&format!("Refresh failed ({reason}): {e}"));
            self.set_status(TunnelStatus::Error(e));
            return;
        }

        self.set_status(TunnelStatus::Connected {
            protocol: proto,
            fallback,
        });
        self.logger.info(&format!("Tunnel refreshed ({reason})."));
    }

    pub fn regenerate_warp_identity_manual(self: &Arc<Self>) -> Result<(), String> {
        self.logger.info("Manual WARP identity regeneration requested...");
        let was_connected = self
            .inner
            .lock()
            .map(|g| g.should_stay_connected)
            .unwrap_or(false);

        if was_connected {
            self.stop_pipeline();
        }
        self.set_status(TunnelStatus::RegisteringWarp);

        UsqueManager::register_warp_identity(&self.paths, &self.logger, true)?;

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
                    || old.multiplex != clean.multiplex
                    || old.ipv6_enabled != clean.ipv6_enabled
                    || old.custom_endpoint != clean.custom_endpoint);
            let gen = if needs_bg {
                g.connect_generation = g.connect_generation.wrapping_add(1);
                Some(g.connect_generation)
            } else {
                None
            };
            (connected, g.active_protocol, g.fallback_active, pac_url, gen)
        };

        if connected {
            if let Some(reconfig_gen) = gen {
                let routing_changed = old.routing_mode != clean.routing_mode;
                let needs_restart = old.protocol_mode != clean.protocol_mode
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
                            let target_fallback = clean.protocol_mode == ProtocolMode::Auto && fallback;
                            let _ = ctrl.start_pipeline(target_proto, target_fallback, &clean);
                            if !ctrl.is_connect_cancelled(reconfig_gen) {
                                ctrl.set_status(TunnelStatus::Connected {
                                    protocol: target_proto,
                                    fallback: target_fallback,
                                });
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
        let socks_port = {
            let Ok(mut g) = self.inner.lock() else {
                return false;
            };
            if g.test_running {
                return false;
            }
            g.test_running = true;
            if g.status.is_connected() {
                Some(g.socks_port)
            } else {
                None
            }
        };

        let ctrl = Arc::clone(self);
        let _ = thread::Builder::new()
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

                ctrl.logger.info("Running YouTube Direct vs. Tunnel test...");
                let result = run_youtube_comparison(socks_port);
                ctrl.logger.info(&format!(
                    "YouTube test done: {:?} ({})",
                    result.verdict, result.detail
                ));
                if let Ok(mut g) = ctrl.inner.lock() {
                    if let Some(t_lat) = result.tunnel_latency_ms {
                        g.telemetry.latency_ms = Some(t_lat);
                    }
                    g.last_test = Some(result);
                }
            });
        true
    }

    /// Reads live byte rates from either the async `SocksRouter` exact counters (Traffic Log ON)
    /// or directly from `usque.exe` via Win32 `GetProcessIoCounters` (Direct Bypass, zero proxy hop).
    /// On Windows 11, Go/QUIC Winsock (`AFD.SYS`) traffic reports under `OtherTransferCount`, so
    /// Direct Bypass combines `ReadTransferCount + OtherTransferCount` as download bytes.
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
            let (read_b, write_b, other_b) = g.usque.sample_io_counters();
            (read_b.saturating_add(other_b), write_b)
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
        let _ = cleanup_pac_if_owned(&self.paths);
    }

    pub fn shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::Release);
        self.cancel_connect.store(true, Ordering::Release);
        self.wake_cv.notify_all();
        self.stop_pipeline();
        self.set_status(TunnelStatus::Disconnected);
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
                    let (mut _g, _) = match ctrl.wake_cv.wait_timeout(guard, WATCHDOG_INTERVAL) {
                        Ok(pair) => pair,
                        Err(_) => return,
                    };
                    if ctrl.shutdown_flag.load(Ordering::Acquire) {
                        return;
                    }
                    let should_check = _g.should_stay_connected && _g.status.is_connected();
                    let fallback_port = _g.socks_port;
                    drop(_g);

                    if !should_check {
                        continue;
                    }

                    // Probe internal `usque` port directly so watchdog probes do not pollute traffic log.
                    let internal = ctrl.internal_socks_port.load(Ordering::Acquire);
                    let probe_port = if internal > 0 { internal } else { fallback_port };

                    match probe_socks5_health(probe_port, HEALTH_PROBE_TIMEOUT) {
                        Ok(rtt_ms) => {
                            if let Ok(mut g) = ctrl.inner.lock() {
                                g.consecutive_failures = 0;
                                g.telemetry.latency_ms = Some(rtt_ms);
                            }
                            ctrl.notify_listener();
                        }
                        Err(err) => {
                            ctrl.handle_watchdog_failure(&err);
                        }
                    }
                }
            });
    }

    fn handle_watchdog_failure(&self, err: &str) {
        let (failures, proto, settings) = {
            let Ok(mut g) = self.inner.lock() else {
                return;
            };
            if !g.should_stay_connected || g.status.is_paused() {
                return;
            }
            g.consecutive_failures = g.consecutive_failures.saturating_add(1);
            (g.consecutive_failures, g.active_protocol, g.settings.clone())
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
                self.logger.error(&format!("H2 fallback restart failed: {e}"));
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
                self.logger
                    .warn("Persistent failures; regenerating WARP identity (45m cooldown elapsed).");
                self.stop_pipeline();
                self.set_status(TunnelStatus::RegisteringWarp);
                if let Err(e) = UsqueManager::register_warp_identity(&self.paths, &self.logger, true)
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
