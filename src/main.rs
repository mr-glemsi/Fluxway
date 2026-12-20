#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod core;
mod i18n;
mod network;
mod ui;
mod updater;
mod win32;

use std::sync::{mpsc, Arc};
use std::thread;

use core::controller::Controller;
use core::logger::Logger;
use core::paths::AppPaths;
use core::settings::Settings;
use updater::Updater;
use win32::autostart::AUTOSTART_ARG;
use win32::proxy::{
    install_panic_pac_hook, run_emergency_pac_cleanup, startup_pac_cleanup, CLEANUP_ARG,
};
use win32::single_instance::{acquire_single_instance, AcquireResult};
use win32::window_events::run_tray_message_loop;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Must execute BEFORE Single-Instance mutex, settings, or any UI/tray initialization.
    if args.iter().any(|arg| arg == CLEANUP_ARG) {
        run_emergency_pac_cleanup();
        return;
    }

    let _instance_guard = match acquire_single_instance() {
        Ok(AcquireResult::Primary(guard)) => guard,
        Ok(AcquireResult::AlreadyRunning) => return,
        Err(_) => return,
    };

    let paths = match AppPaths::detect() {
        Ok(p) => p,
        Err(_) => return,
    };
    let _ = paths.ensure_data_dir();

    // Layer 3: panic hook cleans AutoConfigURL if Fluxway panics.
    install_panic_pac_hook(paths.clone());

    let settings = Settings::load(&paths.settings_json());
    // Layer 1: startup cleanup if a stale Fluxway AutoConfigURL remains.
    startup_pac_cleanup(&paths, settings.auto_connect);

    let is_autostart = args.iter().any(|arg| arg == AUTOSTART_ARG);
    let start_minimized = settings.start_minimized || is_autostart;
    let should_auto_connect = settings.auto_connect;

    let logger = Logger::new();
    logger.info(&format!(
        "Fluxway v{} starting (mode={:?}, lang={}, autostart={})",
        env!("CARGO_PKG_VERSION"),
        paths.mode,
        settings.language,
        is_autostart
    ));

    let controller = Controller::new(paths.clone(), settings, logger.clone());
    let updater = Updater::new(paths, logger);

    // Push controller and updater updates to the Slint UI thread (no-op if dropped to tray).
    {
        let c = Arc::clone(&controller);
        let u = Arc::clone(&updater);
        controller.add_state_listener(Arc::new(move |_color, _summary| {
            let c2 = Arc::clone(&c);
            let u2 = Arc::clone(&u);
            let _ = slint::invoke_from_event_loop(move || {
                ui::sync_open_window(&c2, &u2);
            });
        }));
    }
    {
        let c = Arc::clone(&controller);
        let u = Arc::clone(&updater);
        updater.set_listener(Arc::new(move || {
            let c2 = Arc::clone(&c);
            let u2 = Arc::clone(&u);
            let _ = slint::invoke_from_event_loop(move || {
                ui::sync_open_window(&c2, &u2);
            });
        }));
    }

    // Start hidden Win32 window + System Tray message pump on dedicated thread.
    let (tray_tx, tray_rx) = mpsc::channel();
    let tray_ctrl = Arc::clone(&controller);
    let open_ctrl = Arc::clone(&controller);
    let open_upd = Arc::clone(&updater);
    let on_open_window = Arc::new(move || {
        let c = Arc::clone(&open_ctrl);
        let u = Arc::clone(&open_upd);
        let _ = slint::invoke_from_event_loop(move || {
            ui::drop_mini_popup();
            ui::open_or_focus_window(c, u);
        });
    });
    let left_ctrl = Arc::clone(&controller);
    let left_upd = Arc::clone(&updater);
    let on_tray_left_click = Arc::new(move || {
        let gen = win32::popup::current_popup_generation();
        let c = Arc::clone(&left_ctrl);
        let u = Arc::clone(&left_upd);
        let _ = slint::invoke_from_event_loop(move || {
            ui::toggle_mini_popup(c, u, gen);
        });
    });
    let on_exit = Arc::new(move || {
        let _ = slint::invoke_from_event_loop(|| {
            ui::drop_mini_popup();
            ui::drop_window();
            let _ = slint::quit_event_loop();
        });
    });

    let tray_thread = thread::Builder::new()
        .name("win32-tray".to_string())
        .spawn(move || {
            let _ = run_tray_message_loop(
                tray_ctrl,
                on_tray_left_click,
                on_open_window,
                on_exit,
                |handle| {
                    let _ = tray_tx.send(handle);
                },
            );
        })
        .ok();
    let tray_handle = tray_rx.recv().ok();

    if should_auto_connect {
        controller.connect_async(is_autostart);
    }

    // Silent background update check on startup (does not block UI).
    updater.check_updates_async(false);

    if !start_minimized {
        ui::open_or_focus_window(Arc::clone(&controller), Arc::clone(&updater));
    }

    // Keep event loop alive even when MainWindow is completely dropped to tray.
    let _ = slint::run_event_loop_until_quit();

    if let Some(handle) = tray_handle {
        handle.request_quit();
    }
    if let Some(t) = tray_thread {
        let _ = t.join();
    }
    controller.shutdown();
}

#[cfg(test)]
mod e2e_tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use crate::core::logger::Logger;
    use crate::core::paths::{AppMode, AppPaths};
    use crate::core::settings::ActiveProtocol;
    use crate::core::usque::{UsqueManager, UsqueStartOptions};
    use crate::network::connectivity::probe_socks5_health;
    use crate::network::pac_server::PacServer;
    use crate::network::ports::allocate_port;
    use crate::network::socks_router::SocksRouter;
    use crate::network::speed_test::{run_youtube_comparison, TestVerdict};
    use crate::network::traffic_log::TrafficLog;

    #[test]
    #[ignore = "live network end-to-end test"]
    fn live_e2e_usque_tunnel_pac_and_youtube_test() {
        let tmp_dir = std::env::temp_dir().join(format!("fluxway_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).expect("create tmp dir");

        let paths = AppPaths {
            mode: AppMode::Portable,
            exe_path: tmp_dir.join("Fluxway.exe"),
            data_dir: tmp_dir.clone(),
        };
        let logger = Logger::new();

        // 1. Download real latest `Diniboy1123/usque` Windows release.
        let last_pct = std::sync::atomic::AtomicU32::new(0);
        UsqueManager::download_latest(&paths, &logger, |p| {
            let pct = (p * 100.0) as u32;
            let prev = last_pct.load(Ordering::Relaxed);
            if pct >= prev + 20 || pct == 100 {
                last_pct.store(pct, Ordering::Relaxed);
                println!("[E2E] usque download progress: {pct}%");
            }
        })
        .expect("usque download failed");
        let exe_len = fs::metadata(paths.usque_exe()).expect("usque.exe metadata").len();
        let ver = UsqueManager::installed_version(&paths).unwrap_or_default();
        println!("[E2E] usque installed: {ver} ({exe_len} bytes)");
        assert!(exe_len > 1_000_000, "usque.exe unexpectedly small");

        // 2. Register real WARP identity silently.
        UsqueManager::register_warp_identity(&paths, &logger, true)
            .expect("usque register -a failed");
        assert!(paths.config_json().exists(), "config.json missing");
        println!("[E2E] WARP config.json created successfully");

        // 3. Start SocksRouter + internal usque + PacServer (no system registry changes).
        let internal_port = allocate_port(0).expect("alloc internal port");
        let internal_atomic = Arc::new(AtomicU16::new(0));
        let traffic_log = TrafficLog::new();
        let mut router = SocksRouter::start(0, Arc::clone(&internal_atomic), traffic_log.clone())
            .expect("SocksRouter start");
        let public_port = router.public_port();

        let mut usque = UsqueManager::new();
        usque
            .start(UsqueStartOptions {
                paths: &paths,
                public_socks_port: internal_port,
                protocol: ActiveProtocol::Http3,
                multiplex: 1,
                ipv6_enabled: false,
                custom_endpoint: "",
                logger: &logger,
            })
            .expect("usque start h3");
        internal_atomic.store(internal_port, Ordering::Release);

        // Verify PAC server returns valid script pointing to public_port.
        let mut pac = PacServer::start(0, public_port, &["kick.com".to_string()])
            .expect("PacServer start");
        let mut pac_stream =
            TcpStream::connect(("127.0.0.1", pac.port())).expect("connect pac server");
        pac_stream
            .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .expect("write pac req");
        let mut pac_resp = String::new();
        pac_stream.read_to_string(&mut pac_resp).expect("read pac resp");
        assert!(pac_resp.contains("200 OK"), "PAC HTTP not 200");
        assert!(
            pac_resp.contains(&format!("SOCKS5 127.0.0.1:{public_port}")),
            "PAC missing public socks port"
        );
        println!("[E2E] PAC server OK on port {}", pac.port());

        // Wait for usque tunnel to come up (up to 15s, try H2 fallback if H3 blocked).
        let mut active_proto = ActiveProtocol::Http3;
        let mut probe_rtt = None;
        for _ in 0..20 {
            if let Ok(rtt) = probe_socks5_health(internal_port, Duration::from_secs(2)) {
                probe_rtt = Some(rtt);
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }

        if probe_rtt.is_none() {
            println!("[E2E] H3 probe timed out, testing H2 fallback...");
            usque.stop();
            usque
                .start(UsqueStartOptions {
                    paths: &paths,
                    public_socks_port: internal_port,
                    protocol: ActiveProtocol::Http2,
                    multiplex: 1,
                    ipv6_enabled: false,
                    custom_endpoint: "",
                    logger: &logger,
                })
                .expect("usque start h2");
            active_proto = ActiveProtocol::Http2;
            for _ in 0..20 {
                if let Ok(rtt) = probe_socks5_health(internal_port, Duration::from_secs(2)) {
                    probe_rtt = Some(rtt);
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }

        println!("[E2E] Tunnel ({active_proto:?}) probe RTT: {probe_rtt:?} ms");
        assert!(probe_rtt.is_some(), "SOCKS5 health probe failed for both H3 and H2");

        // 4. Run real YouTube Direct vs. Tunnel benchmark through public SocksRouter port.
        let bench = run_youtube_comparison(Some(public_port));
        println!("[E2E] YouTube Test => {:?} | {}", bench.verdict, bench.detail);
        assert_ne!(bench.verdict, TestVerdict::Failed, "YouTube test failed: {}", bench.detail);
        assert!(bench.direct_mbps > 0.0, "Direct Mbps was 0");
        assert!(bench.tunnel_mbps.unwrap_or(0.0) > 0.0, "Tunnel Mbps was 0");

        // 5. Verify TrafficLog captured real `youtube.com` / `speed.cloudflare.com` handshakes & bytes.
        let (down_b, up_b) = traffic_log.byte_totals();
        let (r_b, w_b, o_b) = usque.sample_io_counters();
        println!("[E2E] Exact Sniffer bytes: down={down_b}, up={up_b}");
        println!("[E2E] usque IO_COUNTERS: read={r_b}, write={w_b}, other={o_b}");
        assert!(down_b > 0 && up_b > 0, "CountingStream totals must be > 0");
        assert!(r_b.saturating_add(o_b) > 0, "usque IO_COUNTERS read+other must be > 0");

        let entries = traffic_log.snapshot(false);
        println!("[E2E] TrafficLog entries captured: {}", entries.len());
        for e in entries.iter().take(6) {
            println!("  [{}] {} => {:?}", e.timestamp, e.target, e.status);
        }
        assert!(!entries.is_empty(), "TrafficLog captured 0 entries");

        println!("[E2E] Mini Log tail:");
        for line in logger.last_lines(12) {
            println!("  {line}");
        }

        // 6. Clean up everything.
        pac.stop();
        usque.stop();
        router.stop();
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
