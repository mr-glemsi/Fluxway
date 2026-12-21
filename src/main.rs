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
    let logger = Logger::new();
    logger.install_panic_hook();

    let settings = Settings::load(&paths.settings_json());
    // Layer 1: startup cleanup if a stale Fluxway AutoConfigURL remains.
    startup_pac_cleanup(&paths, settings.auto_connect);

    let is_autostart = args.iter().any(|arg| arg == AUTOSTART_ARG);
    let start_minimized = settings.start_minimized || is_autostart;
    let should_auto_connect = settings.auto_connect;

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
    controller.logger().info("Fluxway shutdown");
    controller.logger().flush_file();
}
