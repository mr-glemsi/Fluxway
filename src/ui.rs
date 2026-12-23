use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use slint::{
    CloseRequestResponse, ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel,
};

use crate::core::controller::Controller;
use crate::core::settings::{sanitize_domain, ActiveProtocol, ProtocolMode, RoutingMode};
use crate::core::state::TunnelStatus;
use crate::i18n::strings_for;
use crate::network::speed_test::TestVerdict;
use crate::network::traffic_log::{format_entries_text, TrafficStatus, MAX_TRAFFIC_ENTRIES};
use crate::updater::{UpdateStage, Updater};
use crate::win32::clipboard::copy_text_to_clipboard;
use crate::win32::file_dialog::save_txt_dialog;
use crate::win32::locale::normalize_language_code;
use crate::win32::popup::{
    bring_window_to_front_by_title, compute_mini_popup_rect, configure_mini_popup_window,
    current_popup_generation, record_popup_closed, unsubclass_mini_popup, POPUP_WIDTH, POPUP_HEIGHT,
};
use crate::win32::util::{local_filename_stamp, trim_process_working_set, unix_now_secs};

slint::include_modules!();

const MAIN_WINDOW_TITLE: &str = "Fluxway";
const MINI_POPUP_TITLE: &str = "FluxwayMiniPopup";

#[derive(Default)]
struct UiSyncCache {
    app_version_set: bool,
    lang: String,
    log_ver: u64,
    log_initialized: bool,
    traffic_ver: u64,
    traffic_initialized: bool,
    traffic_video_only: bool,
    custom_domains: Vec<String>,
    domains_initialized: bool,
    custom_endpoint: String,
    endpoint_initialized: bool,
    last_speed_text: String,
    last_lat_text: String,
}

struct ActiveWindow {
    window: MainWindow,
    cache: UiSyncCache,
    // Dropped automatically along with MainWindow so 0 timers run while in system tray.
    _telemetry_timer: Timer,
    toast_timer: Timer,
}

struct ActivePopup {
    popup: MiniPopup,
    hwnd: isize,
    _telemetry_timer: Timer,
    _setup_timer: Timer,
}

thread_local! {
    static ACTIVE_WINDOW: RefCell<Option<ActiveWindow>> = const { RefCell::new(None) };
    static ACTIVE_POPUP: RefCell<Option<ActivePopup>> = const { RefCell::new(None) };
}

fn trim_if_all_windows_closed() {
    let none_open =
        ACTIVE_WINDOW.with(|w| w.borrow().is_none()) && ACTIVE_POPUP.with(|p| p.borrow().is_none());
    if none_open {
        trim_process_working_set();
    }
}

/// Drops the Slint `MiniPopup`, hides the native window (preventing winit ghost windows),
/// restores its Win32 WNDPROC, and stops its timers.
pub fn drop_mini_popup() {
    let old = ACTIVE_POPUP.with(|slot| slot.borrow_mut().take());
    if let Some(active) = old {
        unsubclass_mini_popup(active.hwnd);
        let _ = active.popup.hide();
        drop(active);
        trim_if_all_windows_closed();
    }
}

/// Drops the Slint `MainWindow` and its timers completely from memory (back to idle tray footprint).
pub fn drop_window() {
    let old = ACTIVE_WINDOW.with(|slot| slot.borrow_mut().take());
    if let Some(active) = old {
        let _ = active.window.hide();
        drop(active);
        trim_if_all_windows_closed();
    }
}

/// Toggles the frameless tray Mini-Popup (`290×210 px`). Cancelled silently if a
/// double-click bumped `POPUP_GENERATION` before this invocation ran on the UI thread.
pub fn toggle_mini_popup(controller: Arc<Controller>, updater: Arc<Updater>, expected_gen: u64) {
    if expected_gen != current_popup_generation() {
        return;
    }

    let is_open = ACTIVE_POPUP.with(|slot| slot.borrow().is_some());
    if is_open {
        record_popup_closed();
        drop_mini_popup();
        return;
    }

    let Ok(popup) = MiniPopup::new() else {
        controller.logger().error("Failed to instantiate MiniPopup");
        return;
    };

    {
        let ctrl = Arc::clone(&controller);
        popup.on_toggle_connect(move || {
            ctrl.toggle();
            sync_open_popup(&ctrl);
        });
    }
    {
        let ctrl = Arc::clone(&controller);
        popup.on_toggle_pause(move || {
            if ctrl.snapshot().status.is_paused() {
                ctrl.connect_async(false);
            } else {
                ctrl.pause_for(Duration::from_secs(15 * 60));
            }
            sync_open_popup(&ctrl);
        });
    }
    {
        let ctrl = Arc::clone(&controller);
        let upd = Arc::clone(&updater);
        popup.on_open_main_window(move || {
            drop_mini_popup();
            open_or_focus_window(Arc::clone(&ctrl), Arc::clone(&upd));
        });
    }
    {
        popup.on_request_close(|| {
            record_popup_closed();
            let _ = slint::invoke_from_event_loop(drop_mini_popup);
        });
    }

    popup.on_copy_error(|text| {
        let _ = copy_text_to_clipboard(text.as_str());
    });

    // Position before show so frame 0 opens at bottom-right above the taskbar (never top-left).
    popup
        .window()
        .set_size(slint::LogicalSize::new(POPUP_WIDTH, POPUP_HEIGHT));
    let (init_x, init_y, _, _) = compute_mini_popup_rect(POPUP_WIDTH, POPUP_HEIGHT);
    popup
        .window()
        .set_position(slint::PhysicalPosition::new(init_x, init_y));

    let _ = popup.show();

    let on_deactivate: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {
        let _ = slint::invoke_from_event_loop(drop_mini_popup);
    });
    let hwnd =
        configure_mini_popup_window(MINI_POPUP_TITLE, Arc::clone(&on_deactivate))
            .unwrap_or(0);

    let setup_timer = Timer::default();
    if hwnd == 0 {
        let retries = Rc::new(RefCell::new(0u8));
        let deact = Arc::clone(&on_deactivate);
        setup_timer.start(TimerMode::Repeated, Duration::from_millis(15), move || {
            let mut count = retries.borrow_mut();
            *count += 1;
            let found = configure_mini_popup_window(MINI_POPUP_TITLE, Arc::clone(&deact));
            let done = found.is_some() || *count >= 15;
            drop(count);
            if let Some(h) = found {
                ACTIVE_POPUP.with(|slot| {
                    if let Some(active) = slot.borrow_mut().as_mut() {
                        active.hwnd = h;
                    }
                });
            }
            if done {
                ACTIVE_POPUP.with(|slot| {
                    if let Some(active) = slot.borrow().as_ref() {
                        active._setup_timer.stop();
                    }
                });
            }
        });
    }

    let _ = controller.sample_telemetry_if_window_open();
    let timer = Timer::default();
    let t_ctrl = Arc::clone(&controller);
    timer.start(TimerMode::Repeated, Duration::from_millis(250), move || {
        let _ = t_ctrl.sample_telemetry_if_window_open();
        sync_open_popup(&t_ctrl);
    });

    ACTIVE_POPUP.with(|slot| {
        *slot.borrow_mut() = Some(ActivePopup {
            popup,
            hwnd,
            _telemetry_timer: timer,
            _setup_timer: setup_timer,
        });
    });

    sync_open_popup(&controller);
}

/// Creates a fresh `MainWindow` if dropped, or brings the existing window to the front.
pub fn open_or_focus_window(controller: Arc<Controller>, updater: Arc<Updater>) {
    drop_mini_popup();

    let already_open = ACTIVE_WINDOW.with(|slot| {
        if let Some(active) = slot.borrow().as_ref() {
            let _ = active.window.show();
            bring_window_to_front_by_title(MAIN_WINDOW_TITLE);
            true
        } else {
            false
        }
    });

    if already_open {
        sync_open_window(&controller, &updater);
        return;
    }

    let Ok(window) = MainWindow::new() else {
        controller
            .logger()
            .error("Failed to instantiate Slint MainWindow");
        return;
    };

    // Real drop on close (never merely hidden) so UI memory and timers are completely freed.
    let close_ctrl = Arc::clone(&controller);
    window.window().on_close_requested(move || {
        close_ctrl
            .logger()
            .info("Window closed -> dropping MainWindow to tray (~2-4 MB RAM).");
        let _ = slint::invoke_from_event_loop(drop_window);
        CloseRequestResponse::HideWindow
    });

    bind_callbacks(&window, &controller, &updater);

    let _ = controller.sample_telemetry_if_window_open();
    let timer = Timer::default();
    let t_ctrl = Arc::clone(&controller);
    let t_upd = Arc::clone(&updater);
    timer.start(TimerMode::Repeated, Duration::from_millis(250), move || {
        let _ = t_ctrl.sample_telemetry_if_window_open();
        sync_open_window(&t_ctrl, &t_upd);
    });

    let toast_timer = Timer::default();

    let _ = window.show();
    bring_window_to_front_by_title(MAIN_WINDOW_TITLE);
    Timer::single_shot(Duration::from_millis(30), || {
        bring_window_to_front_by_title(MAIN_WINDOW_TITLE);
    });

    ACTIVE_WINDOW.with(|slot| {
        *slot.borrow_mut() = Some(ActiveWindow {
            window,
            cache: UiSyncCache::default(),
            _telemetry_timer: timer,
            toast_timer,
        });
    });

    sync_open_window(&controller, &updater);
}

fn show_toast(msg: String) {
    ACTIVE_WINDOW.with(|slot| {
        if let Some(active) = slot.borrow().as_ref() {
            active.window.set_toast_text(SharedString::from(msg));
            active
                .toast_timer
                .start(TimerMode::SingleShot, Duration::from_millis(2200), || {
                    ACTIVE_WINDOW.with(|inner| {
                        if let Some(a) = inner.borrow().as_ref() {
                            a.window.set_toast_text(SharedString::from(""));
                        }
                    });
                });
        }
    });
}

fn bind_callbacks(window: &MainWindow, controller: &Arc<Controller>, updater: &Arc<Updater>) {
    // Connect / Disconnect
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_toggle_connect(move || {
            ctrl.toggle();
            sync_open_window(&ctrl, &upd);
        });
    }

    // YouTube Benchmark
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_run_youtube_test(move || {
            ctrl.run_youtube_test_async();
            sync_open_window(&ctrl, &upd);
        });
    }

    // Generic clipboard copy (PAC URL / SOCKS5)
    {
        let ctrl = Arc::clone(controller);
        window.on_copy_text(move |txt| {
            let s = strings_for(&ctrl.settings().language);
            if copy_text_to_clipboard(txt.as_str()).is_ok() {
                show_toast(s.copied.to_string());
            }
        });
    }

    // Routing mode
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_set_routing_mode(move |idx| {
            let mut st = ctrl.settings();
            st.routing_mode = if idx == 1 {
                RoutingMode::ManualFoxyProxy
            } else {
                RoutingMode::AutoSystemPac
            };
            let _ = ctrl.update_settings(st);
            sync_open_window(&ctrl, &upd);
        });
    }

    // Protocol mode
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_set_protocol_mode(move |idx| {
            let mut st = ctrl.settings();
            st.protocol_mode = match idx {
                1 => ProtocolMode::Http3,
                2 => ProtocolMode::Http2,
                _ => ProtocolMode::Auto,
            };
            let _ = ctrl.update_settings(st);
            sync_open_window(&ctrl, &upd);
        });
    }

    // Multiplex 1..4
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_set_multiplex(move |val| {
            let mut st = ctrl.settings();
            st.multiplex = val.clamp(1, 4) as u8;
            let _ = ctrl.update_settings(st);
            sync_open_window(&ctrl, &upd);
        });
    }

    // Toggles
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_set_start_with_windows(move |val| {
            let mut st = ctrl.settings();
            st.start_with_windows = val;
            let _ = ctrl.update_settings(st);
            sync_open_window(&ctrl, &upd);
        });
    }
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_set_auto_connect(move |val| {
            let mut st = ctrl.settings();
            st.auto_connect = val;
            let _ = ctrl.update_settings(st);
            sync_open_window(&ctrl, &upd);
        });
    }
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_set_start_minimized(move |val| {
            let mut st = ctrl.settings();
            st.start_minimized = val;
            let _ = ctrl.update_settings(st);
            sync_open_window(&ctrl, &upd);
        });
    }

    // Language switch (8 languages)
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_set_language(move |code| {
            let mut st = ctrl.settings();
            st.language = normalize_language_code(code.as_str()).to_string();
            let _ = ctrl.update_settings(st);
            sync_open_window(&ctrl, &upd);
        });
    }

    // Updater callbacks
    {
        let upd = Arc::clone(updater);
        let ctrl = Arc::clone(controller);
        window.on_check_updates(move || {
            upd.check_updates_async(true);
            sync_open_window(&ctrl, &upd);
        });
    }
    {
        let upd = Arc::clone(updater);
        let ctrl = Arc::clone(controller);
        window.on_start_app_update(move || {
            upd.download_app_update_async();
            sync_open_window(&ctrl, &upd);
        });
    }
    {
        let upd = Arc::clone(updater);
        let ctrl = Arc::clone(controller);
        window.on_install_app_update(move || {
            upd.install_app_update_and_quit(&ctrl, || {
                drop_window();
                let _ = slint::quit_event_loop();
            });
        });
    }
    {
        let upd = Arc::clone(updater);
        let ctrl = Arc::clone(controller);
        window.on_dismiss_update(move || {
            upd.dismiss();
            sync_open_window(&ctrl, &upd);
        });
    }

    // Advanced: custom domains
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_add_domain(move |raw| {
            if let Some(domain) = sanitize_domain(raw.as_str()) {
                let mut st = ctrl.settings();
                if !st.custom_domains.contains(&domain) {
                    st.custom_domains.push(domain.clone());
                    let _ = ctrl.update_settings(st);
                    show_toast(format!("+ {domain}"));
                }
                sync_open_window(&ctrl, &upd);
            }
        });
    }
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_remove_domain(move |idx| {
            let mut st = ctrl.settings();
            if idx >= 0 && (idx as usize) < st.custom_domains.len() {
                st.custom_domains.remove(idx as usize);
                let _ = ctrl.update_settings(st);
                sync_open_window(&ctrl, &upd);
            }
        });
    }

    // Advanced: IPv6
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_set_ipv6(move |val| {
            let mut st = ctrl.settings();
            st.ipv6_enabled = val;
            let _ = ctrl.update_settings(st);
            sync_open_window(&ctrl, &upd);
        });
    }

    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_set_congestion(move |index| {
            let mut st = ctrl.settings();
            st.congestion_control = fluxway_masque::Congestion::ALL[index.clamp(0, 2) as usize];
            if let Err(e) = ctrl.update_settings(st) {
                show_toast(e);
            }
            sync_open_window(&ctrl, &upd);
        });
    }
    // Advanced: custom WARP endpoint
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_set_custom_endpoint(move |ep| {
            let s = strings_for(&ctrl.settings().language);
            let mut st = ctrl.settings();
            st.custom_endpoint = ep.trim().to_string();
            if ctrl.update_settings(st).is_ok() {
                show_toast(s.saved.to_string());
            }
            sync_open_window(&ctrl, &upd);
        });
    }

    // Advanced: manual WARP identity regen
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_regen_warp_identity(move || {
            let c = Arc::clone(&ctrl);
            let u = Arc::clone(&upd);
            let _ = std::thread::Builder::new()
                .name("warp-regen".to_string())
                .spawn(move || {
                    let s = strings_for(&c.settings().language);
                    match c.regenerate_warp_identity_manual() {
                        Ok(()) => {
                            let msg = s.warp_regen_ok.to_string();
                            let _ = slint::invoke_from_event_loop(move || show_toast(msg));
                        }
                        Err(e) => {
                            let _ = slint::invoke_from_event_loop(move || show_toast(e));
                        }
                    }
                    let c2 = Arc::clone(&c);
                    let u2 = Arc::clone(&u);
                    let _ = slint::invoke_from_event_loop(move || sync_open_window(&c2, &u2));
                });
        });
    }

    // Persist Advanced warning acceptance so it is shown only once.
    {
        let ctrl = Arc::clone(controller);
        window.on_unlock_advanced(move || {
            let mut st = ctrl.settings();
            if !st.advanced_unlocked {
                st.advanced_unlocked = true;
                let _ = ctrl.update_settings(st);
            }
        });
    }

    {
        let logger = controller.logger().clone();
        window.on_open_logs(move || {
            if let Err(err) = logger.open_folder() {
                logger.error(&format!("Open log folder failed: {err}"));
                show_toast(err.to_string());
            }
        });
    }

    // Copy masked diagnostics
    {
        let ctrl = Arc::clone(controller);
        window.on_copy_diagnostics(move || {
            let s = strings_for(&ctrl.settings().language);
            if ctrl.copy_diagnostics().is_ok() {
                show_toast(s.diag_copied.to_string());
            }
        });
    }

    // Live Traffic Log callbacks
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_toggle_traffic_video_only(move |_video_only| {
            sync_open_window(&ctrl, &upd);
        });
    }
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_toggle_traffic_logging(move |enabled| {
            let c = Arc::clone(&ctrl);
            let u = Arc::clone(&upd);
            let _ = std::thread::Builder::new()
                .name("traffic-mode".to_string())
                .spawn(move || {
                    c.set_traffic_logging_enabled(enabled);
                    let _ = slint::invoke_from_event_loop(move || sync_open_window(&c, &u));
                });
        });
    }
    {
        let ctrl = Arc::clone(controller);
        let upd = Arc::clone(updater);
        window.on_clear_traffic_log(move || {
            ctrl.traffic_log().clear();
            sync_open_window(&ctrl, &upd);
        });
    }
    {
        let ctrl = Arc::clone(controller);
        window.on_copy_traffic_target(move |target| {
            let s = strings_for(&ctrl.settings().language);
            if copy_text_to_clipboard(target.as_str()).is_ok() {
                show_toast(format!("{}: {}", s.copied, target));
            }
        });
    }
    {
        let ctrl = Arc::clone(controller);
        window.on_copy_all_traffic(move || {
            let video_only = ACTIVE_WINDOW.with(|slot| {
                slot.borrow()
                    .as_ref()
                    .map(|a| a.window.get_traffic_video_only())
                    .unwrap_or(false)
            });
            let entries = ctrl.traffic_log().snapshot(video_only);
            if entries.is_empty() {
                return;
            }
            let text = format_entries_text(&entries, video_only);
            let s = strings_for(&ctrl.settings().language);
            if copy_text_to_clipboard(&text).is_ok() {
                show_toast(format!("{} ({})", s.copied, entries.len()));
            }
        });
    }
    {
        let ctrl = Arc::clone(controller);
        window.on_export_traffic_txt(move || {
            let video_only = ACTIVE_WINDOW.with(|slot| {
                slot.borrow()
                    .as_ref()
                    .map(|a| a.window.get_traffic_video_only())
                    .unwrap_or(false)
            });
            let entries = ctrl.traffic_log().snapshot(video_only);
            if entries.is_empty() {
                return;
            }
            let content = format_entries_text(&entries, video_only);
            let default_name = format!("fluxway-traffic-{}.txt", local_filename_stamp());
            let lang = ctrl.settings().language;
            let _ = std::thread::Builder::new()
                .name("traffic-export".to_string())
                .spawn(move || {
                    if let Some(path) = save_txt_dialog(&default_name) {
                        let s = strings_for(&lang);
                        let msg = match std::fs::write(&path, content) {
                            Ok(()) => {
                                let name = path
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| default_name.clone());
                                format!("{}: {name}", s.traffic_exported)
                            }
                            Err(e) => format!("Export error: {e}"),
                        };
                        let _ = slint::invoke_from_event_loop(move || show_toast(msg));
                    }
                });
        });
    }
}

/// Refreshes all visible Slint properties if and only if `MainWindow` is currently open.
/// Also refreshes `MiniPopup` if it is currently open. If both are dropped, zero-cost no-op.
pub fn sync_open_window(controller: &Arc<Controller>, updater: &Arc<Updater>) {
    sync_open_popup(controller);
    ACTIVE_WINDOW.with(|slot| {
        let mut borrow = slot.borrow_mut();
        let Some(active) = borrow.as_mut() else {
            return;
        };
        let w = &active.window;
        let cache = &mut active.cache;
        let settings = controller.settings();
        let snap = controller.snapshot();
        let upd = updater.snapshot();
        let s = strings_for(&settings.language);

        // Localized labels (only push when language changes)
        if cache.lang != settings.language {
            cache.lang = settings.language.clone();
            w.set_t_update_yes(s.update_yes.into());
            w.set_t_update_later(s.update_later.into());
            w.set_t_update_install(s.update_install.into());
            w.set_t_tab_main(s.tab_main.into());
            w.set_t_tab_traffic(s.tab_traffic.into());
            w.set_t_tab_settings(s.tab_settings.into());
            w.set_t_tab_advanced(s.tab_advanced.into());
            w.set_t_traffic_video_only(s.traffic_video_only.into());
            w.set_t_traffic_logging(s.traffic_logging.into());
            w.set_t_traffic_clear(s.traffic_clear.into());
            w.set_t_traffic_paused_hint(s.traffic_paused_hint.into());
            w.set_t_traffic_list_head(s.traffic_list_head.into());
            w.set_t_traffic_tunnel(s.traffic_badge_tunnel.into());
            w.set_t_traffic_error(s.traffic_badge_error.into());
            w.set_t_traffic_copy_hint(s.traffic_copy_hint.into());
            w.set_t_traffic_copy_all(s.traffic_copy_all.into());
            w.set_t_traffic_export_txt(s.traffic_export_txt.into());
            w.set_t_conflict_warning(s.proxy_conflict_warning.into());
            w.set_t_copy(s.copy.into());
            w.set_t_bench_title(s.bench_title.into());
            w.set_t_bench_btn(s.bench_run.into());
            w.set_t_bench_direct(s.bench_direct.into());
            w.set_t_bench_tunnel(s.bench_tunnel.into());
            w.set_t_routing_mode(s.routing_mode.into());
            w.set_t_routing_auto(s.routing_auto.into());
            w.set_t_routing_manual(s.routing_manual.into());
            w.set_t_protocol(s.protocol.into());
            w.set_t_congestion(s.congestion.into());
            w.set_t_multiplex(s.multiplex.into());
            w.set_t_multiplex_hint(s.multiplex_hint.into());
            w.set_t_win_start(s.start_with_windows.into());
            w.set_t_auto_connect(s.auto_connect.into());
            w.set_t_start_minimized(s.start_minimized.into());
            w.set_t_language(s.language.into());
            w.set_t_check_updates(s.check_updates.into());
            w.set_t_adv_gate_title(s.adv_gate_title.into());
            w.set_t_adv_gate_desc(s.adv_gate_desc.into());
            w.set_t_adv_gate_open(s.adv_gate_open.into());
            w.set_t_custom_domains(s.custom_domains.into());
            w.set_t_add(s.add.into());
            w.set_t_domain_placeholder(s.domain_placeholder.into());
            w.set_t_ipv6_hint(s.ipv6_hint.into());
            w.set_t_custom_endpoint(s.custom_endpoint.into());
            w.set_t_endpoint_placeholder(s.endpoint_placeholder.into());
            w.set_t_save(s.save.into());
            w.set_t_warp_identity(s.warp_identity.into());
            w.set_t_warp_cooldown(s.warp_cooldown_hint.into());
            w.set_t_new_warp_id(s.new_warp_id.into());
            w.set_t_mini_log(s.mini_log.into());
            w.set_t_open_logs(s.open_logs.into());
            w.set_t_copy_error(s.copy_error.into());
            w.set_t_copy_diag(s.copy_diag.into());
            w.set_t_diag_mask(s.diag_mask_hint.into());
        }
        w.set_t_check_btn(if matches!(upd.stage, UpdateStage::Checking) {
            s.checking_btn.into()
        } else {
            s.check_btn.into()
        });

        // Versions & Update Banner
        if !cache.app_version_set {
            w.set_app_version(format!("v{}", env!("CARGO_PKG_VERSION")).into());
            cache.app_version_set = true;
        }
        w.set_masque_version(snap.masque_version.clone().into());
        w.set_update_checking(matches!(upd.stage, UpdateStage::Checking));

        match &upd.stage {
            UpdateStage::Available { version, .. } => {
                w.set_update_stage(1);
                w.set_update_message(s.update_available_fmt.replace("{ver}", version).into());
                w.set_update_progress(0.0);
                w.set_update_status_note("".into());
            }
            UpdateStage::Downloading { version, progress } => {
                w.set_update_stage(2);
                let pct = (*progress * 100.0).round() as u32;
                w.set_update_message(
                    s.update_downloading
                        .replace("{ver}", version)
                        .replace("{pct}", &pct.to_string())
                        .into(),
                );
                w.set_update_progress(*progress);
            }
            UpdateStage::ReadyToInstall { version, .. } => {
                w.set_update_stage(3);
                w.set_update_message(s.update_ready.replace("{ver}", version).into());
                w.set_update_progress(1.0);
            }
            UpdateStage::UpToDate => {
                w.set_update_stage(0);
                w.set_update_status_note(s.up_to_date.into());
            }
            UpdateStage::Error(e) => {
                w.set_update_stage(0);
                w.set_update_status_note(e.clone().into());
            }
            UpdateStage::Idle | UpdateStage::Checking => {
                w.set_update_stage(0);
                w.set_update_status_note("".into());
            }
        }

        // Tunnel Status
        let (kind, title, subtitle, btn_lbl, proto_lbl, proto_kind) = match &snap.status {
            TunnelStatus::Disconnected => (
                0,
                s.status_disconnected.to_string(),
                s.sub_disconnected.to_string(),
                s.btn_connect,
                "--",
                0,
            ),
            TunnelStatus::WaitingForNetwork => (
                2,
                s.status_waiting_network.to_string(),
                s.sub_waiting_network.to_string(),
                s.btn_disconnect,
                "--",
                0,
            ),
            TunnelStatus::RegisteringWarp => (
                2,
                s.status_registering.to_string(),
                s.sub_registering.to_string(),
                s.btn_disconnect,
                "--",
                0,
            ),
            TunnelStatus::Connecting => (
                2,
                s.status_connecting.to_string(),
                s.sub_connecting.to_string(),
                s.btn_disconnect,
                "--",
                0,
            ),
            TunnelStatus::Connected { protocol, fallback } => {
                if *fallback {
                    (
                        2,
                        s.status_h2_fallback.to_string(),
                        s.sub_h2_fallback.to_string(),
                        s.btn_disconnect,
                        "H2",
                        2,
                    )
                } else {
                    let (pl, pk) = match protocol {
                        ActiveProtocol::Http3 => ("H3", 1),
                        ActiveProtocol::Http2 => ("H2", 2),
                    };
                    (
                        1,
                        s.status_connected.to_string(),
                        s.sub_connected.to_string(),
                        s.btn_disconnect,
                        pl,
                        pk,
                    )
                }
            }
            TunnelStatus::Reconnecting { attempt } => (
                2,
                format!("{} (#{attempt})", s.status_reconnecting),
                s.sub_reconnecting.to_string(),
                s.btn_disconnect,
                "--",
                0,
            ),
            TunnelStatus::Paused { resume_at_epoch } => {
                let remain = resume_at_epoch.saturating_sub(unix_now_secs());
                let mins = remain / 60;
                let secs = remain % 60;
                (
                    0,
                    format!("{} ({mins:02}:{secs:02})", s.status_paused),
                    s.sub_paused.to_string(),
                    s.btn_resume,
                    "--",
                    0,
                )
            }
            TunnelStatus::Error(err) => (
                3,
                s.status_error.to_string(),
                err.clone(),
                s.btn_connect,
                "--",
                0,
            ),
        };

        w.set_status_kind(kind);
        w.set_is_connected(snap.status.is_connected());
        w.set_is_paused(snap.status.is_paused());
        w.set_status_title(title.into());
        w.set_status_subtitle(subtitle.into());
        w.set_connect_btn_label(btn_lbl.into());
        w.set_proto_label(proto_lbl.into());
        w.set_proto_kind(proto_kind);

        let is_manual = settings.routing_mode == RoutingMode::ManualFoxyProxy;
        w.set_is_manual_routing(is_manual);
        w.set_routing_badge(if is_manual {
            s.badge_manual.into()
        } else {
            s.badge_system_pac.into()
        });
        w.set_manual_proxy_conflict(snap.manual_proxy_conflict);
        w.set_pac_url(snap.pac_url.into());
        w.set_socks_addr(format!("127.0.0.1:{}", snap.socks_port).into());

        // Telemetry (dynamic KB/s under 1 MB/s, MB/s at or above 1 MB/s; dirty-checked)
        let lat_str = match snap.telemetry.latency_ms {
            Some(ms) => format!("{ms} ms"),
            None => "-- ms".to_string(),
        };
        if cache.last_lat_text != lat_str {
            w.set_latency_text(lat_str.as_str().into());
            cache.last_lat_text = lat_str;
        }
        let down_str = format_rate(snap.telemetry.down_bytes_per_sec);
        let up_str = format_rate(snap.telemetry.up_bytes_per_sec);
        let speed_str = format!("↓ {down_str} ↑ {up_str}");
        if cache.last_speed_text != speed_str {
            w.set_speed_text(speed_str.as_str().into());
            cache.last_speed_text = speed_str;
        }

        // YouTube Test
        let test_running = controller.is_test_running();
        w.set_bench_running(test_running);
        if test_running {
            w.set_bench_verdict(s.bench_running.into());
            w.set_bench_verdict_kind(0);
        } else if let Some(res) = &snap.last_test {
            w.set_bench_direct_speed(format!("{:.1} Mbps", res.direct_mbps).into());
            w.set_bench_direct_lat(format!("{} ms", res.direct_latency_ms).into());
            if let Some(tm) = res.tunnel_mbps {
                w.set_bench_tunnel_speed(format!("{tm:.1} Mbps").into());
            } else {
                w.set_bench_tunnel_speed("-- Mbps".into());
            }
            if let Some(tl) = res.tunnel_latency_ms {
                w.set_bench_tunnel_lat(format!("{tl} ms").into());
            } else {
                w.set_bench_tunnel_lat("-- ms".into());
            }
            match res.verdict {
                TestVerdict::TunnelFaster => {
                    w.set_bench_verdict(s.verdict_tunnel_faster.into());
                    w.set_bench_verdict_kind(1);
                }
                TestVerdict::DirectClean => {
                    w.set_bench_verdict(s.verdict_direct_clean.into());
                    w.set_bench_verdict_kind(0);
                }
                TestVerdict::TunnelNotConnected => {
                    w.set_bench_verdict(s.verdict_not_connected.into());
                    w.set_bench_verdict_kind(0);
                }
                TestVerdict::Failed => {
                    w.set_bench_verdict(s.verdict_failed.into());
                    w.set_bench_verdict_kind(0);
                }
            }
        } else {
            w.set_bench_verdict(s.bench_hint.into());
            w.set_bench_verdict_kind(0);
        }

        // Settings
        w.set_routing_mode(if is_manual { 1 } else { 0 });
        w.set_protocol_mode(match settings.protocol_mode {
            ProtocolMode::Auto => 0,
            ProtocolMode::Http3 => 1,
            ProtocolMode::Http2 => 2,
        });
        w.set_congestion(settings.congestion_control as i32);
        w.set_multiplex(settings.multiplex as i32);
        w.set_start_with_windows(settings.start_with_windows);
        w.set_auto_connect(settings.auto_connect);
        w.set_start_minimized(settings.start_minimized);
        w.set_active_lang(settings.language.clone().into());

        // Advanced (dirty-checked models & log text)
        w.set_advanced_unlocked(settings.advanced_unlocked);
        if !cache.domains_initialized || cache.custom_domains != settings.custom_domains {
            let domain_vec: Vec<SharedString> = settings
                .custom_domains
                .iter()
                .map(|d| SharedString::from(d.as_str()))
                .collect();
            w.set_custom_domains(ModelRc::from(Rc::new(VecModel::from(domain_vec))));
            cache.custom_domains = settings.custom_domains.clone();
            cache.domains_initialized = true;
        }
        w.set_ipv6_enabled(settings.ipv6_enabled);
        if !cache.endpoint_initialized || cache.custom_endpoint != settings.custom_endpoint {
            w.set_custom_endpoint(settings.custom_endpoint.clone().into());
            cache.custom_endpoint = settings.custom_endpoint.clone();
            cache.endpoint_initialized = true;
        }
        let log_ver = controller.logger().version();
        if !cache.log_initialized || cache.log_ver != log_ver {
            w.set_mini_log_text(controller.logger().last_lines(40).join("\n").into());
            cache.log_ver = log_ver;
            cache.log_initialized = true;
        }

        // Live Traffic Log (dirty-checked VecModel rebuild)
        let video_only = w.get_traffic_video_only();
        let traffic_enabled = controller.traffic_log().is_enabled();
        w.set_traffic_logging_enabled(traffic_enabled);
        w.set_t_traffic_empty(if video_only {
            s.traffic_empty_video.into()
        } else {
            s.traffic_empty.into()
        });
        let traffic_ver = controller.traffic_log().version();
        if !cache.traffic_initialized
            || cache.traffic_ver != traffic_ver
            || cache.traffic_video_only != video_only
        {
            let entries = controller.traffic_log().snapshot(video_only);
            w.set_traffic_count_text(format!("{} / {}", entries.len(), MAX_TRAFFIC_ENTRIES).into());
            let rows: Vec<TrafficRow> = entries
                .into_iter()
                .map(|e| TrafficRow {
                    timestamp: e.timestamp.into(),
                    target: e.target.into(),
                    is_error: e.status == TrafficStatus::Error,
                    is_video: e.is_video,
                })
                .collect();
            w.set_traffic_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
            cache.traffic_ver = traffic_ver;
            cache.traffic_video_only = video_only;
            cache.traffic_initialized = true;
        }
    });
}

fn format_rate(bytes_per_sec: f64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes_per_sec >= MIB {
        format!("{:.1} MB/s", bytes_per_sec / MIB)
    } else {
        let kb = (bytes_per_sec / 1024.0).max(0.0);
        format!("{kb:.0} KB/s")
    }
}

/// Hydrates the tray `MiniPopup` when open; no-op when dropped.
pub fn sync_open_popup(controller: &Arc<Controller>) {
    ACTIVE_POPUP.with(|slot| {
        let borrow = slot.borrow();
        let Some(active) = borrow.as_ref() else {
            return;
        };
        let p = &active.popup;
        let settings = controller.settings();
        let snap = controller.snapshot();
        let s = strings_for(&settings.language);

        let (kind, title, pill_text, pill_kind, btn_lbl) = match &snap.status {
            TunnelStatus::Disconnected => (
                0,
                s.status_disconnected.to_string(),
                "--".to_string(),
                0,
                s.btn_connect,
            ),
            TunnelStatus::WaitingForNetwork => (
                2,
                s.status_waiting_network.to_string(),
                "...".to_string(),
                2,
                s.btn_disconnect,
            ),
            TunnelStatus::RegisteringWarp => (
                2,
                s.status_registering.to_string(),
                "WARP".to_string(),
                2,
                s.btn_disconnect,
            ),
            TunnelStatus::Connecting => (
                2,
                s.status_connecting.to_string(),
                "-- ms".to_string(),
                2,
                s.btn_disconnect,
            ),
            TunnelStatus::Connected { protocol, fallback } => {
                let (proto_tag, pk) = if *fallback {
                    ("H2", 2)
                } else {
                    match protocol {
                        ActiveProtocol::Http3 => ("H3", 1),
                        ActiveProtocol::Http2 => ("H2", 2),
                    }
                };
                let pill = match snap.telemetry.latency_ms {
                    Some(ms) => format!("{proto_tag} • {ms} ms"),
                    None => format!("{proto_tag} • -- ms"),
                };
                let st_title = if *fallback {
                    s.status_h2_fallback.to_string()
                } else {
                    s.status_connected.to_string()
                };
                (pk, st_title, pill, pk, s.btn_disconnect)
            }
            TunnelStatus::Reconnecting { attempt } => (
                2,
                format!("{} (#{attempt})", s.status_reconnecting),
                "...".to_string(),
                2,
                s.btn_disconnect,
            ),
            TunnelStatus::Paused { resume_at_epoch } => {
                let remain = resume_at_epoch.saturating_sub(unix_now_secs());
                let mins = remain / 60;
                let secs = remain % 60;
                (
                    2,
                    s.status_paused.to_string(),
                    format!("{mins:02}:{secs:02}"),
                    2,
                    s.btn_resume,
                )
            }
            TunnelStatus::Error(_) => (
                3,
                s.status_error.to_string(),
                "ERR".to_string(),
                0,
                s.btn_connect,
            ),
        };

        p.set_error_text(match &snap.status {
            TunnelStatus::Error(error) => error.as_str().into(),
            _ => SharedString::default(),
        });
        p.set_copy_error_label(s.copy_error.into());
        p.set_status_kind(kind);
        p.set_is_connected(snap.status.is_connected());
        p.set_is_paused(snap.status.is_paused());
        p.set_status_title(title.into());
        p.set_proto_pill_text(pill_text.into());
        p.set_proto_pill_kind(pill_kind);
        p.set_down_text(format!("↓ {}", format_rate(snap.telemetry.down_bytes_per_sec)).into());
        p.set_up_text(format!("↑ {}", format_rate(snap.telemetry.up_bytes_per_sec)).into());
        p.set_connect_btn_label(btn_lbl.into());
        p.set_pause_btn_label(if snap.status.is_paused() {
            s.btn_resume.into()
        } else {
            s.mini_pause_15m.into()
        });
        p.set_open_main_label(s.mini_open_main.into());
    });
}
