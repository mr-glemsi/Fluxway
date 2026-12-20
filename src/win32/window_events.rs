use std::ptr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, PostMessageW, PostQuitMessage,
    RegisterClassW, RegisterWindowMessageW, TranslateMessage, CW_USEDEFAULT, MSG,
    PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, WM_DESTROY, WM_ENDSESSION, WM_LBUTTONDBLCLK,
    WM_LBUTTONUP, WM_MBUTTONUP, WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_RBUTTONUP, WNDCLASSW,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP,
};

use crate::core::controller::Controller;
use crate::core::state::TrayIconColor;
use crate::win32::popup::{
    enable_dark_context_menu, next_popup_generation, was_closed_recently,
};
use crate::win32::single_instance::{show_window_message_id, HIDDEN_WINDOW_CLASS};
use crate::win32::tray::{
    show_tray_menu, TrayIcon, MENU_EXIT, MENU_OPEN, MENU_PAUSE_15M, MENU_PAUSE_1H, MENU_TOGGLE,
    WM_TRAY_CALLBACK,
};
use crate::win32::util::to_wide;

const WM_TRAY_UPDATE: u32 = 0x8002; // WM_APP + 2
const WM_REQUEST_QUIT: u32 = 0x8003; // WM_APP + 3

#[derive(Clone, Copy)]
pub struct TrayHandle {
    hwnd: isize,
}

impl TrayHandle {
    pub fn request_update(&self) {
        if self.hwnd != 0 {
            unsafe { PostMessageW(self.hwnd as HWND, WM_TRAY_UPDATE, 0, 0) };
        }
    }

    pub fn request_quit(&self) {
        if self.hwnd != 0 {
            unsafe { PostMessageW(self.hwnd as HWND, WM_REQUEST_QUIT, 0, 0) };
        }
    }
}

#[derive(Default)]
struct ClickTracker {
    last_left_up_at: Option<Instant>,
    last_dblclk_at: Option<Instant>,
}

struct WindowState {
    controller: Arc<Controller>,
    tray: std::sync::Mutex<Option<TrayIcon>>,
    clicks: std::sync::Mutex<ClickTracker>,
    on_tray_left_click: Arc<dyn Fn() + Send + Sync>,
    on_open_window: Arc<dyn Fn() + Send + Sync>,
    on_exit: Arc<dyn Fn() + Send + Sync>,
    msg_show_existing: u32,
    msg_taskbar_created: u32,
}

static WINDOW_STATE: OnceLock<WindowState> = OnceLock::new();

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if let Some(state) = WINDOW_STATE.get() {
        if msg == state.msg_show_existing && state.msg_show_existing != 0 {
            (state.on_open_window)();
            return 0;
        }
        if msg == state.msg_taskbar_created && state.msg_taskbar_created != 0 {
            if let Ok(mut tray_opt) = state.tray.try_lock() {
                if let Some(tray) = tray_opt.as_mut() {
                    tray.add();
                }
            }
            return 0;
        }

        match msg {
            WM_POWERBROADCAST => {
                if wparam as u32 == PBT_APMRESUMEAUTOMATIC || wparam as u32 == PBT_APMRESUMESUSPEND
                {
                    state.controller.on_system_wake();
                }
                return 1;
            }
            WM_QUERYENDSESSION => {
                // Layer 3 shutdown fuse: clean PAC synchronously before Windows logs off/shuts down.
                state.controller.emergency_shutdown_pac();
                return 1;
            }
            WM_ENDSESSION => {
                if wparam != 0 {
                    state.controller.shutdown();
                }
                return 0;
            }
            WM_TRAY_UPDATE => {
                let snap = state.controller.snapshot();
                let color: TrayIconColor = snap.status.tray_color();
                let summary = snap.status.short_summary(snap.telemetry.latency_ms);
                if let Ok(mut tray_opt) = state.tray.try_lock() {
                    if let Some(tray) = tray_opt.as_mut() {
                        tray.update(color, &summary);
                    }
                }
                return 0;
            }
            WM_TRAY_CALLBACK => {
                let event = (lparam & 0xFFFF) as u32;
                match event {
                    WM_LBUTTONUP => {
                        let now = Instant::now();
                        enum Action {
                            Ignore,
                            OpenMain,
                            ToggleMini,
                        }
                        let action = if let Ok(mut ct) = state.clicks.lock() {
                            if ct
                                .last_dblclk_at
                                .is_some_and(|t| now.duration_since(t) < Duration::from_millis(400))
                            {
                                // Ignore trailing WM_LBUTTONUP emitted right after WM_LBUTTONDBLCLK.
                                Action::Ignore
                            } else if ct
                                .last_left_up_at
                                .is_some_and(|t| now.duration_since(t) < Duration::from_millis(380))
                            {
                                // Rapid 2nd click transitions to MainWindow whether Mini-Popup was open or closed.
                                ct.last_dblclk_at = Some(now);
                                ct.last_left_up_at = None;
                                Action::OpenMain
                            } else {
                                ct.last_left_up_at = Some(now);
                                // Debounce prevents WA_INACTIVE + tray left-click race from reopening popup immediately.
                                if was_closed_recently(300) {
                                    Action::Ignore
                                } else {
                                    Action::ToggleMini
                                }
                            }
                        } else {
                            Action::Ignore
                        };

                        match action {
                            Action::Ignore => {}
                            Action::OpenMain => {
                                next_popup_generation();
                                (state.on_open_window)();
                            }
                            Action::ToggleMini => {
                                (state.on_tray_left_click)();
                            }
                        }
                    }
                    WM_LBUTTONDBLCLK => {
                        let now = Instant::now();
                        if let Ok(mut ct) = state.clicks.lock() {
                            ct.last_dblclk_at = Some(now);
                            ct.last_left_up_at = None;
                        }
                        // Cancel any pending single-click popup trigger and open/focus MainWindow.
                        next_popup_generation();
                        (state.on_open_window)();
                    }
                    WM_MBUTTONUP => {
                        // Quick Connect/Disconnect without opening the window.
                        state.controller.toggle();
                    }
                    WM_RBUTTONUP => {
                        let snap = state.controller.snapshot();
                        let settings = state.controller.settings();
                        let summary = snap.status.short_summary(snap.telemetry.latency_ms);
                        let cmd = show_tray_menu(
                            hwnd,
                            snap.status.is_connected(),
                            snap.status.is_paused(),
                            &summary,
                            &settings.language,
                        );
                        match cmd {
                            MENU_TOGGLE => state.controller.toggle(),
                            MENU_PAUSE_15M => {
                                state.controller.pause_for(Duration::from_secs(15 * 60))
                            }
                            MENU_PAUSE_1H => {
                                state.controller.pause_for(Duration::from_secs(60 * 60))
                            }
                            MENU_OPEN => (state.on_open_window)(),
                            MENU_EXIT => {
                                state.controller.shutdown();
                                (state.on_exit)();
                                PostQuitMessage(0);
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
                return 0;
            }
            WM_REQUEST_QUIT => {
                state.controller.shutdown();
                PostQuitMessage(0);
                return 0;
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                return 0;
            }
            _ => {}
        }
    }

    DefWindowProcW(hwnd, msg, wparam, lparam)
}

/// Starts the hidden Win32 message window + System Tray icon and blocks on the Win32 message pump.
pub fn run_tray_message_loop(
    controller: Arc<Controller>,
    on_tray_left_click: Arc<dyn Fn() + Send + Sync>,
    on_open_window: Arc<dyn Fn() + Send + Sync>,
    on_exit: Arc<dyn Fn() + Send + Sync>,
    on_ready: impl FnOnce(TrayHandle),
) -> Result<(), String> {
    enable_dark_context_menu();

    let class_name = to_wide(HIDDEN_WINDOW_CLASS);
    // Distinct title prevents `FindWindowW("Fluxway")` from matching and restoring this hidden tray host.
    let title = to_wide("FluxwayTrayMessageHost");
    let msg_show_existing = show_window_message_id();
    let taskbar_name = to_wide("TaskbarCreated");
    let msg_taskbar_created = unsafe { RegisterWindowMessageW(taskbar_name.as_ptr()) };

    let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: ptr::null_mut(),
        hCursor: ptr::null_mut(),
        hbrBackground: ptr::null_mut(),
        lpszMenuName: ptr::null(),
        lpszClassName: class_name.as_ptr(),
    };

    unsafe { RegisterClassW(&wc) };

    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_POPUP,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        )
    };
    if hwnd.is_null() {
        return Err("CreateWindowExW for hidden message window failed".to_string());
    }

    let snap = controller.snapshot();
    let tray = TrayIcon::new(
        hwnd,
        snap.status.tray_color(),
        &format!("Fluxway — {}", snap.status.short_summary(snap.telemetry.latency_ms)),
    );

    let _ = WINDOW_STATE.set(WindowState {
        controller: Arc::clone(&controller),
        tray: std::sync::Mutex::new(Some(tray)),
        clicks: std::sync::Mutex::new(ClickTracker::default()),
        on_tray_left_click,
        on_open_window,
        on_exit,
        msg_show_existing,
        msg_taskbar_created,
    });

    let handle = TrayHandle {
        hwnd: hwnd as isize,
    };
    controller.add_state_listener(Arc::new(move |_color, _summary| {
        handle.request_update();
    }));
    on_ready(handle);

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    unsafe {
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    // Explicitly drop tray icon to remove from notification area immediately on exit.
    if let Some(state) = WINDOW_STATE.get() {
        if let Ok(mut tray_opt) = state.tray.try_lock() {
            tray_opt.take();
        }
    }

    Ok(())
}
