use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, FindWindowW, GetCursorPos, GetWindowLongPtrW, GetWindowThreadProcessId,
    SetForegroundWindow, SetWindowLongPtrW, SetWindowPos, ShowWindow, SystemParametersInfoW,
    GWLP_WNDPROC, GWL_EXSTYLE, HWND_TOPMOST, SPI_GETWORKAREA, SWP_FRAMECHANGED, SWP_SHOWWINDOW,
    SW_RESTORE, WA_INACTIVE, WM_ACTIVATE, WM_KEYDOWN, WM_NCDESTROY, WNDPROC, WS_EX_APPWINDOW,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
};

use crate::win32::util::to_wide;

pub const POPUP_WIDTH: f32 = 290.0;
pub const POPUP_HEIGHT: f32 = 210.0;

use windows_sys::Win32::UI::{
    HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow},
    Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass},
    WindowsAndMessaging::{
        IsIconic, GWL_STYLE, MINMAXINFO, SC_MAXIMIZE, SC_SIZE, STYLESTRUCT, SWP_NOACTIVATE,
        SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, WINDOWPOS, WM_GETMINMAXINFO, WM_STYLECHANGING,
        WM_SYSCOMMAND, WM_WINDOWPOSCHANGED, WM_WINDOWPOSCHANGING, WS_MAXIMIZEBOX, WS_THICKFRAME,
    },
};

const RESIZE_STYLES: u32 = WS_THICKFRAME | WS_MAXIMIZEBOX;

const VK_ESCAPE: u32 = 0x1B;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWCP_ROUND: u32 = 2;

static LAST_CLOSED_AT: Mutex<Option<Instant>> = Mutex::new(None);
static POPUP_GENERATION: AtomicU64 = AtomicU64::new(0);

struct SubclassState {
    hwnd: isize,
    orig_proc: WNDPROC,
    on_deactivate: Arc<dyn Fn() + Send + Sync>,
}

static SUBCLASS_STATE: Mutex<Option<SubclassState>> = Mutex::new(None);

/// Enables Windows 11 native dark mode for Win32 popup context menus using
/// undocumented `uxtheme.dll` ordinals 135 (`SetPreferredAppMode(AllowDark)`)
/// and 136 (`FlushMenuThemes`). Silently no-ops on unsupported Windows builds.
pub fn enable_dark_context_menu() {
    let lib_name = to_wide("uxtheme.dll");
    // Safety: dynamic lookup of standard Windows theme library; checked for null.
    unsafe {
        let hmod = LoadLibraryW(lib_name.as_ptr());
        if hmod.is_null() {
            return;
        }
        let p_set_mode = GetProcAddress(hmod, 135usize as *const u8);
        if let Some(func) = p_set_mode {
            // AllowDark = 1
            let set_preferred_app_mode: unsafe extern "system" fn(i32) -> i32 =
                std::mem::transmute(func);
            let _ = set_preferred_app_mode(1);
        }
        let p_flush = GetProcAddress(hmod, 136usize as *const u8);
        if let Some(func) = p_flush {
            let flush_menu_themes: unsafe extern "system" fn() = std::mem::transmute(func);
            flush_menu_themes();
        }
    }
}

pub fn record_popup_closed() {
    if let Ok(mut g) = LAST_CLOSED_AT.lock() {
        *g = Some(Instant::now());
    }
}

/// Returns true if the Mini-Popup closed within `window_ms` milliseconds.
/// Prevents the `WA_INACTIVE` + tray `WM_LBUTTONUP` race from immediately reopening it.
pub fn was_closed_recently(window_ms: u64) -> bool {
    LAST_CLOSED_AT
        .lock()
        .ok()
        .and_then(|g| *g)
        .map(|t| t.elapsed().as_millis() < window_ms as u128)
        .unwrap_or(false)
}

pub fn next_popup_generation() -> u64 {
    POPUP_GENERATION.fetch_add(1, Ordering::AcqRel) + 1
}

pub fn current_popup_generation() -> u64 {
    POPUP_GENERATION.load(Ordering::Acquire)
}

fn find_owned_window_by_title(title: &str) -> Option<HWND> {
    let title_w = to_wide(title);
    // Safety: null-terminated UTF-16 window title lookup.
    let hwnd = unsafe { FindWindowW(ptr::null(), title_w.as_ptr()) };
    if hwnd.is_null() {
        return None;
    }
    let mut pid: u32 = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid != std::process::id() {
        return None;
    }
    Some(hwnd)
}

fn get_dpi_scale(hwnd: Option<HWND>) -> f32 {
    let user32_w = to_wide("user32.dll");
    unsafe {
        let hmod = LoadLibraryW(user32_w.as_ptr());
        if hmod.is_null() {
            return 1.0;
        }
        if let Some(h) = hwnd {
            let proc = GetProcAddress(hmod, c"GetDpiForWindow".as_ptr().cast());
            if let Some(func) = proc {
                let get_dpi: unsafe extern "system" fn(HWND) -> u32 = std::mem::transmute(func);
                let dpi = get_dpi(h);
                if dpi > 0 {
                    return dpi as f32 / 96.0;
                }
            }
        }
        let proc = GetProcAddress(hmod, c"GetDpiForSystem".as_ptr().cast());
        if let Some(func) = proc {
            let get_dpi: unsafe extern "system" fn() -> u32 = std::mem::transmute(func);
            let dpi = get_dpi();
            if dpi > 0 {
                return dpi as f32 / 96.0;
            }
        }
    }
    1.0
}

fn work_area_for_cursor() -> Option<RECT> {
    unsafe {
        let mut pt: POINT = std::mem::zeroed();
        if GetCursorPos(&mut pt) != 0 {
            let hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
            if !hmon.is_null() {
                let mut mi: MONITORINFO = std::mem::zeroed();
                mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
                if GetMonitorInfoW(hmon, &mut mi) != 0 {
                    return Some(mi.rcWork);
                }
            }
        }
        let mut work: RECT = std::mem::zeroed();
        if SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut work as *mut RECT).cast(), 0) != 0 {
            return Some(work);
        }
    }
    None
}

/// Computes `(x, y, phys_w, phys_h)` at the bottom-right corner above the taskbar
/// on the monitor under the cursor, scaled for DPI.
pub fn compute_mini_popup_rect(logical_w: f32, logical_h: f32) -> (i32, i32, i32, i32) {
    compute_mini_popup_rect_for_hwnd(None, logical_w, logical_h)
}

fn compute_mini_popup_rect_for_hwnd(
    hwnd: Option<HWND>,
    logical_w: f32,
    logical_h: f32,
) -> (i32, i32, i32, i32) {
    let scale = get_dpi_scale(hwnd);
    let phys_w = (logical_w * scale).round() as i32;
    let phys_h = (logical_h * scale).round() as i32;
    let gap = (10.0 * scale).round() as i32;

    if let Some(work) = work_area_for_cursor() {
        let x = (work.right - phys_w - gap).max(work.left);
        let y = (work.bottom - phys_h - gap).max(work.top);
        (x, y, phys_w, phys_h)
    } else {
        (0, 0, phys_w, phys_h)
    }
}

fn apply_rounded_corners(hwnd: HWND) {
    let dwm_w = to_wide("dwmapi.dll");
    let fn_name = b"DwmSetWindowAttribute\0";
    unsafe {
        let hmod = LoadLibraryW(dwm_w.as_ptr());
        if hmod.is_null() {
            return;
        }
        let proc = GetProcAddress(hmod, fn_name.as_ptr());
        if let Some(func) = proc {
            let set_attr: unsafe extern "system" fn(
                HWND,
                u32,
                *const std::ffi::c_void,
                u32,
            ) -> i32 = std::mem::transmute(func);
            let pref: u32 = DWMWCP_ROUND;
            let _ = set_attr(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&pref as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            );
        }
    }
}

unsafe extern "system" fn popup_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let (orig_proc, deactivate_cb) = {
        match SUBCLASS_STATE.lock() {
            Ok(g) => match g.as_ref() {
                Some(st) if st.hwnd == hwnd as isize => {
                    let should_close = match msg {
                        WM_ACTIVATE => (wparam & 0xFFFF) as u32 == WA_INACTIVE,
                        WM_KEYDOWN => wparam as u32 == VK_ESCAPE,
                        _ => false,
                    };
                    let cb = if should_close {
                        Some(Arc::clone(&st.on_deactivate))
                    } else {
                        None
                    };
                    (st.orig_proc, cb)
                }
                _ => (None, None),
            },
            Err(_) => (None, None),
        }
    };

    if msg == WM_NCDESTROY {
        unsubclass_mini_popup(hwnd as isize);
    }

    if let Some(cb) = deactivate_cb {
        record_popup_closed();
        cb();
    }

    if let Some(proc_fn) = orig_proc {
        CallWindowProcW(Some(proc_fn), hwnd, msg, wparam, lparam)
    } else {
        0
    }
}

/// Applies `WS_EX_TOPMOST | WS_EX_TOOLWINDOW`, Windows 11 rounded corners, DPI-aware
/// bottom-right placement above the taskbar, focus via `SetForegroundWindow`, and
/// auto-close subclass (`WA_INACTIVE` + `Esc`).
pub fn configure_mini_popup_window(
    title: &str,
    on_deactivate: Arc<dyn Fn() + Send + Sync>,
) -> Option<isize> {
    let hwnd = find_owned_window_by_title(title)?;

    unsafe {
        // Extended style: topmost, hidden from taskbar & Alt+Tab.
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_ex = (ex_style | (WS_EX_TOPMOST as isize) | (WS_EX_TOOLWINDOW as isize))
            & !(WS_EX_APPWINDOW as isize);
        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);

        apply_rounded_corners(hwnd);

        lock_dimensions(hwnd, true);
        place_popup(hwnd, SWP_FRAMECHANGED | SWP_SHOWWINDOW);

        let _ = SetForegroundWindow(hwnd);

        // Install subclass once per HWND to catch WA_INACTIVE (click outside) and VK_ESCAPE reliably.
        let already_subclassed = SUBCLASS_STATE
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.hwnd == hwnd as isize))
            .unwrap_or(false);
        if !already_subclassed {
            let prev_proc_raw = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
            if prev_proc_raw != 0 {
                let orig_proc: WNDPROC = std::mem::transmute(prev_proc_raw);
                if let Ok(mut g) = SUBCLASS_STATE.lock() {
                    *g = Some(SubclassState {
                        hwnd: hwnd as isize,
                        orig_proc,
                        on_deactivate,
                    });
                }
                SetWindowLongPtrW(
                    hwnd,
                    GWLP_WNDPROC,
                    popup_subclass_proc as *const () as isize,
                );
            }
        }
    }

    Some(hwnd as isize)
}

pub fn unsubclass_mini_popup(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    let removed = SUBCLASS_STATE.lock().ok().and_then(|mut g| {
        if g.as_ref().map(|s| s.hwnd) == Some(hwnd_raw) {
            g.take()
        } else {
            None
        }
    });
    if let Some(st) = removed {
        if let Some(orig) = st.orig_proc {
            unsafe {
                SetWindowLongPtrW(hwnd_raw as HWND, GWLP_WNDPROC, orig as usize as isize);
            }
        }
    }
}

pub fn bring_window_to_front_by_title(title: &str) {
    if let Some(hwnd) = find_owned_window_by_title(title) {
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
            lock_dimensions(hwnd, false);
            SetForegroundWindow(hwnd);
        }
    }
}

// Slint dimensions describe the client area. SetWindowPos requires the outer
// rectangle, including the title bar on the main window only.
unsafe fn outer_size(hwnd: HWND, popup: bool) -> (i32, i32) {
    let dpi = GetDpiForWindow(hwnd).max(1);
    let scale = dpi as f32 / 96.0;
    let (w, h) = if popup {
        (POPUP_WIDTH, POPUP_HEIGHT)
    } else {
        (400., 540.)
    };
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: (w * scale).round() as i32,
        bottom: (h * scale).round() as i32,
    };
    AdjustWindowRectExForDpi(
        &mut rect,
        GetWindowLongPtrW(hwnd, GWL_STYLE) as u32,
        0,
        GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32,
        dpi,
    );
    (rect.right - rect.left, rect.bottom - rect.top)
}

unsafe extern "system" fn fixed_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    id: usize,
    popup: usize,
) -> LRESULT {
    match msg {
        WM_SYSCOMMAND if matches!(wp as u32 & 0xfff0, SC_MAXIMIZE | SC_SIZE) => return 0,
        WM_NCDESTROY => {
            RemoveWindowSubclass(hwnd, Some(fixed_proc), id);
        }
        _ => {}
    }
    let result = DefSubclassProc(hwnd, msg, wp, lp);
    // These messages carry writable Win32 structures valid until we return.
    match msg {
        WM_STYLECHANGING if wp as i32 == GWL_STYLE => {
            (*(lp as *mut STYLESTRUCT)).styleNew &= !RESIZE_STYLES;
        }
        WM_WINDOWPOSCHANGING if IsIconic(hwnd) == 0 => {
            let pos = &mut *(lp as *mut WINDOWPOS);
            if pos.flags & SWP_NOSIZE == 0 {
                (pos.cx, pos.cy) = outer_size(hwnd, popup != 0);
            }
        }
        // Utilities can skip WM_WINDOWPOSCHANGING with SWP_NOSENDCHANGING.
        // Repair the final geometry and guard against nested SetWindowPos messages.
        WM_WINDOWPOSCHANGED if IsIconic(hwnd) == 0 => {
            let pos = &*(lp as *const WINDOWPOS);
            if pos.flags & SWP_NOSIZE == 0 {
                let (w, h) = outer_size(hwnd, popup != 0);
                thread_local! { static REPAIRING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
                if (pos.cx, pos.cy) != (w, h) && !REPAIRING.replace(true) {
                    if popup != 0 {
                        place_popup(hwnd, SWP_NOACTIVATE | SWP_NOZORDER);
                    } else {
                        SetWindowPos(
                            hwnd,
                            ptr::null_mut(),
                            0,
                            0,
                            w,
                            h,
                            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    }
                    REPAIRING.set(false);
                }
            }
        }
        WM_GETMINMAXINFO => {
            let info = &mut *(lp as *mut MINMAXINFO);
            let (x, y) = outer_size(hwnd, popup != 0);
            info.ptMinTrackSize = POINT { x, y };
            info.ptMaxTrackSize = POINT { x, y };
        }
        _ => {}
    }
    result
}

unsafe fn lock_dimensions(hwnd: HWND, popup: bool) {
    if SetWindowSubclass(hwnd, Some(fixed_proc), 1, popup as usize) == 0 {
        log::error!("Failed to install fixed-size window subclass (popup={popup})");
    }
    let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
    SetWindowLongPtrW(hwnd, GWL_STYLE, style & !(RESIZE_STYLES as isize));
    if !popup {
        let (w, h) = outer_size(hwnd, false);
        SetWindowPos(
            hwnd,
            ptr::null_mut(),
            0,
            0,
            w,
            h,
            SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

unsafe fn place_popup(hwnd: HWND, flags: u32) {
    let (x, y, _, _) = compute_mini_popup_rect_for_hwnd(Some(hwnd), POPUP_WIDTH, POPUP_HEIGHT);
    let (w, h) = outer_size(hwnd, true);
    SetWindowPos(hwnd, HWND_TOPMOST, x, y, w, h, flags);
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    #[test]
    fn native_windows_reject_resize_and_maximize() {
        unsafe {
            for (popup, style, width, height) in [
                (false, WS_OVERLAPPEDWINDOW, 400, 540),
                (true, WS_POPUP | WS_THICKFRAME | WS_MAXIMIZEBOX, 290, 210),
            ] {
                let hwnd = CreateWindowExW(
                    0,
                    to_wide("STATIC").as_ptr(),
                    ptr::null(),
                    style,
                    0,
                    0,
                    820,
                    750,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null(),
                );
                assert!(!hwnd.is_null());
                for pass in 0..2 {
                    if popup && pass == 1 {
                        // Simulate an external utility bypassing WM_WINDOWPOSCHANGING.
                        SetWindowPos(
                            hwnd,
                            ptr::null_mut(),
                            2,
                            3,
                            801,
                            701,
                            SWP_NOACTIVATE | SWP_NOZORDER | SWP_NOSENDCHANGING,
                        );
                    }
                    lock_dimensions(hwnd, popup);
                    let flags = SWP_NOACTIVATE | SWP_NOZORDER | SWP_FRAMECHANGED;
                    if popup {
                        place_popup(hwnd, flags);
                    }
                    // Winit may request the original frame flags again on show.
                    let original = GetWindowLongPtrW(hwnd, GWL_STYLE);
                    SetWindowLongPtrW(hwnd, GWL_STYLE, original | RESIZE_STYLES as isize);
                    let actual = GetWindowLongPtrW(hwnd, GWL_STYLE) as u32;
                    assert_eq!(actual & (WS_THICKFRAME | WS_MAXIMIZEBOX), 0);
                    let mut constraints: MINMAXINFO = std::mem::zeroed();
                    SendMessageW(
                        hwnd,
                        WM_GETMINMAXINFO,
                        0,
                        &mut constraints as *mut _ as isize,
                    );
                    assert_eq!(constraints.ptMinTrackSize.x, constraints.ptMaxTrackSize.x);
                    assert_eq!(constraints.ptMinTrackSize.y, constraints.ptMaxTrackSize.y);
                    SendMessageW(hwnd, WM_SYSCOMMAND, SC_MAXIMIZE as usize, 0);
                    assert_eq!(IsZoomed(hwnd), 0);
                    SetWindowPos(hwnd, ptr::null_mut(), 0, 0, 977, 811, SWP_NOMOVE | flags);
                    let mut r: RECT = std::mem::zeroed();
                    GetClientRect(hwnd, &mut r);
                    let scale = get_dpi_scale(Some(hwnd));
                    assert_eq!(
                        (r.right, r.bottom),
                        (
                            (width as f32 * scale).round() as i32,
                            (height as f32 * scale).round() as i32
                        )
                    );
                    SetWindowPos(
                        hwnd,
                        ptr::null_mut(),
                        0,
                        0,
                        917,
                        705,
                        SWP_NOMOVE | SWP_NOSENDCHANGING | flags,
                    );
                    let mut forced: RECT = std::mem::zeroed();
                    GetClientRect(hwnd, &mut forced);
                    assert_eq!((forced.right, forced.bottom), (r.right, r.bottom));
                    if popup {
                        GetWindowRect(hwnd, &mut r);
                        let (x, y, _, _) = compute_mini_popup_rect_for_hwnd(Some(hwnd), 290., 210.);
                        assert_eq!((r.left, r.top), (x, y));
                    }
                }
                DestroyWindow(hwnd);
            }
        }
    }
}
