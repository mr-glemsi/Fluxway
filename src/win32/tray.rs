use std::ptr;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Gdi::{
    CreateBitmap, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, SelectObject,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, DestroyIcon, DestroyMenu, GetCursorPos,
    PostMessageW, SetForegroundWindow, TrackPopupMenuEx, HICON, ICONINFO, MF_GRAYED, MF_SEPARATOR,
    MF_STRING, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    WM_NULL,
};

use crate::core::state::TrayIconColor;
use crate::i18n::strings_for;
use crate::win32::util::to_wide;

pub const TRAY_ICON_UID: u32 = 1;
pub const WM_TRAY_CALLBACK: u32 = 0x8001; // WM_APP + 1

pub const MENU_TOGGLE: u32 = 1001;
pub const MENU_PAUSE_15M: u32 = 1002;
pub const MENU_PAUSE_1H: u32 = 1003;
pub const MENU_STATUS: u32 = 1004;
pub const MENU_OPEN: u32 = 1005;
pub const MENU_EXIT: u32 = 1006;

const TRAY_ICON_SIZE: i32 = 32;
const TRAY_ICON_BYTES: usize = (TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4) as usize;

const TRAY_CONNECTED_BGRA: &[u8; TRAY_ICON_BYTES] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tray_connected.bgra"));
const TRAY_WARNING_BGRA: &[u8; TRAY_ICON_BYTES] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tray_warning.bgra"));
const TRAY_DISCONNECTED_BGRA: &[u8; TRAY_ICON_BYTES] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tray_disconnected.bgra"));

/// Creates a crisp 32x32 ARGB `HICON` from compile-time embedded brand tray assets.
pub fn create_status_icon(color: TrayIconColor) -> HICON {
    const SIZE: i32 = TRAY_ICON_SIZE;
    let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
    bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = SIZE;
    bmi.bmiHeader.biHeight = -SIZE; // top-down
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    let mut bits_ptr: *mut std::ffi::c_void = ptr::null_mut();
    // Safety: creating a temporary 32x32 DIB section to copy embedded BGRA pixels.
    let dc = unsafe { CreateCompatibleDC(ptr::null_mut()) };
    let hbm_color = unsafe {
        CreateDIBSection(
            dc,
            &bmi,
            DIB_RGB_COLORS,
            &mut bits_ptr,
            ptr::null_mut(),
            0,
        )
    };
    if hbm_color.is_null() || bits_ptr.is_null() {
        if !dc.is_null() {
            unsafe { DeleteDC(dc) };
        }
        return ptr::null_mut();
    }

    let src = match color {
        TrayIconColor::Green => TRAY_CONNECTED_BGRA,
        TrayIconColor::Yellow => TRAY_WARNING_BGRA,
        TrayIconColor::Gray => TRAY_DISCONNECTED_BGRA,
    };
    let pixels = unsafe { std::slice::from_raw_parts_mut(bits_ptr.cast::<u8>(), TRAY_ICON_BYTES) };
    pixels.copy_from_slice(src);

    let mask_bytes = vec![0u8; ((SIZE * SIZE) / 8) as usize];
    let hbm_mask = unsafe { CreateBitmap(SIZE, SIZE, 1, 1, mask_bytes.as_ptr().cast()) };

    let info = ICONINFO {
        fIcon: 1,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: hbm_mask,
        hbmColor: hbm_color,
    };
    let hicon = unsafe { CreateIconIndirect(&info) };

    unsafe {
        if !hbm_mask.is_null() {
            DeleteObject(hbm_mask);
        }
        let _ = SelectObject(dc, ptr::null_mut());
        DeleteObject(hbm_color);
        DeleteDC(dc);
    }
    hicon
}

pub struct TrayIcon {
    hwnd: HWND,
    current_icon: HICON,
    color: TrayIconColor,
    tooltip: String,
}

// Safety: TrayIcon is only mutated on the owning hidden message window thread inside wnd_proc.
unsafe impl Send for TrayIcon {}

impl TrayIcon {
    pub fn new(hwnd: HWND, color: TrayIconColor, tooltip: &str) -> Self {
        let icon = create_status_icon(color);
        let mut tray = Self {
            hwnd,
            current_icon: icon,
            color,
            tooltip: tooltip.to_string(),
        };
        tray.add();
        tray
    }

    fn build_nid(&self) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_UID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_CALLBACK;
        nid.hIcon = self.current_icon;

        let tip_w = to_wide(&self.tooltip);
        let copy_len = tip_w.len().min(nid.szTip.len());
        nid.szTip[..copy_len].copy_from_slice(&tip_w[..copy_len]);
        if let Some(last) = nid.szTip.last_mut() {
            *last = 0;
        }
        nid
    }

    pub fn add(&mut self) {
        let nid = self.build_nid();
        unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
    }

    pub fn update(&mut self, color: TrayIconColor, tooltip: &str) {
        let new_tooltip = format!("Fluxway — {tooltip}");
        if self.color == color && self.tooltip == new_tooltip {
            return;
        }
        if self.color != color {
            let new_icon = create_status_icon(color);
            if !new_icon.is_null() {
                if !self.current_icon.is_null() {
                    unsafe { DestroyIcon(self.current_icon) };
                }
                self.current_icon = new_icon;
            }
            self.color = color;
        }
        self.tooltip = new_tooltip;
        let nid = self.build_nid();
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
    }

    pub fn remove(&mut self) {
        let nid = self.build_nid();
        unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
    }
}

impl Drop for TrayIcon {
    fn drop(&mut self) {
        self.remove();
        if !self.current_icon.is_null() {
            unsafe { DestroyIcon(self.current_icon) };
            self.current_icon = ptr::null_mut();
        }
    }
}

/// Displays the native Win32 tray context menu and returns the selected command ID (0 if none).
pub fn show_tray_menu(
    hwnd: HWND,
    is_connected: bool,
    is_paused: bool,
    status_summary: &str,
    lang: &str,
) -> u32 {
    let s = strings_for(lang);
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return 0;
        }

        let toggle_label = if is_paused {
            s.tray_resume
        } else if is_connected {
            s.tray_disconnect
        } else {
            s.tray_connect
        };

        let l_toggle = to_wide(toggle_label);
        let l_p15 = to_wide(s.tray_pause_15m);
        let l_p1h = to_wide(s.tray_pause_1h);
        let l_status = to_wide(status_summary);
        let l_open = to_wide(s.tray_open);
        let l_exit = to_wide(s.tray_exit);

        AppendMenuW(menu, MF_STRING, MENU_TOGGLE as usize, l_toggle.as_ptr());
        AppendMenuW(menu, MF_STRING, MENU_PAUSE_15M as usize, l_p15.as_ptr());
        AppendMenuW(menu, MF_STRING, MENU_PAUSE_1H as usize, l_p1h.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
        AppendMenuW(
            menu,
            MF_STRING | MF_GRAYED,
            MENU_STATUS as usize,
            l_status.as_ptr(),
        );
        AppendMenuW(menu, MF_STRING, MENU_OPEN as usize, l_open.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
        AppendMenuW(menu, MF_STRING, MENU_EXIT as usize, l_exit.as_ptr());

        let mut pt = std::mem::zeroed();
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);

        let cmd = TrackPopupMenuEx(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
            pt.x,
            pt.y,
            hwnd,
            ptr::null(),
        ) as u32;

        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
        cmd
    }
}
