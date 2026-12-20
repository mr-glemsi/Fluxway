use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, PostMessageW, RegisterWindowMessageW,
};

pub const MUTEX_NAME: &str = "Local\\Fluxway_SingleInstance_Mutex";
pub const HIDDEN_WINDOW_CLASS: &str = "FluxwayHiddenMsgWindow";
pub const SHOW_WINDOW_MSG_NAME: &str = "Fluxway_ShowWindow_Msg";

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn show_window_message_id() -> u32 {
    let name = wide(SHOW_WINDOW_MSG_NAME);
    // Safety: valid null-terminated UTF-16 string.
    unsafe { RegisterWindowMessageW(name.as_ptr()) }
}

pub enum AcquireResult {
    Primary(SingleInstanceGuard),
    AlreadyRunning,
}

pub struct SingleInstanceGuard {
    handle: HANDLE,
}

// Safety: a Win32 mutex handle can be closed safely on exit.
unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // Safety: owned mutex handle created by CreateMutexW.
            unsafe { CloseHandle(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

pub fn acquire_single_instance() -> Result<AcquireResult, String> {
    let name = wide(MUTEX_NAME);
    // Safety: valid pointer to null-terminated UTF-16 mutex name.
    let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateMutexW failed (error {err})"));
    }

    let last_err = unsafe { GetLastError() };
    if last_err == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle) };
        notify_existing_instance();
        return Ok(AcquireResult::AlreadyRunning);
    }

    Ok(AcquireResult::Primary(SingleInstanceGuard { handle }))
}

pub fn notify_existing_instance() {
    let cls = wide(HIDDEN_WINDOW_CLASS);
    // Safety: valid null-terminated UTF-16 class name.
    let hwnd = unsafe { FindWindowW(cls.as_ptr(), ptr::null()) };
    if !hwnd.is_null() {
        let msg = show_window_message_id();
        if msg != 0 {
            // Safety: valid HWND returned by FindWindowW and registered message id.
            unsafe { PostMessageW(hwnd, msg, 0, 0) };
        }
    }
}
