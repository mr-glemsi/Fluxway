use std::fs;
use std::path::Path;
use std::ptr;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};

use crate::core::paths::AppPaths;
use crate::win32::util::{from_wide_slice, quote_exe_arg, to_wide};

pub const INTERNET_SETTINGS_KEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
pub const RUN_ONCE_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
pub const AUTO_CONFIG_VALUE: &str = "AutoConfigURL";
pub const PROXY_ENABLE_VALUE: &str = "ProxyEnable";
pub const RUN_ONCE_VALUE: &str = "FluxwayCleanup";
pub const CLEANUP_ARG: &str = "--cleanup-pac";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacBackup {
    pub fluxway_url: String,
    pub previous_url: Option<String>,
    pub active: bool,
}

fn read_hkcu_string(subkey: &str, value_name: &str) -> Result<Option<String>, String> {
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let mut hkey: HKEY = ptr::null_mut();

    // Safety: valid null-terminated UTF-16 key path.
    let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW({subkey}) failed: {status}"));
    }

    let mut reg_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let query_len = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            ptr::null(),
            &mut reg_type,
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if query_len == ERROR_FILE_NOT_FOUND {
        unsafe { RegCloseKey(hkey) };
        return Ok(None);
    }
    if query_len != ERROR_SUCCESS {
        unsafe { RegCloseKey(hkey) };
        return Err(format!("RegQueryValueExW size({value_name}) failed: {query_len}"));
    }
    if reg_type != REG_SZ && reg_type != 2 /* REG_EXPAND_SZ */ {
        unsafe { RegCloseKey(hkey) };
        return Ok(None);
    }

    let u16_len = (byte_len as usize).div_ceil(2).max(1);
    let mut buf = vec![0u16; u16_len];
    let mut actual_bytes = (buf.len() * 2) as u32;
    let query_val = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            ptr::null(),
            &mut reg_type,
            buf.as_mut_ptr().cast(),
            &mut actual_bytes,
        )
    };
    unsafe { RegCloseKey(hkey) };

    if query_val != ERROR_SUCCESS {
        return Err(format!("RegQueryValueExW({value_name}) failed: {query_val}"));
    }

    let val = from_wide_slice(&buf);
    if val.is_empty() {
        Ok(None)
    } else {
        Ok(Some(val))
    }
}

fn read_hkcu_dword(subkey: &str, value_name: &str) -> Result<Option<u32>, String> {
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let mut hkey: HKEY = ptr::null_mut();

    let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW({subkey}) failed: {status}"));
    }

    let mut reg_type: u32 = 0;
    let mut data: u32 = 0;
    let mut byte_len: u32 = std::mem::size_of::<u32>() as u32;
    let query = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            ptr::null(),
            &mut reg_type,
            (&mut data as *mut u32).cast(),
            &mut byte_len,
        )
    };
    unsafe { RegCloseKey(hkey) };

    if query == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if query != ERROR_SUCCESS {
        return Err(format!("RegQueryValueExW({value_name}) failed: {query}"));
    }
    if reg_type != REG_DWORD {
        return Ok(None);
    }
    Ok(Some(data))
}

pub(crate) fn write_hkcu_string(subkey: &str, value_name: &str, data: &str) -> Result<(), String> {
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let data_w = to_wide(data);
    let mut hkey: HKEY = ptr::null_mut();

    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &mut hkey,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("RegCreateKeyExW({subkey}) failed: {status}"));
    }

    let byte_len = (data_w.len() * 2) as u32;
    let set_status = unsafe {
        RegSetValueExW(
            hkey,
            value_w.as_ptr(),
            0,
            REG_SZ,
            data_w.as_ptr().cast(),
            byte_len,
        )
    };
    unsafe { RegCloseKey(hkey) };

    if set_status != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW({value_name}) failed: {set_status}"));
    }
    Ok(())
}

pub(crate) fn delete_hkcu_value(subkey: &str, value_name: &str) -> Result<(), String> {
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let mut hkey: HKEY = ptr::null_mut();

    let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_WRITE, &mut hkey) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if status != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW({subkey}) failed: {status}"));
    }

    let del_status = unsafe { RegDeleteValueW(hkey, value_w.as_ptr()) };
    unsafe { RegCloseKey(hkey) };

    if del_status != ERROR_SUCCESS && del_status != ERROR_FILE_NOT_FOUND {
        return Err(format!("RegDeleteValueW({value_name}) failed: {del_status}"));
    }
    Ok(())
}

pub(crate) fn read_hkcu_string_pub(subkey: &str, value_name: &str) -> Result<Option<String>, String> {
    read_hkcu_string(subkey, value_name)
}

pub fn notify_wininet_proxy_changed() {
    // Safety: documented WinINet broadcast notifying browsers/system of proxy settings change.
    unsafe {
        InternetSetOptionW(ptr::null(), INTERNET_OPTION_SETTINGS_CHANGED, ptr::null(), 0);
        InternetSetOptionW(ptr::null(), INTERNET_OPTION_REFRESH, ptr::null(), 0);
    }
}

pub fn is_manual_proxy_enabled() -> bool {
    matches!(
        read_hkcu_dword(INTERNET_SETTINGS_KEY, PROXY_ENABLE_VALUE),
        Ok(Some(1))
    )
}

pub fn get_current_auto_config_url() -> Result<Option<String>, String> {
    read_hkcu_string(INTERNET_SETTINGS_KEY, AUTO_CONFIG_VALUE)
}

pub fn is_fluxway_pac_url(url: &str, backup: Option<&PacBackup>) -> bool {
    let trimmed = url.trim();
    if let Some(b) = backup {
        if trimmed.eq_ignore_ascii_case(b.fluxway_url.trim()) {
            return true;
        }
    }
    // Match `http://127.0.0.1:<port>/proxy.pac` (optionally with query string).
    let Some(rest) = trimmed.strip_prefix("http://127.0.0.1:") else {
        return false;
    };
    let Some((port_str, path)) = rest.split_once('/') else {
        return false;
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let path_no_query = path.split('?').next().unwrap_or(path);
    path_no_query.eq_ignore_ascii_case("proxy.pac")
}

fn load_backup(path: &Path) -> Option<PacBackup> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_backup(path: &Path, backup: &PacBackup) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(backup).map_err(|e| format!("PAC backup serialize: {e}"))?;
    fs::write(&tmp, json).map_err(|e| format!("PAC backup write: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("PAC backup rename: {e}"))?;
    Ok(())
}

fn register_run_once_cleanup(exe_path: &Path) -> Result<(), String> {
    let cmd = quote_exe_arg(exe_path, CLEANUP_ARG);
    write_hkcu_string(RUN_ONCE_KEY, RUN_ONCE_VALUE, &cmd)
}

fn clear_run_once_cleanup() {
    let _ = delete_hkcu_value(RUN_ONCE_KEY, RUN_ONCE_VALUE);
}

/// Applies Fluxway's AutoConfigURL, backs up any existing non-Fluxway PAC URL,
/// refreshes WinINet, and registers the Layer-2 RunOnce cleanup fuse.
pub fn apply_system_pac(paths: &AppPaths, pac_url: &str) -> Result<(), String> {
    let backup_path = paths.pac_backup_json();
    let existing_backup = load_backup(&backup_path);
    let current_url = get_current_auto_config_url()?;

    let previous_url = match current_url {
        Some(ref cur) if !is_fluxway_pac_url(cur, existing_backup.as_ref()) => Some(cur.clone()),
        _ => existing_backup.and_then(|b| b.previous_url),
    };

    let backup = PacBackup {
        fluxway_url: pac_url.to_string(),
        previous_url,
        active: true,
    };
    save_backup(&backup_path, &backup)?;

    write_hkcu_string(INTERNET_SETTINGS_KEY, AUTO_CONFIG_VALUE, pac_url)?;
    notify_wininet_proxy_changed();

    // Layer 2: RunOnce safety fuse for crash/BSOD/power loss.
    register_run_once_cleanup(&paths.exe_path)?;
    Ok(())
}

/// Restores the previous non-Fluxway AutoConfigURL (or deletes it) if and only if
/// the currently active AutoConfigURL belongs to Fluxway, then clears RunOnce and backup.
pub fn cleanup_pac_if_owned(paths: &AppPaths) -> Result<(), String> {
    let backup_path = paths.pac_backup_json();
    let backup = load_backup(&backup_path);
    let current_url = get_current_auto_config_url()?;

    let owned = current_url
        .as_deref()
        .map(|u| is_fluxway_pac_url(u, backup.as_ref()))
        .unwrap_or(false);

    if owned {
        if let Some(prev) = backup.as_ref().and_then(|b| b.previous_url.as_deref()) {
            if !prev.trim().is_empty() {
                write_hkcu_string(INTERNET_SETTINGS_KEY, AUTO_CONFIG_VALUE, prev)?;
            } else {
                delete_hkcu_value(INTERNET_SETTINGS_KEY, AUTO_CONFIG_VALUE)?;
            }
        } else {
            delete_hkcu_value(INTERNET_SETTINGS_KEY, AUTO_CONFIG_VALUE)?;
        }
        notify_wininet_proxy_changed();
    }

    clear_run_once_cleanup();
    let _ = fs::remove_file(&backup_path);
    Ok(())
}

/// Fast headless `--cleanup-pac` entry path executed before mutex/UI startup.
pub fn run_emergency_pac_cleanup() {
    if let Ok(paths) = AppPaths::detect() {
        let _ = cleanup_pac_if_owned(&paths);
    }
}

/// Layer 1: startup cleanup if a stale Fluxway AutoConfigURL exists and auto-connect is off.
pub fn startup_pac_cleanup(paths: &AppPaths, auto_connect: bool) {
    if auto_connect {
        return;
    }
    if let Ok(Some(cur)) = get_current_auto_config_url() {
        let backup = load_backup(&paths.pac_backup_json());
        if is_fluxway_pac_url(&cur, backup.as_ref()) {
            let _ = cleanup_pac_if_owned(paths);
        }
    }
}

/// Layer 3: Rust panic hook that attempts immediate PAC cleanup before unwinding.
pub fn install_panic_pac_hook(paths: AppPaths) {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = cleanup_pac_if_owned(&paths);
        default_hook(info);
    }));
}

#[cfg(test)]
mod tests {
    use super::is_fluxway_pac_url;

    #[test]
    fn cleanup_recognizes_local_pac_urls_only() {
        assert!(is_fluxway_pac_url("http://127.0.0.1:8080/proxy.pac?v=1", None));
        for other in [
            "https://example.org/proxy.pac",
            "http://127.0.0.1:8080/custom.pac",
            "http://127.0.0.1:8080@example.org/proxy.pac",
        ] {
            assert!(!is_fluxway_pac_url(other, None));
        }
    }
}
