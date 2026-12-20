use std::path::PathBuf;
use std::ptr;

use windows_sys::Win32::UI::Controls::Dialogs::{
    GetSaveFileNameW, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

use crate::win32::util::{from_wide_slice, to_wide};

/// Opens the native Windows "Save As" dialog filtered for `.txt` files.
/// Returns `Some(path)` when the user confirms, or `None` if cancelled.
pub fn save_txt_dialog(default_filename: &str) -> Option<PathBuf> {
    let filter: Vec<u16> = "Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let def_ext = to_wide("txt");

    let mut file_buf = vec![0u16; 1024];
    let default_w = to_wide(default_filename);
    let copy_len = default_w.len().min(file_buf.len().saturating_sub(1));
    file_buf[..copy_len].copy_from_slice(&default_w[..copy_len]);

    // Safety: zero-initialized OPENFILENAMEW populated with valid UTF-16 pointers.
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = ptr::null_mut();
    ofn.lpstrFilter = filter.as_ptr();
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrDefExt = def_ext.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }

    let selected = from_wide_slice(&file_buf);
    if selected.is_empty() {
        None
    } else {
        Some(PathBuf::from(selected))
    }
}
