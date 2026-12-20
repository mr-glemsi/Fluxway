use std::path::Path;

use crate::win32::proxy::{delete_hkcu_value, write_hkcu_string};
use crate::win32::util::quote_exe_arg;

const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE: &str = "Fluxway";
pub const AUTOSTART_ARG: &str = "--autostart";

pub fn set_autostart(exe_path: &Path, enabled: bool) -> Result<(), String> {
    if enabled {
        let cmd = quote_exe_arg(exe_path, AUTOSTART_ARG);
        write_hkcu_string(RUN_KEY, RUN_VALUE, &cmd)
    } else {
        delete_hkcu_value(RUN_KEY, RUN_VALUE)
    }
}
