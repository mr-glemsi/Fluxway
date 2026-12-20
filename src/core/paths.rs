use std::fs;
use std::path::PathBuf;

use crate::win32::proxy::read_hkcu_string_pub;

const INSTALL_KEY: &str = "Software\\Fluxway";
const INSTALL_DIR_VALUE: &str = "InstallDir";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppMode {
    Portable,
    Installer,
}

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub mode: AppMode,
    pub exe_path: PathBuf,
    pub data_dir: PathBuf,
}

impl AppPaths {
    pub fn detect() -> Result<Self, String> {
        let exe_path = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
        let exe_dir = exe_path
            .parent()
            .ok_or_else(|| "exe has no parent directory".to_string())?
            .to_path_buf();

        let has_portable_flag = exe_dir.join("portable.flag").exists();
        let has_install_reg = matches!(
            read_hkcu_string_pub(INSTALL_KEY, INSTALL_DIR_VALUE),
            Ok(Some(_))
        );

        let mode = if has_portable_flag || !has_install_reg {
            AppMode::Portable
        } else {
            AppMode::Installer
        };

        let data_dir = match mode {
            AppMode::Portable => exe_dir.clone(),
            AppMode::Installer => {
                let local_app_data = std::env::var_os("LOCALAPPDATA")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| exe_dir.clone());
                local_app_data.join("Fluxway")
            }
        };

        Ok(Self {
            mode,
            exe_path,
            data_dir,
        })
    }

    pub fn ensure_data_dir(&self) -> Result<(), String> {
        fs::create_dir_all(&self.data_dir)
            .map_err(|e| format!("Failed to create data dir {}: {e}", self.data_dir.display()))
    }

    pub fn settings_json(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }

    pub fn config_json(&self) -> PathBuf {
        self.data_dir.join("config.json")
    }

    pub fn runtime_config_json(&self) -> PathBuf {
        self.data_dir.join("runtime_config.json")
    }

    pub fn usque_exe(&self) -> PathBuf {
        self.data_dir.join("usque.exe")
    }

    pub fn usque_version_txt(&self) -> PathBuf {
        self.data_dir.join("usque_version.txt")
    }

    pub fn pac_backup_json(&self) -> PathBuf {
        self.data_dir.join("pac_backup.json")
    }
}
