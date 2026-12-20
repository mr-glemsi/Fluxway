use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde::Deserialize;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::core::controller::Controller;
use crate::core::logger::Logger;
use crate::core::paths::{AppMode, AppPaths};
use crate::core::usque::UsqueManager;
use crate::network::http::build_http_agent;

const FLUXWAY_RELEASES_API: &str = "https://api.github.com/repos/mr-glemsi/Fluxway/releases/latest";
const USQUE_RELEASES_API: &str = "https://api.github.com/repos/Diniboy1123/usque/releases/latest";
const USER_AGENT: &str = "Fluxway/0.2.0";

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum UpdateStage {
    Idle,
    Checking,
    Available {
        version: String,
        download_url: String,
        asset_name: String,
        expected_size: u64,
    },
    Downloading {
        version: String,
        progress: f32,
    },
    ReadyToInstall {
        version: String,
        file_path: PathBuf,
    },
    UpToDate,
    Error(String),
}

#[derive(Debug, Clone)]
pub struct UpdaterSnapshot {
    pub stage: UpdateStage,
    pub usque_latest_version: Option<String>,
    pub usque_update_available: bool,
    pub usque_updating: bool,
}

impl Default for UpdaterSnapshot {
    fn default() -> Self {
        Self {
            stage: UpdateStage::Idle,
            usque_latest_version: None,
            usque_update_available: false,
            usque_updating: false,
        }
    }
}

pub type UpdaterListener = Arc<dyn Fn() + Send + Sync>;

pub struct Updater {
    paths: AppPaths,
    logger: Logger,
    state: Mutex<UpdaterSnapshot>,
    listener: Mutex<Option<UpdaterListener>>,
}

impl Updater {
    pub fn new(paths: AppPaths, logger: Logger) -> Arc<Self> {
        Arc::new(Self {
            paths,
            logger,
            state: Mutex::new(UpdaterSnapshot::default()),
            listener: Mutex::new(None),
        })
    }

    pub fn set_listener(&self, listener: UpdaterListener) {
        if let Ok(mut g) = self.listener.lock() {
            *g = Some(listener);
        }
    }

    fn notify(&self) {
        if let Some(cb) = self.listener.lock().ok().and_then(|g| g.clone()) {
            cb();
        }
    }

    pub fn snapshot(&self) -> UpdaterSnapshot {
        self.state.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn dismiss(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.stage = UpdateStage::Idle;
        }
        self.notify();
    }

    pub fn check_updates_async(self: &Arc<Self>, manual: bool) {
        {
            let Ok(mut g) = self.state.lock() else {
                return;
            };
            if matches!(
                g.stage,
                UpdateStage::Checking | UpdateStage::Downloading { .. }
            ) {
                return;
            }
            if manual {
                g.stage = UpdateStage::Checking;
            }
        }
        self.notify();

        let this = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("fluxway-update-check".to_string())
            .spawn(move || {
                this.check_updates_worker(manual);
            });
    }

    fn check_updates_worker(&self, manual: bool) {
        let Ok(agent) = build_http_agent(
            Duration::from_secs(15),
            Some(Duration::from_secs(6)),
            None,
        ) else {
            if manual {
                if let Ok(mut g) = self.state.lock() {
                    g.stage = UpdateStage::Error("HTTP agent init failed".to_string());
                }
                self.notify();
            }
            return;
        };

        // Check Fluxway release.
        let app_result = fetch_latest_release(&agent, FLUXWAY_RELEASES_API);
        let mut next_stage = UpdateStage::Idle;

        match app_result {
            Ok(rel) => {
                let current = env!("CARGO_PKG_VERSION");
                if is_newer_version(&rel.tag_name, current) {
                    let asset = pick_asset_for_mode(&rel.assets, self.paths.mode);
                    if let Some(a) = asset {
                        next_stage = UpdateStage::Available {
                            version: rel.tag_name,
                            download_url: a.browser_download_url.clone(),
                            asset_name: a.name.clone(),
                            expected_size: a.size,
                        };
                    } else if manual {
                        next_stage = UpdateStage::UpToDate;
                    }
                } else if manual {
                    next_stage = UpdateStage::UpToDate;
                }
            }
            Err(e) => {
                if manual {
                    self.logger.warn(&format!("Fluxway update check: {e}"));
                    next_stage = UpdateStage::UpToDate;
                }
            }
        }

        // Check usque release.
        let (usque_latest, usque_available) =
            match fetch_latest_release(&agent, USQUE_RELEASES_API) {
                Ok(rel) => {
                    let local = UsqueManager::installed_version(&self.paths);
                    let avail = match local {
                        Some(ref loc) => is_newer_version(&rel.tag_name, loc),
                        None => false,
                    };
                    (Some(rel.tag_name), avail)
                }
                Err(_) => (None, false),
            };

        if let Ok(mut g) = self.state.lock() {
            g.stage = next_stage;
            g.usque_latest_version = usque_latest;
            g.usque_update_available = usque_available;
        }
        self.notify();
    }

    pub fn download_app_update_async(self: &Arc<Self>) {
        let (version, url, asset_name, expected_size) = {
            let Ok(mut g) = self.state.lock() else {
                return;
            };
            let UpdateStage::Available {
                version,
                download_url,
                asset_name,
                expected_size,
            } = g.stage.clone()
            else {
                return;
            };
            g.stage = UpdateStage::Downloading {
                version: version.clone(),
                progress: 0.0,
            };
            (version, download_url, asset_name, expected_size)
        };
        self.notify();

        let this = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("fluxway-update-dl".to_string())
            .spawn(move || {
                let res = this.download_file(&version, &url, &asset_name, expected_size);
                if let Ok(mut g) = this.state.lock() {
                    g.stage = match res {
                        Ok(file_path) => UpdateStage::ReadyToInstall { version, file_path },
                        Err(e) => {
                            this.logger.error(&format!("App update download failed: {e}"));
                            UpdateStage::Error(e)
                        }
                    };
                }
                this.notify();
            });
    }

    fn download_file(
        &self,
        version: &str,
        url: &str,
        asset_name: &str,
        expected_size: u64,
    ) -> Result<PathBuf, String> {
        let update_dir = std::env::temp_dir().join("fluxway_update");
        fs::create_dir_all(&update_dir).map_err(|e| format!("temp dir create: {e}"))?;
        let dest = update_dir.join(asset_name);

        let agent = build_http_agent(
            Duration::from_secs(180),
            Some(Duration::from_secs(15)),
            None,
        )?;

        let mut resp = agent
            .get(url)
            .header("User-Agent", USER_AGENT)
            .call()
            .map_err(|e| format!("download request failed: {e}"))?;

        let total = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(expected_size);

        let mut reader = resp.body_mut().as_reader();
        let mut out = File::create(&dest).map_err(|e| format!("create file failed: {e}"))?;
        let mut buf = [0u8; 32 * 1024];
        let mut done: u64 = 0;
        let mut last_pct: u32 = 0;

        loop {
            let n = reader.read(&mut buf).map_err(|e| format!("read failed: {e}"))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).map_err(|e| format!("write failed: {e}"))?;
            done += n as u64;
            if total > 0 {
                let prog = (done as f32 / total as f32).clamp(0.0, 0.99);
                let pct = (prog * 100.0) as u32;
                if pct >= last_pct + 2 || pct == 99 {
                    last_pct = pct;
                    if let Ok(mut g) = self.state.lock() {
                        g.stage = UpdateStage::Downloading {
                            version: version.to_string(),
                            progress: prog,
                        };
                    }
                    self.notify();
                }
            }
        }
        out.flush().map_err(|e| format!("flush failed: {e}"))?;
        Ok(dest)
    }

    pub fn install_app_update_and_quit(&self, controller: &Arc<Controller>, on_quit: impl FnOnce()) {
        let file_path = {
            let Ok(g) = self.state.lock() else {
                return;
            };
            match &g.stage {
                UpdateStage::ReadyToInstall { file_path, .. } => file_path.clone(),
                _ => return,
            }
        };

        // Always clean PAC and stop usque before applying update.
        controller.shutdown();

        let launch_res = match self.paths.mode {
            AppMode::Installer => Command::new(&file_path)
                .arg("/VERYSILENT")
                .arg("/NORESTART")
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map(|_| ())
                .map_err(|e| format!("installer launch failed: {e}")),
            AppMode::Portable => apply_portable_zip(&file_path, &self.paths.exe_path),
        };

        if let Err(e) = launch_res {
            self.logger.error(&format!("Update install failed: {e}"));
            return;
        }
        on_quit();
    }

    pub fn update_usque_engine_async(self: &Arc<Self>, controller: Arc<Controller>) {
        {
            let Ok(mut g) = self.state.lock() else {
                return;
            };
            if g.usque_updating {
                return;
            }
            g.usque_updating = true;
        }
        self.notify();

        let this = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("usque-update".to_string())
            .spawn(move || {
                let was_connected = controller.snapshot().status.is_connected();
                if was_connected {
                    controller.disconnect();
                }
                let res = UsqueManager::download_latest(&this.paths, &this.logger, |_p| {});
                match res {
                    Ok(()) => {
                        controller.refresh_usque_version_cache();
                        if let Ok(mut g) = this.state.lock() {
                            g.usque_update_available = false;
                            g.usque_updating = false;
                        }
                        if was_connected {
                            controller.connect_async(false);
                        }
                    }
                    Err(e) => {
                        this.logger.error(&format!("usque update failed: {e}"));
                        if let Ok(mut g) = this.state.lock() {
                            g.usque_updating = false;
                        }
                    }
                }
                this.notify();
            });
    }
}

fn fetch_latest_release(agent: &ureq::Agent, api_url: &str) -> Result<GithubRelease, String> {
    agent
        .get(api_url)
        .header("User-Agent", USER_AGENT)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| format!("HTTP error: {e}"))?
        .body_mut()
        .read_json()
        .map_err(|e| format!("JSON parse error: {e}"))
}

fn pick_asset_for_mode(assets: &[GithubAsset], mode: AppMode) -> Option<&GithubAsset> {
    match mode {
        AppMode::Installer => assets.iter().find(|a| {
            let n = a.name.to_ascii_lowercase();
            n.starts_with("fluxway-setup-") && n.ends_with(".exe")
        }),
        AppMode::Portable => assets.iter().find(|a| {
            let n = a.name.to_ascii_lowercase();
            n.starts_with("fluxway-portable-") && n.ends_with(".zip")
        }),
    }
}

fn parse_semver(tag: &str) -> (u64, u64, u64) {
    let cleaned = tag.trim().trim_start_matches('v').trim_start_matches('V');
    let mut parts = cleaned
        .split(['.', '-'])
        .filter_map(|p| p.parse::<u64>().ok());
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn is_newer_version(remote: &str, local: &str) -> bool {
    parse_semver(remote) > parse_semver(local)
}

fn apply_portable_zip(zip_path: &Path, target_exe: &Path) -> Result<(), String> {
    let update_dir = std::env::temp_dir().join("fluxway_update");
    let extract_dir = update_dir.join("extracted");
    let _ = fs::remove_dir_all(&extract_dir);
    fs::create_dir_all(&extract_dir).map_err(|e| format!("extract dir: {e}"))?;

    let file = File::open(zip_path).map_err(|e| format!("open portable zip: {e}"))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("parse zip: {e}"))?;

    let mut new_exe_path: Option<PathBuf> = None;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| format!("zip entry: {e}"))?;
        let name_lower = entry.name().to_ascii_lowercase();
        if entry.is_file() && name_lower.ends_with(".exe") {
            let out_path = extract_dir.join("Fluxway.new.exe");
            let mut out = File::create(&out_path).map_err(|e| format!("create new exe: {e}"))?;
            std::io::copy(&mut entry, &mut out).map_err(|e| format!("extract exe: {e}"))?;
            out.flush().map_err(|e| format!("flush new exe: {e}"))?;
            new_exe_path = Some(out_path);
            break;
        }
    }

    let extracted = new_exe_path.ok_or_else(|| "No .exe found in portable zip".to_string())?;
    let pid = std::process::id();
    let script_path = update_dir.join("apply_update.cmd");

    let script = format!(
        "@echo off\r\n\
         :wait\r\n\
         tasklist /FI \"PID eq {pid}\" 2>NUL | find /I \"{pid}\" >NUL\r\n\
         if not errorlevel 1 (\r\n\
           timeout /t 1 /nobreak >NUL\r\n\
           goto wait\r\n\
         )\r\n\
         copy /Y \"{src}\" \"{dst}\" >NUL\r\n\
         start \"\" \"{dst}\"\r\n\
         rmdir /S /Q \"{tmp_dir}\" >NUL 2>&1\r\n",
        pid = pid,
        src = extracted.display(),
        dst = target_exe.display(),
        tmp_dir = update_dir.display()
    );
    fs::write(&script_path, script).map_err(|e| format!("write update script: {e}"))?;

    Command::new("cmd.exe")
        .arg("/C")
        .arg(&script_path)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("spawn update script: {e}"))?;
    Ok(())
}
