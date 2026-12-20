use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Threading::{
    GetProcessIoCounters, OpenProcess, CREATE_NO_WINDOW, IO_COUNTERS,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::core::logger::Logger;
use crate::core::paths::AppPaths;
use crate::core::settings::ActiveProtocol;
use crate::network::http::build_http_agent;
use crate::network::multiplex::MultiplexForwarder;
use crate::network::ports::allocate_distinct_ports;
use crate::win32::job_object::JobObject;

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

pub struct UsqueStartOptions<'a> {
    pub paths: &'a AppPaths,
    pub public_socks_port: u16,
    pub protocol: ActiveProtocol,
    pub multiplex: u8,
    pub ipv6_enabled: bool,
    pub custom_endpoint: &'a str,
    pub logger: &'a Logger,
}

pub struct UsqueManager {
    job: Option<JobObject>,
    children: Vec<Child>,
    forwarder: Option<MultiplexForwarder>,
}

impl Default for UsqueManager {
    fn default() -> Self {
        Self::new()
    }
}

impl UsqueManager {
    pub fn new() -> Self {
        Self {
            job: None,
            children: Vec::new(),
            forwarder: None,
        }
    }

    /// Reads the locally installed `usque` version tag if known.
    pub fn installed_version(paths: &AppPaths) -> Option<String> {
        let raw = fs::read_to_string(paths.usque_version_txt()).ok()?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }

    /// Downloads the latest Windows `usque.exe` from GitHub Releases if missing.
    pub fn ensure_installed<F>(
        paths: &AppPaths,
        logger: &Logger,
        on_progress: F,
    ) -> Result<(), String>
    where
        F: Fn(f32),
    {
        paths.ensure_data_dir()?;
        if paths.usque_exe().exists() {
            return Ok(());
        }
        Self::download_latest(paths, logger, on_progress)
    }

    /// Fetches and extracts the latest Windows release archive of `Diniboy1123/usque`.
    pub fn download_latest<F>(
        paths: &AppPaths,
        logger: &Logger,
        on_progress: F,
    ) -> Result<(), String>
    where
        F: Fn(f32),
    {
        paths.ensure_data_dir()?;
        logger.info("Fetching latest usque release metadata...");

        let agent = build_http_agent(
            Duration::from_secs(120),
            Some(Duration::from_secs(15)),
            None,
        )?;

        let release: GithubRelease = agent
            .get(USQUE_RELEASES_API)
            .header("User-Agent", USER_AGENT)
            .header("Accept", "application/vnd.github+json")
            .call()
            .map_err(|e| format!("GitHub API request failed: {e}"))?
            .body_mut()
            .read_json()
            .map_err(|e| format!("GitHub API JSON parse failed: {e}"))?;

        let suffix = if cfg!(target_arch = "aarch64") {
            "_windows_arm64.zip"
        } else {
            "_windows_amd64.zip"
        };

        let asset = release
            .assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with(suffix))
            .ok_or_else(|| format!("No usque asset matching '{suffix}' in {}", release.tag_name))?;

        logger.info(&format!("Downloading {} ({})", asset.name, release.tag_name));

        let mut resp = agent
            .get(&asset.browser_download_url)
            .header("User-Agent", USER_AGENT)
            .call()
            .map_err(|e| format!("usque download failed: {e}"))?;

        let total = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(asset.size);

        let zip_tmp = paths.data_dir.join("usque_download.zip.tmp");
        let mut reader = resp.body_mut().as_reader();
        let mut out = File::create(&zip_tmp).map_err(|e| format!("temp zip create: {e}"))?;
        let mut buf = [0u8; 32 * 1024];
        let mut downloaded: u64 = 0;
        let mut last_pct: u32 = 0;

        loop {
            let n = reader.read(&mut buf).map_err(|e| format!("usque read: {e}"))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).map_err(|e| format!("usque write: {e}"))?;
            downloaded += n as u64;
            if total > 0 {
                let prog = (downloaded as f32 / total as f32).clamp(0.0, 0.99);
                let pct = (prog * 100.0) as u32;
                if pct >= last_pct + 2 || pct == 99 {
                    last_pct = pct;
                    on_progress(prog);
                }
            }
        }
        out.flush().map_err(|e| format!("usque flush: {e}"))?;
        drop(out);

        let exe_tmp = paths.data_dir.join("usque.exe.tmp");
        extract_usque_exe(&zip_tmp, &exe_tmp)?;
        let _ = fs::remove_file(&zip_tmp);

        let dest = paths.usque_exe();
        if dest.exists() {
            let _ = fs::remove_file(&dest);
        }
        fs::rename(&exe_tmp, &dest).map_err(|e| format!("usque.exe rename failed: {e}"))?;
        let _ = fs::write(paths.usque_version_txt(), &release.tag_name);

        on_progress(1.0);
        logger.info(&format!("usque {} installed", release.tag_name));
        Ok(())
    }

    /// Registers a free Cloudflare WARP MASQUE identity silently (non-interactive `-a`).
    /// Uses a temp config path so `usque register` never blocks on overwrite prompts.
    pub fn register_warp_identity(
        paths: &AppPaths,
        logger: &Logger,
        force_new: bool,
    ) -> Result<(), String> {
        paths.ensure_data_dir()?;
        let final_cfg = paths.config_json();
        if !force_new && final_cfg.exists() {
            return Ok(());
        }

        let usque = paths.usque_exe();
        if !usque.exists() {
            return Err("usque.exe is not installed".to_string());
        }

        let tmp_cfg = paths.data_dir.join("config.register.tmp.json");
        let _ = fs::remove_file(&tmp_cfg);

        logger.info("Registering WARP identity silently...");
        let output = Command::new(&usque)
            .arg("-c")
            .arg(&tmp_cfg)
            .arg("register")
            .arg("-a")
            .arg("-n")
            .arg("Fluxway")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to run usque register: {e}"))?;

        if !output.status.success() || !tmp_cfg.exists() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            let _ = fs::remove_file(&tmp_cfg);
            return Err(format!("usque register failed: {detail}"));
        }

        if final_cfg.exists() {
            let _ = fs::remove_file(&final_cfg);
        }
        fs::rename(&tmp_cfg, &final_cfg).map_err(|e| format!("config.json rename failed: {e}"))?;
        logger.info("WARP identity registered.");
        Ok(())
    }

    pub fn start(&mut self, opts: UsqueStartOptions<'_>) -> Result<(), String> {
        self.stop();

        let usque = opts.paths.usque_exe();
        if !usque.exists() {
            return Err("usque.exe missing".to_string());
        }
        if !opts.paths.config_json().exists() {
            return Err("config.json missing".to_string());
        }

        let (effective_cfg, connect_port) = prepare_effective_config(
            opts.paths,
            opts.custom_endpoint,
            opts.ipv6_enabled,
            opts.logger,
        )?;

        let mux = opts.multiplex.clamp(1, 4) as usize;
        let worker_ports = if mux == 1 {
            vec![opts.public_socks_port]
        } else {
            allocate_distinct_ports(mux, None)?
        };

        let job = JobObject::new_kill_on_close()?;
        let mut children = Vec::with_capacity(mux);

        for (idx, worker_port) in worker_ports.iter().enumerate() {
            let mut cmd = Command::new(&usque);
            let mut args: Vec<String> = vec![
                "-c".to_string(),
                effective_cfg.display().to_string(),
            ];

            match opts.protocol {
                ActiveProtocol::Http3 => {
                    // Use `l4-socks` (direct HTTP/3 CONNECT streams, skips gVisor user-space TCP/IP stack).
                    // Auto PMTU discovery and default 30s keepalive stay enabled.
                    args.push("l4-socks".to_string());
                    args.push("-b".to_string());
                    args.push("127.0.0.1".to_string());
                    args.push("-p".to_string());
                    args.push(worker_port.to_string());
                    args.push("-d".to_string());
                    args.push("1.1.1.1".to_string());
                    args.push("-d".to_string());
                    args.push("1.0.0.1".to_string());
                }
                ActiveProtocol::Http2 => {
                    // `socks` subcommand carries `--http2`, `--always-reconnect`, `-l` (local DNS),
                    // and `-S`. Keep default MTU 1280 and default 30s keepalive.
                    args.push("socks".to_string());
                    args.push("-b".to_string());
                    args.push("127.0.0.1".to_string());
                    args.push("-p".to_string());
                    args.push(worker_port.to_string());
                    args.push("--http2".to_string());
                    args.push("--always-reconnect".to_string());
                    args.push("-l".to_string());
                    args.push("-d".to_string());
                    args.push("1.1.1.1".to_string());
                    args.push("-d".to_string());
                    args.push("1.0.0.1".to_string());
                    if !opts.ipv6_enabled {
                        args.push("-S".to_string());
                    }
                }
            }

            if opts.ipv6_enabled {
                args.push("-6".to_string());
            }

            if let Some(port) = connect_port {
                args.push("-P".to_string());
                args.push(port.to_string());
            }

            opts.logger.info(&format!("usque#{idx} cmd: {}", args.join(" ")));
            cmd.args(&args);

            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW);

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("Failed to spawn usque worker #{idx}: {e}"))?;

            let raw_handle = child.as_raw_handle() as HANDLE;
            if let Err(e) = job.assign_process_handle(raw_handle) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }

            if let Some(stdout) = child.stdout.take() {
                spawn_log_drainer(stdout, opts.logger.clone(), format!("usque#{idx}"), false);
            }
            if let Some(stderr) = child.stderr.take() {
                spawn_log_drainer(stderr, opts.logger.clone(), format!("usque#{idx}"), true);
            }

            children.push(child);
        }

        let forwarder = if mux > 1 {
            Some(MultiplexForwarder::start(opts.public_socks_port, worker_ports)?)
        } else {
            None
        };

        self.job = Some(job);
        self.children = children;
        self.forwarder = forwarder;
        opts.logger.info(&format!(
            "usque started ({}, mux={}, ipv6={}, port={})",
            opts.protocol.short_label(),
            mux,
            opts.ipv6_enabled,
            opts.public_socks_port
        ));
        Ok(())
    }

    pub fn stop(&mut self) {
        if let Some(mut fwd) = self.forwarder.take() {
            fwd.stop();
        }
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.children.clear();
        // Dropping JobObject guarantees any grandchild process is killed by Windows.
        self.job = None;
    }

    /// Reads total `(read_bytes, write_bytes, other_bytes)` across active `usque.exe` processes.
    /// Queries the owned `Child` handle directly first to avoid per-second `OpenProcess`/`CloseHandle`
    /// churn, falling back to `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, ...)` if needed.
    /// On Windows 11, Go/QUIC Winsock (`AFD.SYS`) traffic accumulates heavily in `OtherTransferCount`.
    /// Intended to run only while a UI window is open (zero overhead in tray).
    pub fn sample_io_counters(&self) -> (u64, u64, u64) {
        let mut total_read = 0u64;
        let mut total_write = 0u64;
        let mut total_other = 0u64;
        for child in &self.children {
            // Safety: all-zeros is a valid initial representation for this POD Win32 struct.
            let mut counters: IO_COUNTERS = unsafe { std::mem::zeroed() };
            let raw_handle = child.as_raw_handle() as HANDLE;
            // Safety: valid live child process handle and writable stack IO_COUNTERS.
            let mut ok = unsafe { GetProcessIoCounters(raw_handle, &mut counters) };
            if ok == 0 {
                let pid = child.id();
                // Safety: querying own child process PID with minimal query rights.
                let opened = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if !opened.is_null() {
                    ok = unsafe { GetProcessIoCounters(opened, &mut counters) };
                    unsafe { CloseHandle(opened) };
                }
            }
            if ok != 0 {
                total_read = total_read.saturating_add(counters.ReadTransferCount);
                total_write = total_write.saturating_add(counters.WriteTransferCount);
                total_other = total_other.saturating_add(counters.OtherTransferCount);
            }
        }
        (total_read, total_write, total_other)
    }
}

impl Drop for UsqueManager {
    fn drop(&mut self) {
        self.stop();
    }
}

fn contains_ascii_ci(haystack: &str, needle: &[u8]) -> bool {
    let hb = haystack.as_bytes();
    if needle.is_empty() || hb.len() < needle.len() {
        return false;
    }
    hb.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn spawn_log_drainer<R: Read + Send + 'static>(
    pipe: R,
    logger: Logger,
    tag: String,
    is_stderr: bool,
) {
    let _ = std::thread::Builder::new()
        .name(format!("log-{tag}"))
        .spawn(move || {
            let reader = BufReader::with_capacity(4096, pipe);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if is_stderr
                    && (contains_ascii_ci(trimmed, b"warn")
                        || contains_ascii_ci(trimmed, b"err")
                        || contains_ascii_ci(trimmed, b"fail")
                        || contains_ascii_ci(trimmed, b"mtu"))
                {
                    logger.warn(&format!("{tag}: {trimmed}"));
                } else {
                    logger.info(&format!("{tag}: {trimmed}"));
                }
            }
        });
}

fn extract_usque_exe(zip_path: &Path, dest_exe: &Path) -> Result<(), String> {
    let file = File::open(zip_path).map_err(|e| format!("open zip failed: {e}"))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("zip parse failed: {e}"))?;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("zip entry failed: {e}"))?;
        let name = entry.name().to_ascii_lowercase();
        if entry.is_file() && (name == "usque.exe" || name.ends_with("/usque.exe")) {
            let mut out = File::create(dest_exe).map_err(|e| format!("create exe tmp: {e}"))?;
            std::io::copy(&mut entry, &mut out).map_err(|e| format!("extract exe: {e}"))?;
            out.flush().map_err(|e| format!("flush exe: {e}"))?;
            return Ok(());
        }
    }

    Err("usque.exe not found inside downloaded zip archive".to_string())
}

/// Parses `IP`, `IP:Port`, `[IPv6]`, or `[IPv6]:Port` and returns `(ip_str, optional_port)`.
pub fn parse_endpoint(input: &str) -> Result<(IpAddr, Option<u16>), String> {
    let s = input.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok((ip, None));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (addr_str, tail) = rest
            .split_once(']')
            .ok_or_else(|| "Invalid IPv6 endpoint format".to_string())?;
        let ip = addr_str
            .parse::<IpAddr>()
            .map_err(|_| "Invalid IPv6 address".to_string())?;
        if tail.is_empty() {
            return Ok((ip, None));
        }
        let port_str = tail
            .strip_prefix(':')
            .ok_or_else(|| "Expected ':' before port".to_string())?;
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "Invalid endpoint port".to_string())?;
        return Ok((ip, Some(port)));
    }
    if let Some((addr_str, port_str)) = s.rsplit_once(':') {
        let ip = addr_str
            .parse::<IpAddr>()
            .map_err(|_| "Invalid IPv4 endpoint address".to_string())?;
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "Invalid endpoint port".to_string())?;
        return Ok((ip, Some(port)));
    }
    Err("Endpoint must be IP or IP:Port".to_string())
}

const OFFICIAL_MASQUE_ENDPOINTS: &[Ipv4Addr] = &[
    Ipv4Addr::new(162, 159, 198, 1),
    Ipv4Addr::new(162, 159, 198, 2),
];

fn probe_endpoint_tcp_rtt(ip: Ipv4Addr) -> Option<u32> {
    let addr = SocketAddr::from((ip, 443));
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_millis(600)).ok()?;
    Some(start.elapsed().as_millis().min(u32::MAX as u128) as u32)
}

/// Probes Cloudflare's official MASQUE IPv4 pair (`162.159.198.1` / `.2`) in parallel
/// and returns the faster IP if it beats `current_ip` by at least 5 ms.
fn select_fastest_official_endpoint(current_ip: &str) -> Option<(String, u32, u32)> {
    let handles: Vec<_> = OFFICIAL_MASQUE_ENDPOINTS
        .iter()
        .map(|&ip| (ip, thread::spawn(move || probe_endpoint_tcp_rtt(ip))))
        .collect();

    let mut results = Vec::with_capacity(handles.len());
    for (ip, h) in handles {
        if let Ok(Some(rtt)) = h.join() {
            results.push((ip.to_string(), rtt));
        }
    }
    let current_rtt = results
        .iter()
        .find(|(ip, _)| ip == current_ip)
        .map(|(_, rtt)| *rtt)?;
    let (best_ip, best_rtt) = results.into_iter().min_by_key(|(_, rtt)| *rtt)?;
    if best_ip != current_ip && best_rtt.saturating_add(5) <= current_rtt {
        Some((best_ip, best_rtt, current_rtt))
    } else {
        None
    }
}

fn prepare_effective_config(
    paths: &AppPaths,
    custom_endpoint: &str,
    ipv6_enabled: bool,
    logger: &Logger,
) -> Result<(PathBuf, Option<u16>), String> {
    let trimmed = custom_endpoint.trim();
    if trimmed.is_empty() {
        if !ipv6_enabled {
            if let Ok(raw) = fs::read_to_string(paths.config_json()) {
                if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    let current = val
                        .get("endpoint_v4")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if OFFICIAL_MASQUE_ENDPOINTS
                        .iter()
                        .any(|ip| ip.to_string() == current)
                    {
                        if let Some((best_ip, best_rtt, cur_rtt)) =
                            select_fastest_official_endpoint(&current)
                        {
                            if let Some(obj) = val.as_object_mut() {
                                obj.insert(
                                    "endpoint_v4".to_string(),
                                    serde_json::Value::String(best_ip.clone()),
                                );
                                obj.insert(
                                    "endpoint_h2_v4".to_string(),
                                    serde_json::Value::String(best_ip.clone()),
                                );
                            }
                            let runtime_path = paths.runtime_config_json();
                            if let Ok(json) = serde_json::to_string_pretty(&val) {
                                if fs::write(&runtime_path, json).is_ok() {
                                    logger.info(&format!(
                                        "Endpoint auto-tuned: {current} ({cur_rtt}ms) -> {best_ip} ({best_rtt}ms)"
                                    ));
                                    return Ok((runtime_path, None));
                                }
                            }
                        }
                    }
                }
            }
        }
        return Ok((paths.config_json(), None));
    }

    let (ip, port) = parse_endpoint(trimmed)?;
    let raw = fs::read_to_string(paths.config_json())
        .map_err(|e| format!("Failed to read config.json: {e}"))?;
    let mut val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid config.json: {e}"))?;

    let obj = val
        .as_object_mut()
        .ok_or_else(|| "config.json root is not an object".to_string())?;
    let ip_str = ip.to_string();
    match ip {
        IpAddr::V4(_) => {
            obj.insert("endpoint_v4".to_string(), serde_json::Value::String(ip_str.clone()));
            obj.insert("endpoint_h2_v4".to_string(), serde_json::Value::String(ip_str));
        }
        IpAddr::V6(_) => {
            obj.insert("endpoint_v6".to_string(), serde_json::Value::String(ip_str.clone()));
            obj.insert("endpoint_h2_v6".to_string(), serde_json::Value::String(ip_str));
        }
    }

    let runtime_path = paths.runtime_config_json();
    let json = serde_json::to_string_pretty(&val)
        .map_err(|e| format!("Failed to serialize runtime_config.json: {e}"))?;
    fs::write(&runtime_path, json)
        .map_err(|e| format!("Failed to write runtime_config.json: {e}"))?;
    Ok((runtime_path, port))
}
