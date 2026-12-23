use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::win32::util::local_hms;

use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{mpsc, OnceLock},
    time::Duration,
};

const LOG_LIMIT: u64 = 2 * 1024 * 1024;
const MAX_ENTRY_BYTES: usize = 16 * 1024;

enum Record {
    Line(String),
    Flush(mpsc::Sender<()>),
}

#[derive(Clone)]
struct FileLog {
    directory: PathBuf,
    sender: mpsc::SyncSender<Record>,
}

fn append_line(directory: &Path, line: &str) -> io::Result<()> {
    let path = directory.join("fluxway.log");
    let len = fs::metadata(&path).map(|m| m.len()).unwrap_or_default();
    if len > 0 && len.saturating_add(line.len() as u64) > LOG_LIMIT {
        fs::rename(&path, directory.join("fluxway.log.1"))?;
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(line.as_bytes())
}

impl FileLog {
    fn start(directory: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&directory)?;
        append_line(&directory, "")?;
        let folder = directory.clone();
        let (sender, receiver) = mpsc::sync_channel(512);
        std::thread::Builder::new()
            .name("fluxway-log".into())
            .spawn(move || {
                while let Ok(record) = receiver.recv() {
                    match record {
                        Record::Line(line) => {
                            if let Err(error) = append_line(&folder, &line) {
                                eprintln!("Fluxway log write failed: {error}");
                            }
                        }
                        Record::Flush(done) => {
                            let _ = done.send(());
                        }
                    }
                }
            })?;
        Ok(Self { directory, sender })
    }

    fn flush(&self) {
        let (tx, rx) = mpsc::channel();
        if self.sender.send(Record::Flush(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(2));
        }
    }
}

fn file_entry(level: &str, message: &str) -> String {
    let t = time::OffsetDateTime::now_utc();
    let mut line = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z [{level}] {}",
        t.year(),
        t.month() as u8,
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond(),
        message.replace(['\r', '\n'], " ")
    );
    if line.len() > MAX_ENTRY_BYTES {
        let mut end = MAX_ENTRY_BYTES;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
        line.push_str(" [truncated]");
    }
    line.push('\n');
    line
}

// Accept only explicit Fluxway events, never verbose TLS or HTTP dependency logs.
impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.target().starts_with("fluxway::")
            || metadata.target() == "fluxway_masque"
            || metadata.target().starts_with("fluxway_masque::")
    }
    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            self.push(record.level().as_str(), &record.args().to_string());
        }
    }
    fn flush(&self) {
        self.flush_file();
    }
}

const MAX_LOG_LINES: usize = 200;

#[derive(Clone, Default)]
pub struct Logger {
    file: Option<FileLog>,
    lines: Arc<Mutex<VecDeque<String>>>,
    version: Arc<AtomicU64>,
}

impl Logger {
    pub fn new() -> Self {
        let file = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|root| FileLog::start(root.join("Fluxway").join("logs")));
        let mut logger = Self::default();
        match file {
            Some(Ok(sink)) => logger.file = Some(sink),
            Some(Err(e)) => logger.error(&format!("File logging unavailable: {e}")),
            None => logger.error("File logging unavailable: LOCALAPPDATA missing"),
        }
        static GLOBAL: OnceLock<Logger> = OnceLock::new();
        if log::set_logger(GLOBAL.get_or_init(|| logger.clone())).is_ok() {
            log::set_max_level(log::LevelFilter::Info);
        }
        logger
    }

    pub fn open_folder(&self) -> io::Result<()> {
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| io::Error::other("File logging unavailable"))?;
        self.flush_file();
        fs::create_dir_all(&file.directory)?;
        std::process::Command::new("explorer.exe")
            .arg(&file.directory)
            .spawn()?;
        Ok(())
    }

    pub fn flush_file(&self) {
        if let Some(file) = &self.file {
            file.flush();
        }
    }

    pub fn install_panic_hook(&self) {
        let previous = std::panic::take_hook();
        let file = self.file.clone();
        std::panic::set_hook(Box::new(move |info| {
            // Avoid acquiring the UI log mutex if it was held by the panicking thread.
            if let Some(file) = &file {
                let line = file_entry("ERROR", &redact_secrets(&format!("Panic: {info}")));
                if file.sender.try_send(Record::Line(line.clone())).is_ok() {
                    file.flush();
                } else {
                    let _ = append_line(&file.directory, &line);
                }
            }
            previous(info);
        }));
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Relaxed)
    }

    pub fn push(&self, level: &str, message: &str) {
        let clean = redact_secrets(message.trim());
        if let Some(file) = &self.file {
            let _ = file.sender.send(Record::Line(file_entry(level, &clean)));
        }
        let entry = format!("[{}] [{}] {}", local_hms(), level, clean);
        if let Ok(mut guard) = self.lines.lock() {
            if guard.len() >= MAX_LOG_LINES {
                guard.pop_front();
            }
            guard.push_back(entry);
            self.version.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn info(&self, message: &str) {
        self.push("INFO", message);
    }

    pub fn warn(&self, message: &str) {
        self.push("WARN", message);
    }

    pub fn error(&self, message: &str) {
        self.push("ERROR", message);
    }

    pub fn last_lines(&self, count: usize) -> Vec<String> {
        let Ok(guard) = self.lines.lock() else {
            return Vec::new();
        };
        let skip = guard.len().saturating_sub(count);
        guard.iter().skip(skip).cloned().collect()
    }
}

const SECRET_PATTERNS: &[&str] = &[
    "\"private_key\"",
    "\"access_token\"",
    "\"license\"",
    "\"jwt\"",
    "\"token\"",
];

/// Redacts sensitive key/token/license values from log lines and diagnostic text.
pub fn redact_secrets(input: &str) -> String {
    let has_json_secret =
        input.contains('"') && SECRET_PATTERNS.iter().any(|pat| input.contains(pat));
    let has_long_token = input.len() >= 36
        && input
            .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .any(|tok| {
                tok.len() >= 36
                    && !tok.starts_with("http")
                    && tok.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                    })
            });

    if !has_json_secret && !has_long_token {
        return input.to_string();
    }

    let mut out = input.to_string();
    if has_json_secret {
        for pat in SECRET_PATTERNS {
            if out.contains(pat) {
                out = redact_json_field(&out, pat);
            }
        }
    }
    if has_long_token {
        redact_long_tokens(&out)
    } else {
        out
    }
}

fn redact_json_field(input: &str, pattern: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(pos) = rest.find(pattern) {
        result.push_str(&rest[..pos + pattern.len()]);
        rest = &rest[pos + pattern.len()..];

        // Skip optional whitespace and ':'
        if let Some(colon) = rest.find(':') {
            let between = &rest[..colon];
            if between.chars().all(|c| c.is_whitespace()) {
                result.push_str(&rest[..colon + 1]);
                rest = &rest[colon + 1..];
                let ws_len = rest.len() - rest.trim_start().len();
                result.push_str(&rest[..ws_len]);
                rest = &rest[ws_len..];
                if let Some(after_open) = rest.strip_prefix('"') {
                    if let Some(close_idx) = after_open.find('"') {
                        result.push_str("\"***REDACTED***\"");
                        rest = &after_open[close_idx + 1..];
                        continue;
                    }
                }
            }
        }
    }

    result.push_str(rest);
    result
}

fn redact_long_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for part in input.split_inclusive(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let trimmed = part.trim_end_matches(|c: char| c.is_whitespace() || c == ',' || c == ';');
        let suffix = &part[trimmed.len()..];
        let is_secret_like = trimmed.len() >= 36
            && trimmed.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
            })
            && !trimmed.starts_with("http");
        if is_secret_like {
            out.push_str("***REDACTED***");
        } else {
            out.push_str(trimmed);
        }
        out.push_str(suffix);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_rotation_and_panic() -> io::Result<()> {
        // Isolate the process-global hook, log facade and LOCALAPPDATA from other tests.
        const CHILD: &str = "FLUXWAY_LOG_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let logger = Logger::new();
            logger.install_panic_hook();
            logger.info("startup");
            log::warn!(target: "fluxway_masque", "H3 transport stopped: fixture");
            log::warn!("probe retry 2/3: os error 10060");
            logger.error(r#"{"token":"sample-secret"}"#);
            assert!(std::panic::catch_unwind(|| panic!("fixture panic")).is_err());
            return Ok(());
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("log-test-{}", std::process::id()));
        let folder = root.join("Fluxway/logs");
        let path = folder.join("fluxway.log");
        let backup = folder.join("fluxway.log.1");
        let sink = FileLog::start(folder.clone())?;
        fs::write(&path, vec![b'x'; LOG_LIMIT as usize])?;
        sink.sender.send(Record::Line("next\n".into())).unwrap();
        sink.flush();
        assert_eq!(fs::metadata(&backup)?.len(), LOG_LIMIT);
        assert_eq!(fs::read_to_string(&path)?, "next\n");
        drop(sink);
        fs::write(&path, vec![b'y'; LOG_LIMIT as usize + 1])?;
        let result = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "core::logger::tests::persistent_rotation_and_panic",
            ])
            .env(CHILD, "1")
            .env("LOCALAPPDATA", &root)
            .output()?;
        assert!(result.status.success(), "{:?}", result);
        assert_eq!(fs::metadata(&backup)?.len(), LOG_LIMIT + 1);
        let contents = fs::read_to_string(&path)?;
        assert!(contents.contains("Z [INFO] startup"));
        assert!(contents.contains("[WARN] H3 transport stopped: fixture"));
        assert!(contents.contains("[WARN] probe retry 2/3: os error 10060"));
        assert!(
            contents.contains("[ERROR] Panic:")
                && contents.contains("logger.rs:")
                && contents.contains("fixture panic")
        );
        assert!(!contents.contains("sample-secret"));
        fs::remove_file(path)?;
        fs::remove_file(backup)?;
        fs::remove_dir(&folder)?;
        fs::remove_dir(root.join("Fluxway"))?;
        fs::remove_dir(root)
    }
}
