use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::win32::util::local_hms;

const MAX_LOG_LINES: usize = 200;

#[derive(Clone, Default)]
pub struct Logger {
    lines: Arc<Mutex<VecDeque<String>>>,
    version: Arc<AtomicU64>,
}

impl Logger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Relaxed)
    }

    pub fn push(&self, level: &str, message: &str) {
        let clean = redact_secrets(message.trim());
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
    let has_json_secret = input.contains('"')
        && SECRET_PATTERNS.iter().any(|pat| input.contains(pat));
    let has_long_token = input.len() >= 36
        && input
            .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .any(|tok| {
                tok.len() >= 36
                    && !tok.starts_with("http")
                    && tok
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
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
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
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
