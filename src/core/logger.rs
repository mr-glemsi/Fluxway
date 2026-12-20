use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::win32::util::local_hms;

const MAX_LOG_LINES: usize = 200;

#[derive(Clone, Default)]
pub struct Logger {
    lines: Arc<Mutex<VecDeque<String>>>,
}

impl Logger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, level: &str, message: &str) {
        let clean = redact_secrets(message.trim());
        let entry = format!("[{}] [{}] {}", local_hms(), level, clean);
        if let Ok(mut guard) = self.lines.lock() {
            if guard.len() >= MAX_LOG_LINES {
                guard.pop_front();
            }
            guard.push_back(entry);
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

/// Redacts sensitive key/token/license values from log lines and diagnostic text.
pub fn redact_secrets(input: &str) -> String {
    let mut out = input.to_string();
    for key in ["private_key", "access_token", "license", "jwt", "token"] {
        out = redact_json_field(&out, key);
    }
    redact_long_tokens(&out)
}

fn redact_json_field(input: &str, key: &str) -> String {
    let pattern = format!("\"{key}\"");
    let mut result = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(pos) = rest.find(&pattern) {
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
