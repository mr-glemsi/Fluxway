use std::fs;

use crate::core::logger::{redact_secrets, Logger};
use crate::core::paths::AppPaths;
use crate::core::settings::Settings;
use crate::core::state::AppSnapshot;
use crate::core::usque::UsqueManager;
use crate::win32::clipboard::copy_text_to_clipboard;
use crate::win32::proxy::{get_current_auto_config_url, is_manual_proxy_enabled};

pub fn build_diagnostics_report(
    paths: &AppPaths,
    settings: &Settings,
    snapshot: &AppSnapshot,
    logger: &Logger,
) -> String {
    let usque_ver = UsqueManager::installed_version(paths).unwrap_or_else(|| "missing".to_string());
    let cur_pac = get_current_auto_config_url()
        .ok()
        .flatten()
        .unwrap_or_else(|| "<none>".to_string());
    let proxy_conflict = is_manual_proxy_enabled();

    let config_summary = match fs::read_to_string(paths.config_json()) {
        Ok(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
            Ok(mut val) => {
                if let Some(obj) = val.as_object_mut() {
                    for sensitive in ["private_key", "access_token", "license", "jwt", "token"] {
                        if obj.contains_key(sensitive) {
                            obj.insert(
                                sensitive.to_string(),
                                serde_json::Value::String("***REDACTED***".to_string()),
                            );
                        }
                    }
                }
                serde_json::to_string_pretty(&val).unwrap_or_else(|_| redact_secrets(&raw))
            }
            Err(_) => redact_secrets(&raw),
        },
        Err(_) => "<config.json missing>".to_string(),
    };

    let recent_logs = logger.last_lines(20).join("\n");

    format!(
        "=== Fluxway Diagnostics ===\n\
         Fluxway Version: v{}\n\
         Mode: {:?}\n\
         usque Version: {usque_ver}\n\
         Status: {}\n\
         Routing Mode: {:?}\n\
         Protocol Mode: {:?}\n\
         Multiplex: {}\n\
         IPv6 Enabled: {}\n\
         Custom Endpoint: {}\n\
         Custom Domains: {:?}\n\
         SOCKS5 Port: {}\n\
         PAC Port: {}\n\
         Current AutoConfigURL: {cur_pac}\n\
         Manual Proxy Conflict (ProxyEnable=1): {proxy_conflict}\n\
         \n\
         --- config.json (masked) ---\n\
         {config_summary}\n\
         \n\
         --- Last 20 Log Lines ---\n\
         {recent_logs}\n",
        env!("CARGO_PKG_VERSION"),
        paths.mode,
        snapshot.status.short_summary(snapshot.telemetry.latency_ms),
        settings.routing_mode,
        settings.protocol_mode,
        settings.multiplex,
        settings.ipv6_enabled,
        if settings.custom_endpoint.is_empty() {
            "<auto>"
        } else {
            &settings.custom_endpoint
        },
        settings.custom_domains,
        snapshot.socks_port,
        snapshot.pac_port,
    )
}

pub fn copy_diagnostics_to_clipboard(
    paths: &AppPaths,
    settings: &Settings,
    snapshot: &AppSnapshot,
    logger: &Logger,
) -> Result<String, String> {
    let report = build_diagnostics_report(paths, settings, snapshot, logger);
    copy_text_to_clipboard(&report)?;
    Ok(report)
}
