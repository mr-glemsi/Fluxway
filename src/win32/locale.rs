use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;

/// Detects the Windows UI language and maps it to one of Fluxway's 8 supported locales.
pub fn detect_system_language() -> &'static str {
    // Safety: GetUserDefaultUILanguage takes no pointers and always succeeds on Windows.
    let lang_id = unsafe { GetUserDefaultUILanguage() };
    let primary = lang_id & 0x03FF;
    match primary {
        0x1F => "tr",
        0x09 => "en",
        0x0A => "es",
        0x07 => "de",
        0x0C => "fr",
        0x19 => "ru",
        0x16 => "pt",
        0x04 => "zh-CN",
        _ => "en",
    }
}

pub fn normalize_language_code(code: &str) -> &'static str {
    match code.trim().to_ascii_lowercase().as_str() {
        "tr" => "tr",
        "en" => "en",
        "es" => "es",
        "de" => "de",
        "fr" => "fr",
        "ru" => "ru",
        "pt" | "pt-br" | "pt-pt" => "pt",
        "zh" | "zh-cn" | "zh-hans" => "zh-CN",
        _ => detect_system_language(),
    }
}
