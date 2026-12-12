//! 50-language embedded `.properties` localization loader for Freedom Network (`freedom-win`).
//! All 50 UTF-8 `.properties` files are compiled directly into the single `.exe` via `include_str!`.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy)]
pub struct LanguageMeta {
    pub tag: &'static str,
    pub native_name: &'static str,
    pub is_rtl: bool,
    pub raw: &'static str,
}

macro_rules! lang_entry {
    ($tag:literal, $name:literal, $rtl:literal, $file:literal) => {
        LanguageMeta {
            tag: $tag,
            native_name: $name,
            is_rtl: $rtl,
            raw: include_str!(concat!(
                "../../../Windows/Source/Main/Resources/i18n/",
                $file
            )),
        }
    };
}

/// All 50 supported languages embedded directly in the binary.
pub const SUPPORTED_LANGUAGES: &[LanguageMeta] = &[
    lang_entry!("ar", "العربية", true, "ar.properties"),
    lang_entry!("az", "Azərbaycan dili", false, "az.properties"),
    lang_entry!("bg", "Български", false, "bg.properties"),
    lang_entry!("bn", "বাংলা", false, "bn.properties"),
    lang_entry!("cs", "Čeština", false, "cs.properties"),
    lang_entry!("da", "Dansk", false, "da.properties"),
    lang_entry!("de", "Deutsch", false, "de.properties"),
    lang_entry!("el", "Ελληνικά", false, "el.properties"),
    lang_entry!("en", "English", false, "en.properties"),
    lang_entry!("es", "Español", false, "es.properties"),
    lang_entry!("et", "Eesti", false, "et.properties"),
    lang_entry!("fa", "فارسی", true, "fa.properties"),
    lang_entry!("fi", "Suomi", false, "fi.properties"),
    lang_entry!("fil", "Filipino", false, "fil.properties"),
    lang_entry!("fr", "Français", false, "fr.properties"),
    lang_entry!("he", "עברית", true, "he.properties"),
    lang_entry!("hi", "हिन्दी", false, "hi.properties"),
    lang_entry!("hr", "Hrvatski", false, "hr.properties"),
    lang_entry!("hu", "Magyar", false, "hu.properties"),
    lang_entry!("id", "Bahasa Indonesia", false, "id.properties"),
    lang_entry!("it", "Italiano", false, "it.properties"),
    lang_entry!("ja", "日本語", false, "ja.properties"),
    lang_entry!("kk", "Қазақша", false, "kk.properties"),
    lang_entry!("ko", "한국어", false, "ko.properties"),
    lang_entry!("lt", "Lietuvių", false, "lt.properties"),
    lang_entry!("lv", "Latviešu", false, "lv.properties"),
    lang_entry!("mr", "मराठी", false, "mr.properties"),
    lang_entry!("ms", "Bahasa Melayu", false, "ms.properties"),
    lang_entry!("nb", "Norsk bokmål", false, "nb.properties"),
    lang_entry!("nl", "Nederlands", false, "nl.properties"),
    lang_entry!("pl", "Polski", false, "pl.properties"),
    lang_entry!("pt-BR", "Português (Brasil)", false, "pt-BR.properties"),
    lang_entry!("pt-PT", "Português (Portugal)", false, "pt-PT.properties"),
    lang_entry!("ro", "Română", false, "ro.properties"),
    lang_entry!("ru", "Русский", false, "ru.properties"),
    lang_entry!("sk", "Slovenčina", false, "sk.properties"),
    lang_entry!("sl", "Slovenščina", false, "sl.properties"),
    lang_entry!("sr", "Српски", false, "sr.properties"),
    lang_entry!("sv", "Svenska", false, "sv.properties"),
    lang_entry!("sw", "Kiswahili", false, "sw.properties"),
    lang_entry!("ta", "தமிழ்", false, "ta.properties"),
    lang_entry!("te", "తెలుగు", false, "te.properties"),
    lang_entry!("th", "ไทย", false, "th.properties"),
    lang_entry!("tr", "Türkçe", false, "tr.properties"),
    lang_entry!("uk", "Українська", false, "uk.properties"),
    lang_entry!("ur", "اردو", true, "ur.properties"),
    lang_entry!("uz", "Oʻzbekcha", false, "uz.properties"),
    lang_entry!("vi", "Tiếng Việt", false, "vi.properties"),
    lang_entry!("zh-CN", "简体中文", false, "zh-CN.properties"),
    lang_entry!("zh-TW", "繁體中文", false, "zh-TW.properties"),
];

#[derive(Debug, Clone)]
pub struct I18n {
    active_tag: String,
    is_rtl: bool,
    strings: HashMap<String, String>,
    fallback_en: HashMap<String, String>,
}

impl I18n {
    pub fn load(preferred_tag: &str) -> Self {
        let fallback_en = parse_properties(find_lang("en").map(|l| l.raw).unwrap_or(""));
        let resolved_tag = if preferred_tag.trim().is_empty() {
            detect_os_locale()
        } else {
            preferred_tag.trim().to_owned()
        };
        let meta = match_language(&resolved_tag)
            .or_else(|| find_lang("en"))
            .unwrap_or(&SUPPORTED_LANGUAGES[0]);
        let strings = parse_properties(meta.raw);
        Self {
            active_tag: meta.tag.to_owned(),
            is_rtl: meta.is_rtl,
            strings,
            fallback_en,
        }
    }

    pub fn active_tag(&self) -> &str {
        &self.active_tag
    }

    pub fn is_rtl(&self) -> bool {
        self.is_rtl
    }

    pub fn tr(&self, key: &str) -> String {
        if let Some(v) = self.strings.get(key) {
            return v.clone();
        }
        if let Some(v) = self.fallback_en.get(key) {
            return v.clone();
        }
        key.to_owned()
    }

    pub fn fmt1(&self, key: &str, arg: &str) -> String {
        let base = self.tr(key);
        base.replace("%1$s", arg).replace("%1$d", arg)
    }

    pub fn native_name_for(&self, tag: &str) -> String {
        if tag.trim().is_empty() {
            return self.tr("language_system_default");
        }
        find_lang(tag)
            .map(|l| l.native_name.to_owned())
            .unwrap_or_else(|| tag.to_owned())
    }
}

pub fn find_lang(tag: &str) -> Option<&'static LanguageMeta> {
    SUPPORTED_LANGUAGES
        .iter()
        .find(|l| l.tag.eq_ignore_ascii_case(tag))
}

pub fn match_language(locale_raw: &str) -> Option<&'static LanguageMeta> {
    let clean = locale_raw
        .trim()
        .split('.')
        .next()
        .unwrap_or("")
        .split('@')
        .next()
        .unwrap_or("")
        .replace('_', "-");
    if clean.is_empty() {
        return None;
    }
    if let Some(exact) = find_lang(&clean) {
        return Some(exact);
    }
    let lower = clean.to_ascii_lowercase();
    if lower.starts_with("zh-tw")
        || lower.starts_with("zh-hk")
        || lower.starts_with("zh-mo")
        || lower.starts_with("zh-hant")
    {
        return find_lang("zh-TW");
    }
    if lower.starts_with("zh") {
        return find_lang("zh-CN");
    }
    if lower.starts_with("pt-pt") {
        return find_lang("pt-PT");
    }
    if lower.starts_with("pt") {
        return find_lang("pt-BR");
    }
    if lower.starts_with("no") {
        return find_lang("nb");
    }
    if lower.starts_with("tl") {
        return find_lang("fil");
    }
    let primary = lower.split('-').next().unwrap_or("");
    find_lang(primary)
}

pub fn detect_os_locale() -> String {
    #[cfg(windows)]
    {
        unsafe extern "system" {
            fn GetUserDefaultLocaleName(lp_locale_name: *mut u16, cch_locale_name: i32) -> i32;
        }
        let mut buf = [0u16; 85];
        // SAFETY: `buf` holds 85 UTF-16 code units (LOCALE_NAME_MAX_LENGTH).
        let n = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
        if n > 1 {
            let s = String::from_utf16_lossy(&buf[..(n as usize - 1)]);
            if !s.is_empty() {
                return s;
            }
        }
    }
    for var in ["FREEDOM_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
            && !val.eq_ignore_ascii_case("C")
            && !val.eq_ignore_ascii_case("POSIX")
        {
            return val;
        }
    }
    "en".to_owned()
}

pub fn parse_properties(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::with_capacity(128);
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        let Some(eq) = trimmed.find('=') else {
            continue;
        };
        let key = trimmed[..eq].trim();
        let val = unescape_prop(&trimmed[eq + 1..]);
        if !key.is_empty() {
            map.insert(key.to_owned(), val);
        }
    }
    map
}

fn unescape_prop(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}
