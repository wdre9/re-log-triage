//! Minimal bilingual support: explanatory text follows `--lang en|zh`
//! (env `RE_LOG_TRIAGE_LANG`), while technical terms, identifiers, enums,
//! evidence lines and log content stay in English.
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    En,
    Zh,
}

impl Lang {
    pub fn parse(value: &str) -> Result<Lang, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "en" => Ok(Lang::En),
            "zh" => Ok(Lang::Zh),
            _ => Err("--lang must be en or zh".to_string()),
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Zh => "zh",
        }
    }

    pub fn is_zh(self) -> bool {
        matches!(self, Lang::Zh)
    }

    /// Coerce a query/parameter string to a language, falling back to English.
    pub fn from_loose(value: Option<&str>) -> Lang {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("zh") => Lang::Zh,
            _ => Lang::En,
        }
    }
}

static GLOBAL_LANG: AtomicU8 = AtomicU8::new(0);

pub fn set_global(lang: Lang) {
    GLOBAL_LANG.store(if lang.is_zh() { 1 } else { 0 }, Ordering::Relaxed);
}

pub fn global() -> Lang {
    if GLOBAL_LANG.load(Ordering::Relaxed) == 1 { Lang::Zh } else { Lang::En }
}

/// Pick the string for `lang` (owned String; for format! templates use `tr!`).
pub fn tr(lang: Lang, en: &str, zh: &str) -> String {
    if lang.is_zh() { zh.to_string() } else { en.to_string() }
}

/// Pick using the process-wide language selected by `--lang` / env.
pub fn tr_global(en: &str, zh: &str) -> String {
    tr(global(), en, zh)
}

/// Alias used by CLI error formatting.
pub fn t_global(en: &str, zh: &str) -> String {
    tr_global(en, zh)
}

/// `--lang X` anywhere in argv, else `RE_LOG_TRIAGE_LANG`, else English.
/// Returns the language and argv with all `--lang X` pairs removed.
pub fn extract_lang(args: Vec<String>) -> Result<(Lang, Vec<String>), String> {
    let mut out: Vec<String> = Vec::new();
    let mut lang: Option<Lang> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--lang" {
            if i + 1 >= args.len() {
                return Err("--lang requires a value: en or zh".to_string());
            }
            lang = Some(Lang::parse(&args[i + 1])?);
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--lang=") {
            lang = Some(Lang::parse(v)?);
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    if lang.is_none() {
        if let Ok(env) = std::env::var("RE_LOG_TRIAGE_LANG") {
            if !env.trim().is_empty() {
                lang = Some(Lang::parse(&env)?);
            }
        }
    }
    Ok((lang.unwrap_or(Lang::En), out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_en_zh_only() {
        assert_eq!(Lang::parse("en").unwrap(), Lang::En);
        assert_eq!(Lang::parse("ZH").unwrap(), Lang::Zh);
        assert!(Lang::parse("fr").is_err());
        assert_eq!(Lang::parse("fr").unwrap_err(), "--lang must be en or zh");
    }

    #[test]
    fn extract_strips_flag_anywhere() {
        let (l, rest) = extract_lang(vec!["--lang".into(), "zh".into(), "diagnose".into(), "x.log".into()]).unwrap();
        assert_eq!(l, Lang::Zh);
        assert_eq!(rest, vec!["diagnose".to_string(), "x.log".to_string()]);
        let (l2, rest2) = extract_lang(vec!["analyze".into(), "--lang=en".into(), "a.log".into()]).unwrap();
        assert_eq!(l2, Lang::En);
        assert_eq!(rest2, vec!["analyze".to_string(), "a.log".to_string()]);
        assert!(extract_lang(vec!["--lang".into(), "fr".into(), "analyze".into()]).is_err());
        assert!(extract_lang(vec!["analyze".into(), "--lang".into()]).is_err());
    }
}

/// Build a bilingual string with format arguments:
/// `tr!(lang, "Crash in {module}", "崩溃发生在 {module} 内")`.
#[macro_export]
macro_rules! tr {
    ($lang:expr, $en:literal, $zh:literal $(,)?) => {
        if $crate::i18n::Lang::is_zh($lang) {
            format!($zh)
        } else {
            format!($en)
        }
    };
    ($lang:expr, $en:literal, $zh:literal, $($arg:tt)+) => {
        if $crate::i18n::Lang::is_zh($lang) {
            format!($zh, $($arg)+)
        } else {
            format!($en, $($arg)+)
        }
    };
}
