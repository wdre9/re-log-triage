//! Path sanitisation: replace user-specific path components with placeholders.
use regex::Regex;
use std::sync::LazyLock;

static WIN_USER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b([A-Za-z]:\\Users\\)[^\\\s"']+"#).unwrap());
static POSIX_HOME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(^|[\s"'(])(/(?:home|Users)/)[^/\s"']+"#).unwrap()
});
static WIN_UNC_USER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(\\\\[^\\\s]+\\Users\\)[^\\\s"']+"#).unwrap());

pub fn sanitize_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let step1 = WIN_USER_RE.replace_all(text, r"${1}<USER>");
    let step2 = WIN_UNC_USER_RE.replace_all(&step1, r"${1}<USER>");
    let step3 = POSIX_HOME_RE.replace_all(&step2, r"${1}${2}<USER>");
    step3.into_owned()
}
