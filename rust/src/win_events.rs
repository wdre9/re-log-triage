//! Windows Application event log evidence (.NET Runtime 1026 / Application Error 1000).
//! Port of win_events.py: parse wevtutil /f:xml output, match events to the end of a log.
use crate::models::{AnalysisResult, WindowsEvent};
use crate::sanitize::sanitize_text;
use chrono::{Local, NaiveDateTime, TimeZone};
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

static EVENT_FRAGMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<Event\b.*?</Event>").unwrap());
static PROVIDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)<Provider\b[^>]*\bName=["']([^"']*)["']"#).unwrap());
static EVENT_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<EventID\b[^>]*>([^<]*)</EventID>").unwrap());
static TIME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)<TimeCreated\b[^>]*\bSystemTime=["']([^"']*)["']"#).unwrap());
static EVENT_DATA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<EventData\b[^>]*>(.*?)</EventData>").unwrap());
static DATA_ITEM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<Data\b[^>]*?(?:/>|>(.*?)</Data>)").unwrap());
static FAULT_OFFSET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9A-Fa-f]+$").unwrap());

fn unescape_xml(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '&' {
            if let Some(rel) = chars[i..].iter().position(|&c| c == ';') {
                if rel <= 12 {
                    let entity: String = chars[i + 1..i + rel].iter().collect();
                    let decoded: Option<String> = match entity.as_str() {
                        "amp" => Some("&".to_string()),
                        "lt" => Some("<".to_string()),
                        "gt" => Some(">".to_string()),
                        "quot" => Some("\"".to_string()),
                        "apos" => Some("'".to_string()),
                        other if other.starts_with("#x") || other.starts_with("#X") => {
                            u32::from_str_radix(&other[2..], 16).ok().and_then(char::from_u32).map(|c| c.to_string())
                        }
                        other if other.starts_with('#') => {
                            other[1..].parse::<u32>().ok().and_then(char::from_u32).map(|c| c.to_string())
                        }
                        _ => None,
                    };
                    if let Some(d) = decoded {
                        out.push_str(&d);
                        i += rel + 1;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn clean(value: &str, sanitize: bool) -> String {
    let v = value.trim();
    if sanitize { sanitize_text(v) } else { v.to_string() }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse an event SystemTime (UTC) into seconds since the Unix epoch.
pub fn parse_utc_timestamp(value: &str) -> Option<f64> {
    let text = value.trim();
    let b = text.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |a: usize, c: usize| -> Option<i64> { text.get(a..c)?.parse::<i64>().ok() };
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, s) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let mut micro = 0f64;
    if b.len() > 19 && b[19] == b'.' {
        let frac: String = text[20..].chars().take_while(|c| c.is_ascii_digit()).collect();
        if frac.is_empty() {
            return None;
        }
        let truncated: String = frac.chars().take(6).collect();
        let scale = 10f64.powi(truncated.len() as i32);
        micro = truncated.parse::<f64>().ok()? / scale;
    }
    let days = days_from_civil(y, mo, d);
    Some(days as f64 * 86400.0 + (h * 3600 + mi * 60 + s) as f64 + micro)
}

/// Convert the local-naive REFramework log timestamp to UTC seconds since the epoch.
pub fn parse_log_end_utc(last_timestamp: Option<&str>) -> Option<f64> {
    let text = last_timestamp?.trim();
    let naive = NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f")
        .or_else(|_| NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S"))
        .ok()?;
    let dt = Local.from_local_datetime(&naive).earliest()?;
    Some(dt.timestamp() as f64 + dt.timestamp_subsec_micros() as f64 / 1e6)
}

fn parse_event(chunk: &str, sanitize: bool) -> Option<WindowsEvent> {
    let provider = PROVIDER_RE
        .captures(chunk)
        .map(|c| unescape_xml(c.get(1).unwrap().as_str()))
        .unwrap_or_default();
    let event_id_text = EVENT_ID_RE
        .captures(chunk)
        .map(|c| unescape_xml(c.get(1).unwrap().as_str()))
        .unwrap_or_else(|| "0".to_string());
    let event_id: i64 = event_id_text.trim().parse().ok()?;
    let timestamp = TIME_RE
        .captures(chunk)
        .map(|c| unescape_xml(c.get(1).unwrap().as_str()))
        .unwrap_or_default();
    let mut data: Vec<String> = Vec::new();
    if let Some(ed) = EVENT_DATA_RE.captures(chunk) {
        for cap in DATA_ITEM_RE.captures_iter(ed.get(1).unwrap().as_str()) {
            let inner = cap.get(1).map(|m| unescape_xml(m.as_str())).unwrap_or_default();
            data.push(inner);
        }
    }
    let mut event = WindowsEvent {
        provider: provider.clone(),
        event_id,
        timestamp_utc: timestamp,
        ..Default::default()
    };
    if provider == ".NET Runtime" && event_id == 1026 {
        let text = data.join("\n");
        let mut in_stack = false;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if in_stack {
                if let Some(rest) = line.strip_prefix("at ") {
                    event.stack.push(clean(rest.trim(), sanitize));
                }
                continue;
            }
            if let Some(v) = line.strip_prefix("Application:") {
                event.application = clean(v, sanitize);
            } else if let Some(v) = line.strip_prefix("CoreCLR Version:") {
                event.coreclr_version = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix(".NET Version:") {
                event.dotnet_version = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Description:") {
                event.description = clean(v, sanitize);
            } else if line.trim_end_matches(':') == "Stack" {
                in_stack = true;
            }
        }
        let top = event.stack.first().cloned().unwrap_or_else(|| "unknown frame".to_string());
        event.summary = format!(
            "application {} terminated due to an unhandled exception; {} managed stack frame(s); top: {top}",
            if event.application.is_empty() { "?" } else { &event.application },
            event.stack.len()
        );
    } else if provider == "Application Error" && event_id == 1000 && data.len() >= 8 {
        event.application = clean(&data[0], sanitize);
        event.faulting_module = clean(&data[3], sanitize);
        event.module_version = data[4].trim().to_string();
        event.exception_code = data[6].trim().to_lowercase();
        let offset = data[7].trim();
        if FAULT_OFFSET_RE.is_match(offset) {
            event.fault_offset = match u64::from_str_radix(offset, 16) {
                Ok(v) => format!("0x{v:x}"),
                Err(_) => clean(offset, sanitize),
            };
        } else {
            event.fault_offset = clean(offset, sanitize);
        }
        if data.len() > 10 {
            event.application_path = clean(&data[10], sanitize);
        }
        event.summary = format!(
            "{} faulting module {} + {} ({})",
            if event.application.is_empty() { "?" } else { &event.application },
            if event.faulting_module.is_empty() { "?" } else { &event.faulting_module },
            if event.fault_offset.is_empty() { "?" } else { &event.fault_offset },
            if event.exception_code.is_empty() { "?" } else { &event.exception_code }
        );
    } else {
        let joined = data.join("\n");
        let first = joined.lines().map(|l| l.trim()).find(|l| !l.is_empty()).unwrap_or("");
        let cleaned = clean(first, sanitize);
        event.summary = cleaned.chars().take(160).collect();
    }
    Some(event)
}

pub fn parse_events_xml(xml_text: &str, sanitize: bool) -> Result<Vec<WindowsEvent>, String> {
    if xml_text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut events: Vec<WindowsEvent> = Vec::new();
    let chunks: Vec<&str> = EVENT_FRAGMENT_RE.find_iter(xml_text).map(|m| m.as_str()).collect();
    if chunks.is_empty() {
        let trimmed = xml_text.trim();
        if trimmed.contains("<Events") || trimmed.ends_with("/>") {
            return Ok(Vec::new());
        }
        return Err("not valid event XML: no <Event> elements found".to_string());
    }
    for chunk in chunks {
        if let Some(event) = parse_event(chunk, sanitize) {
            events.push(event);
        }
    }
    events.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
    Ok(events)
}

pub fn load_events_xml(path: &Path, sanitize: bool) -> Result<Vec<WindowsEvent>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("cannot read events XML {}: {e}", path.display()))?;
    let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    let text = String::from_utf8_lossy(raw);
    parse_events_xml(&text, sanitize)
}

pub fn query_windows_events(sanitize: bool) -> Result<Vec<WindowsEvent>, String> {
    if !cfg!(windows) {
        return Err("--events (live query) is only available on Windows; export events with 'wevtutil qe Application /f:xml' and pass --events-xml instead".to_string());
    }
    let query = "*[System[(EventID=1026 or EventID=1000)]]";
    let output = std::process::Command::new("wevtutil")
        .args(["qe", "Application", &format!("/q:{query}"), "/f:xml", "/rd:true", "/c:1000"])
        .output()
        .map_err(|e| format!("wevtutil query failed: {e}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "wevtutil query failed (exit {}): {}",
            output.status.code().unwrap_or(-1),
            detail.trim().chars().take(200).collect::<String>()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut events = parse_events_xml(&text, sanitize)?;
    // Display driver resets (TDR) live in the System channel as Display 4101 / nvlddmkm / amdkmdag.
    let gpu = std::process::Command::new("wevtutil")
        .args([
            "qe",
            "System",
            "/q:*[System[(EventID=4101)]]",
            "/f:xml",
            "/rd:true",
            "/c:200",
        ])
        .output();
    if let Ok(out) = gpu {
        if out.status.success() {
            let gpu_text = String::from_utf8_lossy(&out.stdout);
            if let Ok(gpu_events) = parse_events_xml(&gpu_text, sanitize) {
                events.extend(gpu_events);
            }
        }
    }
    Ok(events)
}

pub fn collect_events(
    use_live: bool,
    xml_paths: &[String],
    sanitize: bool,
) -> Result<Vec<WindowsEvent>, String> {
    let mut events: Vec<WindowsEvent> = Vec::new();
    if use_live {
        events.extend(query_windows_events(sanitize)?);
    }
    for path in xml_paths {
        events.extend(load_events_xml(Path::new(path), sanitize)?);
    }
    let mut seen: HashSet<(String, i64, String, String, String)> = HashSet::new();
    let mut unique: Vec<WindowsEvent> = Vec::new();
    for event in events {
        let key = (
            event.provider.clone(),
            event.event_id,
            event.timestamp_utc.clone(),
            event.application.clone(),
            event.faulting_module.clone(),
        );
        if seen.insert(key) {
            unique.push(event);
        }
    }
    unique.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
    Ok(unique)
}

/// Display-driver reset (TDR) events: System channel `Display` 4101 or any event whose text names
/// a stopped-responding display driver. These are system-wide (no application name), so they are
/// matched by time window only.
pub fn is_gpu_event(event: &WindowsEvent) -> bool {
    let text = format!("{} {} {}", event.provider, event.description, event.summary).to_lowercase();
    let provider_text = format!("{} {}", event.provider, event.description).to_lowercase();
    (event.event_id == 4101
        && (provider_text.contains("display")
            || provider_text.contains("nvlddmkm")
            || provider_text.contains("amdkmdag")
            || provider_text.contains("igfx")
            || provider_text.contains("dxgkrnl")))
        || text.contains("display driver stopped responding")
        || text.contains("display driver has stopped working")
        || text.contains("video tdr failure")
        || text.contains("video hardware error")
}

pub fn is_crash_event(event: &WindowsEvent) -> bool {
    (event.provider == ".NET Runtime" && event.event_id == 1026 && !event.stack.is_empty())
        || (event.provider == "Application Error"
            && event.event_id == 1000
            && !event.faulting_module.is_empty())
        || is_gpu_event(event)
}

pub fn describe_event(event: &WindowsEvent) -> String {
    if event.provider == ".NET Runtime" && event.event_id == 1026 {
        let top = event
            .stack
            .first()
            .cloned()
            .unwrap_or_else(|| "unknown frame".to_string())
            .replace('*', "")
            .replace('`', "'");
        return format!(
            ".NET Runtime 1026 at {}: application {}, unhandled exception, {} stack frame(s); top: {top}",
            event.timestamp_utc,
            if event.application.is_empty() { "?" } else { &event.application },
            event.stack.len()
        );
    }
    if event.provider == "Application Error" && event.event_id == 1000 {
        return format!(
            "Application Error 1000 at {}: application {}, faulting module {} + {} ({})",
            event.timestamp_utc,
            if event.application.is_empty() { "?" } else { &event.application },
            if event.faulting_module.is_empty() { "?" } else { &event.faulting_module },
            if event.fault_offset.is_empty() { "?" } else { &event.fault_offset },
            if event.exception_code.is_empty() { "?" } else { &event.exception_code }
        );
    }
    format!("{} {} at {}: {}", event.provider, event.event_id, event.timestamp_utc, event.summary)
}

pub fn select_matching_events(
    events: &[WindowsEvent],
    end_utc: f64,
    game: &str,
    window_minutes: f64,
    grace_before_seconds: f64,
) -> Vec<WindowsEvent> {
    let delta = window_minutes * 60.0;
    let grace = grace_before_seconds;
    let game_prefix = game.trim().to_lowercase();
    let mut matched: Vec<WindowsEvent> = Vec::new();
    for event in events {
        if !is_crash_event(event) {
            continue;
        }
        let Some(event_dt) = parse_utc_timestamp(&event.timestamp_utc) else {
            continue;
        };
        if event_dt > end_utc + delta || event_dt < end_utc - grace {
            continue;
        }
        if !is_gpu_event(event) {
            let app = event.application.to_lowercase();
            if !game_prefix.is_empty() {
                if !app.starts_with(&game_prefix) {
                    continue;
                }
            } else if app.is_empty() {
                continue;
            }
        }
        matched.push(event.clone());
    }
    matched.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
    matched
}

pub fn attach_windows_events(
    result: &mut AnalysisResult,
    events: &[WindowsEvent],
    window_minutes: f64,
    reference_utc: Option<f64>,
    grace_before_seconds: f64,
) -> Vec<WindowsEvent> {
    let end_utc = match reference_utc {
        Some(v) => Some(v),
        None => parse_log_end_utc(result.meta.last_timestamp.as_deref()),
    };
    let Some(end_utc) = end_utc else {
        result.windows_events = Vec::new();
        return Vec::new();
    };
    let matched = select_matching_events(
        events,
        end_utc,
        &result.environment.game,
        window_minutes,
        grace_before_seconds,
    );
    result.windows_events = matched.clone();
    if matched.is_empty() {
        return matched;
    }
    for warning in result.warnings.iter_mut() {
        if warning.contains("Check the Windows Application event log") {
            *warning = warning.replace(
                "Check the Windows Application event log (.NET Runtime / Application Error) for an unhandled exception stack.",
                "Matching Windows event evidence is attached (see Windows events).",
            );
        }
    }
    for event in &matched {
        if is_crash_event(event) {
            result.warnings.push(format!("Windows event evidence: {}", describe_event(event)));
        }
    }
    matched
}
