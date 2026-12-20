//! REFramework log parser (port of the Python reference parser).
use crate::minidump::{correlate_log_and_dump, parse_minidump_file};
use crate::models::*;
use crate::sanitize::sanitize_text;
use crate::sidecar::load_sidecar;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::LazyLock;

static LOG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\]\s+\[REFramework\]\s+\[([A-Za-z]+)\]\s?(.*)$").unwrap()
});
static REGISTER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(RIP \(exception record\)|RIP|RSP|RBP|RAX|RBX|RCX|RDX|RSI|RDI|R8|R9|R10|R11|R12|R13|R14|R15|EFLAGS|CS|DS|ES|FS|GS|SS):\s*([0-9A-Fa-f]+)\s*$").unwrap()
});
static TDB_IN_STACK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[TDB: ([^\]]+)\]").unwrap());
static TDB_TRAIL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s*\[TDB: [^\]]+\]\s*$").unwrap());
// Two shapes: the original `(repeat; ...)` line and the PR #1921 one `(caller <hex>, repeat <n>; ...)`.
static SUPPRESSED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^VMContext: Access violation at RIP ([0-9A-Fa-f]+)\s+\((?:caller ([0-9A-Fa-f]+), repeat (\d+)|repeat); suppressing duplicate register/callstack dump\)").unwrap()
});
static SCRIPT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[ScriptState\] Running script (.+)$").unwrap());
static EXCEPTION_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Exception name:\s*(.+)$").unwrap());
static EXCEPTION_CODE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Exception occurred:\s*([0-9A-Fa-f]+)").unwrap());
static RFTEST_EVENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\[Plugin\]\s+)?\[rftest\]\s+(\S+):\s+(PASS|FAIL|SKIP|DONE)\s+(.*)$").unwrap()
});
static RFTEST_DONE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^pass=(\d+)\s+fail=(\d+)\s+skip=(\d+)\b").unwrap());
static HEADER_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(Commit hash|Tag|Branch|Build date|Build time|Commits past tag|Game name|Game Module Addr|Game Module Size|Current game path):\s?(.*)$").unwrap()
});
static TDB_VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[VM::update_pointers\] TDB Version:\s*(.+)$").unwrap());
static OS_MAJOR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^Major Version:\s*(\S+)").unwrap());
static OS_MINOR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^Minor Version:\s*(\S+)").unwrap());
static OS_BUILD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^Build Number:\s*(\S+)").unwrap());
static PLUGIN_LOADED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[PluginLoader\] Loaded (.+)$").unwrap());
static PLUGIN_SKIPPING_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[PluginLoader\] Skipping\s+(.+)$").unwrap());
static PLUGIN_REQUIRES_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[PluginLoader\] (\S+) requires version (.+)$").unwrap());
static PLUGIN_INIT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[PluginLoader\] Initializing (.+?)\.\.\.$").unwrap());
static MODULE_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Module:\s*([0-9A-Fa-f]+)\s+(.+)$").unwrap());
static REGISTER_LIKE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9 ()]{1,24}:\s*(?:0x)?[0-9A-Fa-f]+\s*$").unwrap()
});
static PURE_NUMBER_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+$").unwrap());
static TAG_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\[([^\[\]]+)\]\s*").unwrap());
static TAG_DIGITS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r":\d+$").unwrap());
static HEX_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b0x[0-9a-fA-F]+\b").unwrap());
static DIGIT_RUN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+").unwrap());
static NOISE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\[IntegrityCheckBypass\]: Could not find (?:sussy_constant usage!|sussy_result_[2-4]!|conditional_jmp, trying fallback\.|unique_instruction!|stack destroyer!)$").unwrap()
});

const INVOKE_PREFIX: &str = "Exception thrown in REMethodDefinition::invoke for ";
const INTERNAL_INVOKE_PREFIX: &str =
    "Internal game exception thrown in REMethodDefinition::invoke for ";
const EVENT_STRUCTURAL_PREFIXES: [&str; 6] = [
    "Call stack:",
    "Attempting to write dump",
    "Exception occurred:",
    "Exception name:",
    "Module: ",
    "VMContext:",
];
const HEX_SENTINEL: &str = "\u{0}HEX\u{0}";

pub fn kind_label(kind: &str) -> &'static str {
    match kind {
        "invoke" => "invoke (translator)",
        "global_crash" => "global unhandled exception",
        "other" => "other / unclassified",
        _ => "other / unclassified",
    }
}

pub fn format_hex(value: &str) -> String {
    if value.is_empty() || value == "unknown" {
        return "unknown".to_string();
    }
    if value.to_lowercase().starts_with("0x") {
        value.to_string()
    } else {
        format!("0x{value}")
    }
}

#[derive(Debug, Clone)]
struct Line {
    raw: String,
    ts: Option<String>,
    dt: Option<f64>,
    level: Option<String>,
    msg: String,
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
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

fn parse_ts(value: &str) -> Option<f64> {
    let b = value.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let _ = is_leap(0);
    let num = |a: usize, c: usize| -> Option<i64> { value.get(a..c)?.parse::<i64>().ok() };
    if b[4] != b'-' || b[7] != b'-' || b[10] != b' ' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, s) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let mut frac = 0f64;
    if b.len() > 19 {
        if b[19] != b'.' {
            return None;
        }
        let digits: String = value[20..].chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() || digits.len() != value.len() - 20 {
            return None;
        }
        let scale = 10f64.powi(digits.len() as i32);
        frac = digits.parse::<f64>().ok()? / scale;
    }
    let days = days_from_civil(y, mo, d);
    Some(days as f64 * 86400.0 + (h * 3600 + mi * 60 + s) as f64 + frac)
}

fn round_n(value: f64, digits: i32) -> f64 {
    let factor = 10f64.powi(digits);
    (value * factor).round() / factor
}

fn parse_records(raw_lines: &[String]) -> Vec<Line> {
    let mut records = Vec::with_capacity(raw_lines.len());
    for raw in raw_lines {
        if let Some(caps) = LOG_RE.captures(raw) {
            let ts = caps.get(1).unwrap().as_str().to_string();
            let dt = parse_ts(&ts);
            records.push(Line {
                raw: raw.clone(),
                ts: Some(ts),
                dt,
                level: Some(caps.get(2).unwrap().as_str().to_string()),
                msg: caps.get(3).unwrap().as_str().trim().to_string(),
            });
        } else {
            records.push(Line {
                raw: raw.clone(),
                ts: None,
                dt: None,
                level: None,
                msg: String::new(),
            });
        }
    }
    records
}

fn strip_tdb(symbol: &str) -> String {
    let stripped = TDB_TRAIL_RE.replace(symbol, "");
    stripped.trim().to_string()
}

fn extract_frames(stack_lines: &[String], limit: usize) -> Vec<String> {
    // Frames without a [TDB: ...] annotation are nearest exports / stack-scan
    // symbols, not verified method names: label them explicitly.
    let mut frames: Vec<String> = Vec::new();
    let mut symbol: Option<(String, bool)> = None;
    for line in stack_lines {
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with("  ") {
            if let Some((sym, had_tdb)) = symbol.take() {
                let module = line.trim().to_string();
                let label = if had_tdb {
                    sym
                } else {
                    format!("{sym} [nearest export, no TDB]")
                };
                frames.push(format!("{label} ({module})"));
                if frames.len() >= limit {
                    break;
                }
            }
        } else if line.starts_with(' ') {
            let raw = line.trim();
            let had_tdb = TDB_TRAIL_RE.is_match(raw);
            symbol = Some((strip_tdb(raw), had_tdb));
        }
    }
    frames
}

fn register_block_before(records: &[Line], index: usize) -> BTreeMap<String, String> {
    let mut registers: BTreeMap<String, String> = BTreeMap::new();
    let mut k = index as i64 - 1;
    while k >= 0 && index as i64 - k <= 80 {
        let rec = &records[k as usize];
        if rec.ts.is_none() {
            k -= 1;
            continue;
        }
        let Some(caps) = REGISTER_RE.captures(rec.msg.trim()) else {
            break;
        };
        let name = caps.get(1).unwrap().as_str().to_string();
        let value = caps.get(2).unwrap().as_str().to_string();
        registers.entry(name).or_insert(value);
        k -= 1;
    }
    registers
}

fn rip_from_registers(registers: &BTreeMap<String, String>) -> String {
    registers
        .get("RIP")
        .or_else(|| registers.get("RIP (exception record)"))
        .map(|v| v.to_lowercase())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn analyze_block(
    records: &[Line],
    index: usize,
    sanitize: bool,
) -> (String, String, String, Vec<String>, BTreeMap<String, String>, usize) {
    let mut j = index + 1;
    let mut kind = "other";
    while j < records.len() {
        let rec = &records[j];
        if rec.ts.is_some() {
            let msg = rec.msg.trim();
            if msg == "Call stack:" {
                break;
            }
            if msg.starts_with(INVOKE_PREFIX) {
                kind = "invoke";
                break;
            }
            if msg.contains("Attempting to write dump") {
                kind = "global_crash";
                break;
            }
            if msg.starts_with(INTERNAL_INVOKE_PREFIX) {
                break;
            }
        }
        j += 1;
    }
    if kind == "other" {
        let start = index.saturating_sub(60);
        let lookback: Vec<&str> = records[start..index]
            .iter()
            .filter(|r| r.ts.is_some())
            .map(|r| r.msg.as_str())
            .collect();
        let tail = if lookback.len() > 45 {
            &lookback[lookback.len() - 45..]
        } else {
            &lookback[..]
        };
        if tail.iter().any(|m| m.starts_with("Exception occurred:")) {
            kind = "global_crash";
        }
    }
    let stack_raw: Vec<String> = records[index + 1..j]
        .iter()
        .map(|r| r.raw.clone())
        .collect();
    let block_text = stack_raw.join("\n");
    let tdb_names: Vec<String> = TDB_IN_STACK_RE
        .captures_iter(&block_text)
        .map(|c| c.get(1).unwrap().as_str().to_string())
        .collect();
    let mut frames = extract_frames(&stack_raw, 12);
    if sanitize {
        frames = frames.iter().map(|f| sanitize_text(f)).collect();
    }
    let method = if let Some(first) = tdb_names.first() {
        first.trim().to_string()
    } else if let Some(first) = frames.first() {
        let sym = first.split(" (").next().unwrap_or("").trim().to_string();
        if sym.is_empty() {
            "unknown".to_string()
        } else {
            sym
        }
    } else {
        "unknown".to_string()
    };
    let registers = register_block_before(records, index);
    let rip = rip_from_registers(&registers);
    (
        kind.to_string(),
        rip,
        method,
        frames,
        registers,
        j - index,
    )
}

fn normalize_numbers(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut last = 0usize;
    let mut byte_pos = 0usize;
    // operate on char indices mapped to byte ranges
    let byte_offsets: Vec<usize> = {
        let mut v = Vec::with_capacity(chars.len() + 1);
        let mut p = 0;
        for c in &chars {
            v.push(p);
            p += c.len_utf8();
        }
        v.push(p);
        v
    };
    for m in DIGIT_RUN_RE.find_iter(text) {
        let run = m.as_str();
        // find char index of match start/end
        let start_char = chars.iter().take_while(|_| false).count(); // placeholder
        let _ = start_char;
        let start_byte = m.start();
        let end_byte = m.end();
        let start_idx = byte_offsets.binary_search(&start_byte).unwrap_or(0);
        let end_idx = byte_offsets.binary_search(&end_byte).unwrap_or(chars.len());
        let _ = last;
        let _ = byte_pos;
        out.push_str(&text[last..start_byte]);
        let mut keep = run.len() == 1;
        if keep {
            let before = if start_idx > 0 { Some(chars[start_idx - 1]) } else { None };
            let after = if end_idx < chars.len() { Some(chars[end_idx]) } else { None };
            let alpha_adjacent = |c: Option<char>| c.map(|c| c.is_alphabetic()).unwrap_or(false);
            if !(alpha_adjacent(before) || alpha_adjacent(after)) {
                keep = false;
            }
        }
        if keep {
            out.push_str(run);
        } else {
            out.push('N');
        }
        last = end_byte;
        byte_pos = end_byte;
    }
    out.push_str(&text[last..]);
    out
}

fn event_component_body(msg: &str) -> (String, String) {
    let mut tags: Vec<String> = Vec::new();
    let mut rest = msg.to_string();
    while tags.len() < 3 {
        let Some(caps) = TAG_PREFIX_RE.captures(&rest) else {
            break;
        };
        let whole = caps.get(0).unwrap();
        let tag = TAG_DIGITS_RE.replace(caps.get(1).unwrap().as_str().trim(), "").to_string();
        if tag.is_empty() {
            break;
        }
        tags.push(tag);
        rest = rest[whole.end()..]
            .trim_start_matches([' ', ':', '-'])
            .trim()
            .to_string();
    }
    if !tags.is_empty() {
        let body = if rest.is_empty() { msg.to_string() } else { rest };
        if tags[0].to_lowercase() == "plugin" && tags.len() > 1 {
            return (tags[1].clone(), body);
        }
        return (tags[0].clone(), body);
    }
    ("general".to_string(), msg.to_string())
}

fn clip_ws(text: &str, limit: usize) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= limit {
        return collapsed;
    }
    let prefix: String = collapsed.chars().take(limit.saturating_sub(3)).collect();
    format!("{}...", prefix.trim_end())
}

#[derive(Default)]
struct EnvState {
    commit: String,
    tag: String,
    branch: String,
    build_date: String,
    build_time: String,
    commits_past_tag: String,
    game: String,
    game_module_base: String,
    game_module_size: String,
    game_path: String,
    tdb_version: String,
    os_major: String,
    os_minor: String,
    os_build: String,
}

struct PluginEntry {
    info: PluginInfo,
}

#[derive(Default)]
struct EventState {
    component: String,
    signature: String,
    level: String,
    count: usize,
    example: String,
    first: Option<String>,
    last: Option<String>,
    is_noise: bool,
}

#[derive(Default)]
struct SuiteState {
    suite: String,
    done_pass: Option<i64>,
    done_fail: Option<i64>,
    done_skip: Option<i64>,
    done_snapshots: usize,
    pending_resolved: usize,
    cases: Vec<TestCase>,
    case_index: HashMap<String, usize>,
}

fn plugin_entry<'a>(
    plugins: &'a mut Vec<PluginEntry>,
    index: &mut HashMap<String, usize>,
    name: &str,
    sanitize: bool,
) -> &'a mut PluginEntry {
    let display = if sanitize { sanitize_text(name) } else { name.to_string() };
    let mut key = name.to_lowercase();
    if key.ends_with(".dll") {
        key.truncate(key.len() - 4);
    }
    if !index.contains_key(&key) {
        index.insert(key.clone(), plugins.len());
        plugins.push(PluginEntry {
            info: PluginInfo {
                name: display.clone(),
                ..Default::default()
            },
        });
    }
    let pos = index[&key];
    if display.contains('.') && !plugins[pos].info.name.contains('.') {
        plugins[pos].info.name = display;
    }
    &mut plugins[pos]
}

fn record_environment(
    msg: &str,
    env: &mut EnvState,
    plugins: &mut Vec<PluginEntry>,
    plugin_index: &mut HashMap<String, usize>,
    duplicate_plugins: &mut Vec<DuplicatePlugin>,
    sanitize: bool,
) {
    if let Some(caps) = HEADER_FIELD_RE.captures(msg) {
        let field = caps.get(1).unwrap().as_str();
        let mut value = caps.get(2).unwrap().as_str().trim().to_string();
        if !value.is_empty() {
            let slot: &mut String = match field {
                "Commit hash" => &mut env.commit,
                "Tag" => &mut env.tag,
                "Branch" => &mut env.branch,
                "Build date" => &mut env.build_date,
                "Build time" => &mut env.build_time,
                "Commits past tag" => &mut env.commits_past_tag,
                "Game name" => &mut env.game,
                "Game Module Addr" => &mut env.game_module_base,
                "Game Module Size" => &mut env.game_module_size,
                "Current game path" => &mut env.game_path,
                _ => &mut env.commit,
            };
            if slot.is_empty() {
                if sanitize && field == "Current game path" {
                    value = sanitize_text(&value);
                }
                *slot = value;
            }
        }
        return;
    }
    if let Some(caps) = TDB_VERSION_RE.captures(msg) {
        if env.tdb_version.is_empty() {
            env.tdb_version = caps.get(1).unwrap().as_str().trim().to_string();
        }
        return;
    }
    if let Some(caps) = PLUGIN_LOADED_RE.captures(msg) {
        let path = caps.get(1).unwrap().as_str().trim().to_string();
        let base = path.rsplit(['\\', '/']).next().unwrap_or(&path);
        let display_path = if sanitize { sanitize_text(&path) } else { path.clone() };
        let entry = plugin_entry(plugins, plugin_index, base, sanitize);
        // The same plugin filename loaded again from a different folder = duplicate copy.
        if entry.info.status == "loaded" && !entry.info.path.is_empty() && !entry.info.path.eq_ignore_ascii_case(&display_path) {
            let old = entry.info.path.clone();
            if let Some(dup) = duplicate_plugins.iter_mut().find(|d| d.name.eq_ignore_ascii_case(base)) {
                if !dup.paths.iter().any(|p| p.eq_ignore_ascii_case(&old)) {
                    dup.paths.push(old);
                }
                if !dup.paths.iter().any(|p| p.eq_ignore_ascii_case(&display_path)) {
                    dup.paths.push(display_path.clone());
                }
            } else {
                duplicate_plugins.push(DuplicatePlugin {
                    name: base.to_string(),
                    paths: vec![old, display_path.clone()],
                });
            }
        }
        entry.info.path = display_path;
        entry.info.status = "loaded".to_string();
        return;
    }
    if let Some(caps) = PLUGIN_SKIPPING_RE.captures(msg) {
        let rest = caps.get(1).unwrap().as_str().trim();
        let (path, reason) = match rest.rsplit_once(": ") {
            Some((p, r)) => (p.trim(), r.trim()),
            None => (rest, ""),
        };
        let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
        let entry = plugin_entry(plugins, plugin_index, base, sanitize);
        entry.info.path = if sanitize { sanitize_text(path) } else { path.to_string() };
        entry.info.status = "skipped".to_string();
        entry.info.detail = if sanitize { sanitize_text(reason) } else { reason.to_string() };
        return;
    }
    if let Some(caps) = PLUGIN_REQUIRES_RE.captures(msg) {
        let name = caps.get(1).unwrap().as_str().to_string();
        let version = caps.get(2).unwrap().as_str().trim().to_string();
        plugin_entry(plugins, plugin_index, &name, sanitize).info.required_version = version;
        return;
    }
    if let Some(caps) = PLUGIN_INIT_RE.captures(msg) {
        let name = caps.get(1).unwrap().as_str().trim().to_string();
        let _ = plugin_entry(plugins, plugin_index, &name, sanitize);
        return;
    }
    if let Some(caps) = OS_MAJOR_RE.captures(msg) {
        if env.os_major.is_empty() {
            env.os_major = caps.get(1).unwrap().as_str().to_string();
        }
        return;
    }
    if let Some(caps) = OS_MINOR_RE.captures(msg) {
        if env.os_minor.is_empty() {
            env.os_minor = caps.get(1).unwrap().as_str().to_string();
        }
        return;
    }
    if let Some(caps) = OS_BUILD_RE.captures(msg) {
        if env.os_build.is_empty() {
            env.os_build = caps.get(1).unwrap().as_str().to_string();
        }
    }
}

fn record_event(
    msg: &str,
    level: &str,
    ts: &str,
    groups: &mut Vec<EventState>,
    index: &mut HashMap<(String, String, String), usize>,
    sanitize: bool,
) {
    let lvl = if level.starts_with("warn") { "warning" } else { "error" };
    if msg.is_empty() || PURE_NUMBER_RE.is_match(msg) || REGISTER_LIKE_RE.is_match(msg) {
        return;
    }
    if EVENT_STRUCTURAL_PREFIXES.iter().any(|p| msg.starts_with(p)) {
        return;
    }
    if msg.starts_with("[PluginLoader] ")
        && (PLUGIN_LOADED_RE.is_match(msg)
            || PLUGIN_SKIPPING_RE.is_match(msg)
            || PLUGIN_REQUIRES_RE.is_match(msg)
            || PLUGIN_INIT_RE.is_match(msg))
    {
        return;
    }
    let is_noise = NOISE_RE.is_match(msg);
    let (mut component, body) = event_component_body(msg);
    let normalized = HEX_TOKEN_RE.replace_all(&body, HEX_SENTINEL);
    let normalized = normalize_numbers(&normalized);
    let collapsed = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
    let replaced = collapsed.replace(HEX_SENTINEL, "0xADDR");
    let mut signature: String = replaced.chars().take(160).collect();
    if signature.is_empty() {
        signature = "(empty)".to_string();
    }
    let mut example: String = msg
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(300)
        .collect();
    if sanitize {
        component = sanitize_text(&component);
        signature = sanitize_text(&signature);
        example = sanitize_text(&example);
    }
    let key = (component.to_lowercase(), signature.clone(), lvl.to_string());
    if let Some(&pos) = index.get(&key) {
        let g = &mut groups[pos];
        g.count += 1;
        g.last = Some(ts.to_string());
    } else {
        index.insert(key, groups.len());
        groups.push(EventState {
            component,
            signature,
            level: lvl.to_string(),
            count: 1,
            example,
            first: Some(ts.to_string()),
            last: Some(ts.to_string()),
            is_noise,
        });
    }
}

/// True when a failing test failed because a `tests/plugin` helper (`rftest_*`) was not registered: a stale or
/// missing `rftest_plugin.dll`, or the `plugin` suite was not installed for the run.
pub fn is_helper_missing_detail(detail: &str) -> bool {
    let d = detail.to_lowercase();
    if !d.contains("rftest_") {
        return false;
    }
    let not_registered = d.contains("registered by tests/plugin's rftest_plugin.dll")
        && (d.contains("got nil") || d.contains("got false") || d.contains("not registered"));
    let missing = d.contains("is missing") && (d.contains("got nil") || d.contains("got false"));
    let plugin_suite = d.contains("the plugin suite registers") && (d.contains("got nil") || d.contains("got false"));
    not_registered || missing || plugin_suite
}

pub fn is_run_incomplete_detail(detail: &str) -> bool {
    let d = detail.to_lowercase();
    d.contains("at shutdown: not run")
        || d.contains("game exited without running the terminatscene entry")
        || d.contains("did not reach terminatscene")
}

/// Classify test-run problems from the suite results: helper-missing failures, tests cut off by an early exit,
/// and SKIPs that are expected because the game's TDB version does not have the feature under test.
pub fn collect_test_anomalies(suites: &[TestSuiteResult]) -> Vec<TestAnomaly> {
    let mut out: Vec<TestAnomaly> = Vec::new();
    for suite in suites {
        let mut helper: Vec<&TestCase> = Vec::new();
        let mut incomplete: Vec<&TestCase> = Vec::new();
        let mut expected_skip: Vec<&TestCase> = Vec::new();
        let mut unexplained_skip: Vec<&TestCase> = Vec::new();
        for case in &suite.tests {
            let detail_l = case.detail.trim().to_lowercase();
            match case.status.as_str() {
                "FAIL" if is_helper_missing_detail(&case.detail) => helper.push(case),
                "FAIL" | "PENDING" if is_run_incomplete_detail(&case.detail) => incomplete.push(case),
                "SKIP" => {
                    if detail_l.contains("this game is tdb ") {
                        expected_skip.push(case);
                    } else if case.detail.trim().len() < 8
                        || matches!(detail_l.as_str(), "skip" | "skipped" | "n/a" | "none" | "todo" | "-")
                    {
                        unexplained_skip.push(case);
                    }
                }
                _ => {}
            }
        }
        let names = |cases: &[&TestCase]| -> String {
            cases.iter().take(3).map(|c| c.name.clone()).collect::<Vec<_>>().join("; ")
        };
        if !helper.is_empty() {
            out.push(TestAnomaly {
                kind: "helper-missing".to_string(),
                suite: suite.suite.clone(),
                count: helper.len(),
                detail: format!(
                    "{} test(s) failed because tests/plugin helpers (rftest_*) were not registered (stale or missing rftest_plugin.dll, or the plugin suite was not installed): {}{}",
                    helper.len(),
                    names(&helper),
                    helper.first().map(|c| format!(" [{}]", c.detail)).unwrap_or_default()
                ),
            });
        }
        if !incomplete.is_empty() {
            out.push(TestAnomaly {
                kind: "run-incomplete".to_string(),
                suite: suite.suite.clone(),
                count: incomplete.len(),
                detail: format!(
                    "{} test(s) did not finish because the run ended before shutdown (no TerminateScene entry): {}",
                    incomplete.len(),
                    names(&incomplete)
                ),
            });
        }
        if !expected_skip.is_empty() {
            out.push(TestAnomaly {
                kind: "expected-skip".to_string(),
                suite: suite.suite.clone(),
                count: expected_skip.len(),
                detail: format!(
                    "{} SKIP(s) because this game's TDB does not have the feature under test: {} [{}]",
                    expected_skip.len(),
                    names(&expected_skip),
                    expected_skip.first().map(|c| c.detail.clone()).unwrap_or_default()
                ),
            });
        }
        if !unexplained_skip.is_empty() {
            out.push(TestAnomaly {
                kind: "skip-unexplained".to_string(),
                suite: suite.suite.clone(),
                count: unexplained_skip.len(),
                detail: format!(
                    "{} SKIP(s) without a reason (tests/TESTING.md: a SKIP must say what this game is missing): {}",
                    unexplained_skip.len(),
                    names(&unexplained_skip)
                ),
            });
        }
    }
    out
}

/// Adds one warning per test-run anomaly (deduplicated, since log and results-JSON passes can both reach here).
pub fn push_anomaly_warnings(result: &mut AnalysisResult) {
    for anomaly in &result.test_anomalies {
        let msg = match anomaly.kind.as_str() {
            "helper-missing" => format!(
                "Suite '{}': {} failing test(s) look like a test-run setup problem: tests/plugin helpers (rftest_*) were not registered (stale or missing rftest_plugin.dll, or the plugin suite was not installed). Rebuild tests/plugin and rerun with the plugin suite.",
                anomaly.suite, anomaly.count
            ),
            "run-incomplete" => format!(
                "Suite '{}': {} test(s) did not finish because the game exited without running its TerminateScene entry; the run is incomplete.",
                anomaly.suite, anomaly.count
            ),
            "run-crashed" => format!(
                "{} Treat this run as incomplete.",
                anomaly.detail.trim()
            ),
            _ => continue,
        };
        if !result.warnings.contains(&msg) {
            result.warnings.push(msg);
        }
    }
}

pub fn analyze_bytes(
    data: &[u8],
    source_name: &str,
    source_path: &str,
    sanitize: bool,
) -> AnalysisResult {
    let text = {
        let raw = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
        String::from_utf8_lossy(raw).into_owned()
    };
    let raw_lines: Vec<String> = text.lines().map(|s| s.to_string()).collect();
    let records = parse_records(&raw_lines);

    let ref_records: Vec<&Line> = records.iter().filter(|r| r.ts.is_some()).collect();
    let mut levels: BTreeMap<String, usize> = BTreeMap::new();
    for r in &ref_records {
        if let Some(level) = &r.level {
            *levels.entry(level.clone()).or_insert(0) += 1;
        }
    }
    let info_records: Vec<&Line> = ref_records.iter().copied().filter(|r| r.level.as_deref() == Some("info")).collect();
    let timed: Vec<&Line> = ref_records.iter().copied().filter(|r| r.dt.is_some()).collect();
    let first = timed.first().copied();
    let last = timed.last().copied();
    let duration = match (first, last) {
        (Some(f), Some(l)) => match (f.dt, l.dt) {
            (Some(a), Some(b)) => Some(round_n(b - a, 3)),
            _ => None,
        },
        _ => None,
    };
    let mut digest = Sha256::new();
    digest.update(data);
    let meta = LogMeta {
        source_path: if sanitize { sanitize_text(source_path) } else { source_path.to_string() },
        source_name: source_name.to_string(),
        sha256: format!("{:x}", digest.finalize()),
        size_bytes: data.len() as u64,
        total_lines: raw_lines.len(),
        non_empty_lines: raw_lines.iter().filter(|l| !l.trim().is_empty()).count(),
        reframework_lines: ref_records.len(),
        first_timestamp: first.and_then(|r| r.ts.clone()),
        last_timestamp: last.and_then(|r| r.ts.clone()),
        duration_seconds: duration,
        level_counts: levels,
        first_info_timestamp: info_records.first().and_then(|r| r.ts.clone()),
        last_info_timestamp: info_records.last().and_then(|r| r.ts.clone()),
        info_line_count: info_records.len(),
    };
    let mut result = AnalysisResult { meta, ..Default::default() };
    let mut warnings: Vec<String> = Vec::new();
    // Binary files (exe, dll, dump, archives) should say so instead of looking like an empty log.
    let head = &data[..data.len().min(65536)];
    let nul_count = head.iter().filter(|&&b| b == 0).count();
    let looks_binary = !head.is_empty() && nul_count * 100 > head.len();
    if looks_binary {
        warnings.push(
            "File looks binary (NUL bytes in the first 64 KB) - not a text log.".to_string(),
        );
    }
    if ref_records.is_empty() {
        warnings.push(
            "No [REFramework] log lines were found. This file does not look like a REFramework log, or the log is empty.".to_string(),
        );
    }

    let call_stack_indices: Vec<usize> = records
        .iter()
        .enumerate()
        .filter(|(_, r)| r.ts.is_some() && r.msg.trim() == "Call stack:")
        .map(|(i, _)| i)
        .collect();
    struct GroupState {
        kind: String,
        rip: String,
        method: String,
        count: usize,
        first: Option<String>,
        last: Option<String>,
        frames: Vec<String>,
        registers: BTreeMap<String, String>,
        spans: Vec<usize>,
    }
    let mut group_order: Vec<GroupState> = Vec::new();
    let mut group_index: HashMap<(String, String, String), usize> = HashMap::new();
    let mut invoke_spans: Vec<usize> = Vec::new();
    for &i in &call_stack_indices {
        let (kind, rip, method, frames, registers, span) = analyze_block(&records, i, sanitize);
        let key = (kind.clone(), rip.clone(), method.clone());
        let ts = records[i].ts.clone();
        let pos = match group_index.get(&key) {
            Some(&pos) => pos,
            None => {
                group_index.insert(key, group_order.len());
                group_order.push(GroupState {
                    kind, rip, method, count: 0, first: ts.clone(), last: ts.clone(),
                    frames, registers, spans: Vec::new(),
                });
                group_order.len() - 1
            }
        };
        let st = &mut group_order[pos];
        st.count += 1;
        st.last = ts;
        st.spans.push(span);
        if st.kind == "invoke" {
            invoke_spans.push(span);
        }
    }
    group_order.sort_by(|a, b| {
        (-(a.count as i64), &a.rip, &a.method).cmp(&(-(b.count as i64), &b.rip, &b.method))
    });
    let mut groups: Vec<FaultGroup> = Vec::new();
    for st in &group_order {
        let spans = &st.spans;
        let avg = if spans.is_empty() {
            0.0
        } else {
            round_n(spans.iter().sum::<usize>() as f64 / spans.len() as f64, 1)
        };
        groups.push(FaultGroup {
            kind: st.kind.clone(),
            rip: st.rip.clone(),
            method: st.method.clone(),
            count: st.count,
            first_seen: st.first.clone(),
            last_seen: st.last.clone(),
            sample_frames: st.frames.clone(),
            registers: st.registers.clone(),
            avg_block_lines: avg,
            min_block_lines: spans.iter().copied().min().unwrap_or(0),
            max_block_lines: spans.iter().copied().max().unwrap_or(0),
        });
    }
    result.call_stack_total = call_stack_indices.len();
    for g in &groups {
        *result.kind_counts.entry(g.kind.clone()).or_insert(0) += g.count;
    }
    result.fault_groups = groups;
    if !invoke_spans.is_empty() {
        let avg = round_n(invoke_spans.iter().sum::<usize>() as f64 / invoke_spans.len() as f64, 1);
        result.avg_invoke_block_lines = Some(avg);
        let mut sorted = invoke_spans.clone();
        sorted.sort_unstable();
        let n = sorted.len();
        let median = if n % 2 == 1 {
            sorted[n / 2] as f64
        } else {
            (sorted[n / 2 - 1] + sorted[n / 2]) as f64 / 2.0
        };
        result.median_invoke_block_lines = Some(round_n(median, 1));
    }

    let mut invoke_error_methods: HashMap<String, usize> = HashMap::new();
    let mut managed_types: HashMap<String, usize> = HashMap::new();
    // (rip, caller, suppressed lines, highest repeat number, first, last)
    let mut suppressed_order: Vec<(String, String, usize, usize, Option<String>, Option<String>)> = Vec::new();
    let mut suppressed_index: HashMap<(String, String), usize> = HashMap::new();
    let mut scripts_order: Vec<ScriptRun> = Vec::new();
    let mut script_index: HashMap<String, usize> = HashMap::new();
    let mut global_events: Vec<GlobalException> = Vec::new();
    let mut suites: Vec<SuiteState> = Vec::new();
    let mut suite_index: HashMap<String, usize> = HashMap::new();
    let mut env = EnvState::default();
    let mut plugins: Vec<PluginEntry> = Vec::new();
    let mut plugin_index: HashMap<String, usize> = HashMap::new();
    let mut duplicate_plugins: Vec<DuplicatePlugin> = Vec::new();
    let mut event_groups: Vec<EventState> = Vec::new();
    let mut event_index: HashMap<(String, String, String), usize> = HashMap::new();
    let mut vtable_restores: usize = 0;
    let mut skipped_fonts: Vec<String> = Vec::new();
    let mut job_restores: usize = 0;
    let mut job_restore_skips: usize = 0;
    let mut nt_protect_failures: usize = 0;

    for (idx, rec) in records.iter().enumerate() {
        if rec.ts.is_none() {
            continue;
        }
        let msg = rec.msg.trim().to_string();
        let ts = rec.ts.clone().unwrap();
        if msg.starts_with(INVOKE_PREFIX) {
            result.invoke_errors += 1;
            let method = msg[INVOKE_PREFIX.len()..].trim().to_string();
            *invoke_error_methods.entry(method).or_insert(0) += 1;
        } else if msg.starts_with(INTERNAL_INVOKE_PREFIX) {
            result.managed_exceptions += 1;
            let mut etype = "unknown".to_string();
            for nxt in records.iter().skip(idx + 1).take(2) {
                if nxt.ts.is_none() {
                    continue;
                }
                if let Some(caps) = EXCEPTION_NAME_RE.captures(nxt.msg.trim()) {
                    etype = caps.get(1).unwrap().as_str().trim().to_string();
                    break;
                }
            }
            *managed_types.entry(etype).or_insert(0) += 1;
        } else if msg.starts_with("VMContext: Caught exception") {
            result.vmcontext_caught += 1;
        } else if msg.starts_with("[rftest] ") || msg.starts_with("[Plugin] [rftest] ") {
            if let Some(caps) = RFTEST_EVENT_RE.captures(&msg) {
                let mut suite = caps.get(1).unwrap().as_str().to_string();
                let kind = caps.get(2).unwrap().as_str();
                let rest = caps.get(3).unwrap().as_str().trim().to_string();
                if sanitize {
                    suite = sanitize_text(&suite);
                }
                let pos = match suite_index.get(&suite) {
                    Some(&pos) => pos,
                    None => {
                        suite_index.insert(suite.clone(), suites.len());
                        suites.push(SuiteState { suite: suite.clone(), ..Default::default() });
                        suites.len() - 1
                    }
                };
                let st = &mut suites[pos];
                if kind == "DONE" {
                    if let Some(dm) = RFTEST_DONE_RE.captures(&rest) {
                        st.done_pass = dm.get(1).unwrap().as_str().parse::<i64>().ok();
                        st.done_fail = dm.get(2).unwrap().as_str().parse::<i64>().ok();
                        st.done_skip = dm.get(3).unwrap().as_str().parse::<i64>().ok();
                        st.done_snapshots += 1;
                    }
                } else {
                    let (mut name, mut detail) = match rest.split_once(" -- ") {
                        Some((n, d)) => (n.trim().to_string(), d.trim().to_string()),
                        None => (rest.trim().to_string(), String::new()),
                    };
                    if sanitize {
                        name = sanitize_text(&name);
                        detail = sanitize_text(&detail);
                    }
                    let status = if kind == "FAIL" && detail.starts_with("pending:") {
                        "PENDING"
                    } else {
                        kind
                    };
                    if let Some(&ci) = st.case_index.get(&name) {
                        let case = &mut st.cases[ci];
                        if case.status == "PENDING" && status == "PASS" {
                            st.pending_resolved += 1;
                        }
                        case.status = status.to_string();
                        case.detail = detail;
                    } else {
                        st.case_index.insert(name.clone(), st.cases.len());
                        st.cases.push(TestCase {
                            suite: suite.clone(),
                            name,
                            status: status.to_string(),
                            detail,
                        });
                    }
                }
            }
        } else {
            if let Some(caps) = SUPPRESSED_RE.captures(&msg) {
                let rip = caps.get(1).unwrap().as_str().to_lowercase();
                let caller = caps.get(2).map(|m| m.as_str().to_lowercase()).unwrap_or_default();
                let repeat = caps.get(3).and_then(|m| m.as_str().parse::<usize>().ok()).unwrap_or(0);
                let key = (rip, caller);
                if let Some(&pos) = suppressed_index.get(&key) {
                    let entry = &mut suppressed_order[pos];
                    entry.2 += 1;
                    entry.3 = entry.3.max(repeat);
                    entry.5 = Some(ts.clone());
                } else {
                    suppressed_index.insert(key.clone(), suppressed_order.len());
                    suppressed_order.push((key.0, key.1, 1, repeat, Some(ts.clone()), Some(ts.clone())));
                }
            }
            if let Some(caps) = SCRIPT_RE.captures(&msg) {
                let mut path = caps.get(1).unwrap().as_str().trim().to_string();
                if sanitize {
                    path = sanitize_text(&path);
                }
                if let Some(&pos) = script_index.get(&path) {
                    let entry = &mut scripts_order[pos];
                    entry.loads += 1;
                    entry.last_seen = Some(ts.clone());
                } else {
                    script_index.insert(path.clone(), scripts_order.len());
                    scripts_order.push(ScriptRun {
                        path,
                        first_seen: Some(ts.clone()),
                        last_seen: Some(ts.clone()),
                        loads: 1,
                    });
                }
            }
            if let Some(caps) = EXCEPTION_CODE_RE.captures(&msg) {
                let code = caps.get(1).unwrap().as_str().to_lowercase();
                let mut event_rip = "unknown".to_string();
                for nxt in records.iter().skip(idx + 1).take(5) {
                    if nxt.msg.is_empty() {
                        continue;
                    }
                    if let Some(rm) = REGISTER_RE.captures(nxt.msg.trim()) {
                        if rm.get(1).unwrap().as_str() == "RIP" {
                            event_rip = rm.get(2).unwrap().as_str().to_lowercase();
                            break;
                        }
                    }
                }
                let mut method = "unknown".to_string();
                for g in &result.fault_groups {
                    if g.kind == "global_crash" && g.rip == event_rip {
                        method = g.method.clone();
                        break;
                    }
                }
                let mut module_base = String::new();
                let mut module_path = String::new();
                for nxt in records.iter().skip(idx + 1).take(800) {
                    if nxt.ts.is_none() {
                        continue;
                    }
                    let nmsg = nxt.msg.trim();
                    if EXCEPTION_CODE_RE.is_match(nmsg) {
                        break;
                    }
                    if let Some(mm) = MODULE_LINE_RE.captures(nmsg) {
                        module_base = mm.get(1).unwrap().as_str().to_lowercase();
                        let mut path = mm.get(2).unwrap().as_str().trim().to_string();
                        if sanitize {
                            path = sanitize_text(&path);
                        }
                        module_path = path;
                        break;
                    }
                }
                global_events.push(GlobalException {
                    timestamp: Some(ts.clone()),
                    code,
                    rip: event_rip,
                    method,
                    module_base,
                    module_path,
                });
            }
            if let Some(level) = &rec.level {
                if level == "error" || level == "warning" || level == "warn" {
                    record_event(&msg, level, &ts, &mut event_groups, &mut event_index, sanitize);
                }
            }
            record_environment(&msg, &mut env, &mut plugins, &mut plugin_index, &mut duplicate_plugins, sanitize);
            if msg.starts_with("[REVTableHook] Restoring method ") {
                vtable_restores += 1;
            }
            if let Some(rest) = msg.strip_prefix("[REFrameworkConfig] Skipping font ") {
                let item = if sanitize { sanitize_text(rest.trim()) } else { rest.trim().to_string() };
                if !item.is_empty() && skipped_fonts.len() < 32 && !skipped_fonts.contains(&item) {
                    skipped_fonts.push(item);
                }
            }
            if msg.contains("Restored descriptor ") && msg.contains(" in job func validation") {
                job_restores += 1;
            }
            if msg.contains("Skipped stale restore") || (msg.contains("skipped stale restore")) {
                job_restore_skips += 1;
            }
            if msg.contains("[IntegrityCheckBypass]")
                && msg.contains("NtProtectVirtualMemory")
                && msg.contains("failed with")
            {
                nt_protect_failures += 1;
            }
        }
    }

    let sort_counts = |map: &HashMap<String, usize>| -> BTreeMap<String, usize> {
        let mut v: Vec<(String, usize)> = map.iter().map(|(k, c)| (k.clone(), *c)).collect();
        v.sort_by(|a, b| (-(a.1 as i64), &a.0).cmp(&(-(b.1 as i64), &b.0)));
        v.into_iter().collect()
    };
    result.invoke_error_methods = sort_counts(&invoke_error_methods);
    result.managed_exception_types = sort_counts(&managed_types);
    let suppressed_count = |lines: usize, max_repeat: usize| -> usize {
        // New-format lines carry the cumulative repeat number (2 = first suppressed repeat; 1 is the dumped one).
        // Use it when present so dropped/rate-limited lines do not undercount; old-format logs count lines.
        lines.max(max_repeat.saturating_sub(1))
    };
    suppressed_order.sort_by(|a, b| {
        let ca = suppressed_count(a.2, a.3) as i64;
        let cb = suppressed_count(b.2, b.3) as i64;
        (-ca, &a.0, &a.1).cmp(&(-cb, &b.0, &b.1))
    });
    result.suppressed_total = suppressed_order.iter().map(|s| suppressed_count(s.2, s.3)).sum();
    result.suppressed_repeats = suppressed_order
        .into_iter()
        .map(|(rip, caller, lines, max_repeat, first, last)| SuppressedRepeat {
            rip,
            caller,
            count: suppressed_count(lines, max_repeat),
            last_repeat: max_repeat,
            first_seen: first,
            last_seen: last,
        })
        .collect();
    scripts_order.sort_by(|a, b| {
        (a.first_seen.clone().unwrap_or_default(), a.path.clone())
            .cmp(&(b.first_seen.clone().unwrap_or_default(), b.path.clone()))
    });
    result.scripts = scripts_order;
    global_events.sort_by(|a, b| {
        a.timestamp.clone().unwrap_or_default().cmp(&b.timestamp.clone().unwrap_or_default())
    });
    result.global_exceptions = global_events;

    let mut built_events: Vec<LogEventGroup> = event_groups
        .into_iter()
        .map(|s| LogEventGroup {
            component: s.component,
            signature: s.signature,
            level: s.level,
            count: s.count,
            example: s.example,
            first_seen: s.first,
            last_seen: s.last,
            is_noise: s.is_noise,
        })
        .collect();
    built_events.sort_by(|a, b| {
        (a.is_noise, -(a.count as i64), a.component.to_lowercase(), a.signature.clone())
            .cmp(&(b.is_noise, -(b.count as i64), b.component.to_lowercase(), b.signature.clone()))
    });
    result.event_groups = built_events;
    let os_version = if !env.os_major.is_empty() && !env.os_build.is_empty() {
        format!("{}.{}.{}", env.os_major, if env.os_minor.is_empty() { "0" } else { &env.os_minor }, env.os_build)
    } else if !env.os_major.is_empty() {
        env.os_major.clone()
    } else {
        String::new()
    };
    result.environment = EnvironmentInfo {
        commit: env.commit,
        tag: env.tag,
        branch: env.branch,
        build_date: env.build_date,
        build_time: env.build_time,
        commits_past_tag: env.commits_past_tag,
        game: env.game,
        game_module_base: env.game_module_base,
        game_module_size: env.game_module_size,
        game_path: env.game_path,
        tdb_version: env.tdb_version,
        os_version,
        plugins: plugins.into_iter().map(|p| p.info).collect(),
    };
    result.duplicate_plugins = duplicate_plugins;

    let mut built_suites: Vec<TestSuiteResult> = Vec::new();
    for st in suites {
        let passed = st.cases.iter().filter(|c| c.status == "PASS").count();
        let failed = st.cases.iter().filter(|c| c.status == "FAIL").count();
        let skipped = st.cases.iter().filter(|c| c.status == "SKIP").count();
        let pending = st.cases.iter().filter(|c| c.status == "PENDING").count();
        let matched = if st.done_snapshots > 0 {
            Some(
                st.done_pass == Some(passed as i64)
                    && st.done_fail == Some((failed + pending) as i64)
                    && st.done_skip == Some(skipped as i64),
            )
        } else {
            None
        };
        built_suites.push(TestSuiteResult {
            suite: st.suite,
            passed,
            failed,
            skipped,
            pending,
            pending_resolved: st.pending_resolved,
            done_pass: st.done_pass,
            done_fail: st.done_fail,
            done_skip: st.done_skip,
            done_snapshots: st.done_snapshots,
            counts_match_done: matched,
            tests: st.cases,
        });
    }
    result.test_suites = built_suites;
    result.test_anomalies = collect_test_anomalies(&result.test_suites);

    // Signals.
    let actionable_events: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| !g.is_noise).collect();
    if result.call_stack_total == 0 && result.invoke_errors == 0 {
        if !result.test_suites.is_empty() {
            let (passed, failed, skipped, pending, _) = test_totals(&result.test_suites);
            warnings.push(format!(
                "No Call stack dumps or invoke errors were found in this log, but rftest suite results are present ({} suite(s): {} passed, {} failed, {} skipped, {} pending unresolved).",
                result.test_suites.len(), fmt_commas(passed), fmt_commas(failed), fmt_commas(skipped), fmt_commas(pending)
            ));
        } else if !actionable_events.is_empty() {
            let event_lines: usize = actionable_events.iter().map(|g| g.count).sum();
            warnings.push(format!(
                "No Call stack dumps or invoke errors were found in this log, but {} error/warning group(s) ({} line(s)) are listed in the error digest.",
                fmt_commas(actionable_events.len()), fmt_commas(event_lines)
            ));
        } else {
            warnings.push("No Call stack dumps or invoke errors were found in this log.".to_string());
        }
    } else if !result.test_suites.is_empty() {
        warnings.push("This log also contains rftest suite results; Call stack dumps in a test run may be triggered on purpose by one of the tests.".to_string());
    }
    for suite in &result.test_suites {
        if suite.counts_match_done == Some(false) {
            warnings.push(format!(
                "Suite '{}': the last DONE line reports pass={} fail={} skip={}, but the parsed test lines give {} passed, {} failed, {} pending and {} skipped. The log may be truncated, or a test was renamed between writes.",
                suite.suite,
                opt_int(suite.done_pass), opt_int(suite.done_fail), opt_int(suite.done_skip),
                suite.passed, suite.failed, suite.pending, suite.skipped
            ));
        }
    }
    if result.invoke_errors > 0 && result.vmcontext_caught == 0 {
        let detail = match &result.meta.last_info_timestamp {
            Some(ts) => format!(" The last [info] line is at {ts}."),
            None => String::new(),
        };
        warnings.push(format!(
            "{} invoke error line(s) were found, but no \"VMContext: Caught exception\" info lines are present. The translator's info messages were probably filtered by the log level.{detail}",
            result.invoke_errors
        ));
    }
    if let (Some(last), Some(last_info)) = (last, info_records.last()) {
        if let (Some(ldt), Some(idt)) = (last.dt, last_info.dt) {
            let gap = ldt - idt;
            if gap > 10.0 {
                warnings.push(format!(
                    "[info] lines stop at {}, {:.1}s before the end of the log ({}). Info-level messages after that point may be missing because of the configured log level.",
                    last_info.ts.clone().unwrap_or_default(), gap, last.ts.clone().unwrap_or_default()
                ));
            }
        }
    }
    let unsuppressed = result.invoke_errors.saturating_sub(result.suppressed_total);
    let invoke_dumps = result.kind_counts.get("invoke").copied().unwrap_or(0);
    if unsuppressed > invoke_dumps {
        warnings.push(format!(
            "{} invoke error line(s) exist, but only {} invoke dump block(s) and {} suppression line(s) were found. The log may be truncated or partially filtered.",
            result.invoke_errors, invoke_dumps, result.suppressed_total
        ));
    }
    let unknown_rip: usize = result.fault_groups.iter().filter(|g| g.rip == "unknown").map(|g| g.count).sum();
    if unknown_rip > 0 {
        warnings.push(format!(
            "{unknown_rip} dump(s) had no RIP register line before the Call stack; their faulting address is unknown."
        ));
    }
    let unresolved_pending: usize = result.test_suites.iter().map(|s| s.pending).sum();
    let clean_shutdown = raw_lines.iter().any(|line| {
        line.contains("The game shuts down") || line.contains("shuts down (TerminateScene)")
    });
    if unresolved_pending > 0
        && !clean_shutdown
        && result.global_exceptions.is_empty()
        && result.kind_counts.get("global_crash").copied().unwrap_or(0) == 0
    {
        warnings.push(format!(
            "{unresolved_pending} test(s) are still pending/unresolved and the log has no clean shutdown line; the process may have been terminated abruptly (for example a silent CoreCLR failfast). Check the Windows Application event log (.NET Runtime / Application Error) for an unhandled exception stack."
        ));
    }
    result.vtable_restores = vtable_restores;
    result.skipped_fonts = skipped_fonts;
    result.job_restores = job_restores;
    result.job_restore_skips = job_restore_skips;
    result.nt_protect_failures = nt_protect_failures;
    result.warnings = warnings;
    push_anomaly_warnings(&mut result);
    result
}

fn opt_int(v: Option<i64>) -> String {
    v.map(|x| x.to_string()).unwrap_or_else(|| "None".to_string())
}

pub fn fmt_commas(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub fn enrich_analysis(
    result: &mut AnalysisResult,
    sanitize: bool,
    dump_path: Option<&Path>,
    metrics_paths: &[String],
) -> Result<(), String> {
    if let Some(path) = dump_path {
        let mut dump = parse_minidump_file(path, sanitize, None)?;
        correlate_log_and_dump(result, &mut dump);
        result.crash_dump = Some(dump);
    }
    for metrics_path in metrics_paths {
        result.sidecar.push(load_sidecar(Path::new(metrics_path), sanitize)?);
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct ResultsJsonSuite {
    suite: String,
    #[serde(default)]
    tests: Vec<ResultsJsonCase>,
}

#[derive(serde::Deserialize)]
struct ResultsJsonCase {
    name: String,
    status: String,
    #[serde(default)]
    detail: String,
}

fn rftest_results_dirs(log_path: &Path) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    if let Some(parent) = log_path.parent() {
        for rel in ["reframework/data/rftest/results", "reframework\\data\\rftest\\results", "results"] {
            let d = parent.join(rel);
            if d.is_dir() && !dirs.contains(&d) {
                dirs.push(d);
            }
        }
        if parent.is_dir() {
            dirs.push(parent.to_path_buf());
        }
    }
    dirs
}

/// Reads rftest suite result JSON files (`{"suite": "...", "tests": [{"name", "status", "detail"}]}`).
/// `tests/TESTING.md` makes the results JSON the contract; the `[rftest]` log lines are only for reading.
fn load_results_json_suites(log_path: &Path, sanitize: bool) -> Vec<TestSuiteResult> {
    let mut suites: Vec<TestSuiteResult> = Vec::new();
    for dir in rftest_results_dirs(log_path) {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let mut files: Vec<std::path::PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|e| e == "json").unwrap_or(false))
            .collect();
        files.sort();
        for file in files {
            let Ok(text) = std::fs::read_to_string(&file) else { continue };
            let Ok(parsed) = serde_json::from_str::<ResultsJsonSuite>(&text) else { continue };
            if parsed.suite.trim().is_empty() || parsed.tests.is_empty() {
                continue;
            }
            let suite_name = if sanitize { sanitize_text(&parsed.suite) } else { parsed.suite.clone() };
            if suites.iter().any(|s| s.suite == suite_name) {
                continue;
            }
            let mut cases: Vec<TestCase> = Vec::new();
            for case in &parsed.tests {
                let (name, detail) = if sanitize {
                    (sanitize_text(&case.name), sanitize_text(&case.detail))
                } else {
                    (case.name.clone(), case.detail.clone())
                };
                // The runner writes an unresolved pending placeholder as FAIL with a `pending: ...` detail.
                // Log-line parsing turns those into PENDING; the JSON path must do the same or an abrupt run
                // looks like a normal test failure instead of tests-pending-abrupt.
                let mut status = case.status.trim().to_uppercase();
                if status == "FAIL" && detail.trim_start().to_lowercase().starts_with("pending") {
                    status = "PENDING".to_string();
                }
                cases.push(TestCase {
                    suite: suite_name.clone(),
                    name,
                    status,
                    detail,
                });
            }
            let passed = cases.iter().filter(|c| c.status == "PASS").count();
            let failed = cases.iter().filter(|c| c.status == "FAIL").count();
            let skipped = cases.iter().filter(|c| c.status == "SKIP").count();
            let pending = cases.iter().filter(|c| c.status == "PENDING").count();
            suites.push(TestSuiteResult {
                suite: suite_name,
                passed,
                failed,
                skipped,
                pending,
                pending_resolved: 0,
                done_pass: None,
                done_fail: None,
                done_skip: None,
                done_snapshots: 0,
                counts_match_done: None,
                tests: cases,
            });
        }
    }
    suites
}

/// Merges results-JSON suites into the log-derived ones. The JSON wins for a suite it describes; a disagreement
/// with the log lines is kept as a warning.
fn merge_results_json(result: &mut AnalysisResult, log_path: &Path, sanitize: bool) {
    let json_suites = load_results_json_suites(log_path, sanitize);
    if json_suites.is_empty() {
        return;
    }
    for js in json_suites {
        if let Some(existing) = result.test_suites.iter_mut().find(|s| s.suite == js.suite) {
            if existing.passed != js.passed || existing.failed != js.failed || existing.skipped != js.skipped {
                result.warnings.push(format!(
                    "Suite '{}': the log lines give {} passed, {} failed, {} skipped, but the results JSON gives {} passed, {} failed, {} skipped; using the results JSON.",
                    js.suite, existing.passed, existing.failed, existing.skipped, js.passed, js.failed, js.skipped
                ));
            }
            *existing = js;
        } else {
            result.test_suites.push(js);
        }
    }
    result.test_results_source = "results-json".to_string();
    result.test_anomalies = collect_test_anomalies(&result.test_suites);
    push_anomaly_warnings(result);
}

#[derive(serde::Deserialize)]
struct ResultsJsonRunSummary {
    #[serde(default)]
    crash: Option<String>,
    #[serde(default)]
    suites: Vec<ResultsJsonRunSummarySuite>,
}

#[derive(serde::Deserialize)]
struct ResultsJsonRunSummarySuite {
    #[serde(rename = "Suite", default)]
    suite: String,
    #[serde(rename = "Pass", default)]
    pass: usize,
    #[serde(rename = "Fail", default)]
    fail: usize,
    #[serde(rename = "Skip", default)]
    skip: usize,
}

/// Reads the runner's `summary.json` next to the log.
/// - A non-empty `crash` means the run did not finish cleanly, even when the suites reported PASS: record
///   `run-crashed`.
/// - Its per-suite counts are cross-checked against the parsed suites; the runner counts unresolved pending
///   placeholders as Fail, so `summary.fail == parsed.failed + parsed.pending` is the matching condition.
///   A disagreement is recorded as `summary-mismatch`.
fn merge_run_summary(result: &mut AnalysisResult, log_path: &Path) {
    let Some(parent) = log_path.parent() else { return };
    let summary_path = parent.join("summary.json");
    let Ok(text) = std::fs::read_to_string(&summary_path) else { return };
    let Ok(parsed) = serde_json::from_str::<ResultsJsonRunSummary>(&text) else { return };
    if let Some(crash) = parsed.crash.map(|c| c.trim().to_string()).filter(|c| !c.is_empty()) {
        if !result.test_anomalies.iter().any(|a| a.kind == "run-crashed") {
            result.test_anomalies.push(TestAnomaly {
                kind: "run-crashed".to_string(),
                suite: String::new(),
                count: 1,
                detail: format!("runner summary reports a crash: {crash}"),
            });
        }
    }
    if !parsed.suites.is_empty() && !result.test_suites.is_empty() {
        let mut mismatches: Vec<String> = Vec::new();
        for s in &parsed.suites {
            match result.test_suites.iter().find(|p| p.suite.eq_ignore_ascii_case(&s.suite)) {
                None => mismatches.push(format!(
                    "summary lists suite '{}' ({}/{}/{} pass/fail/skip) but the parsed results do not contain it",
                    s.suite, s.pass, s.fail, s.skip
                )),
                Some(p) => {
                    if s.pass != p.passed || s.skip != p.skipped || s.fail != p.failed + p.pending {
                        mismatches.push(format!(
                            "suite '{}': summary.json pass/fail/skip={}/{}/{} vs parsed pass/fail/pending/skip={}/{}/{}/{}",
                            s.suite, s.pass, s.fail, s.skip, p.passed, p.failed, p.pending, p.skipped
                        ));
                    }
                }
            }
        }
        for p in &result.test_suites {
            if !parsed.suites.iter().any(|s| s.suite.eq_ignore_ascii_case(&p.suite)) {
                mismatches.push(format!(
                    "parsed suite '{}' is not listed in summary.json",
                    p.suite
                ));
            }
        }
        if !mismatches.is_empty() {
            let detail = mismatches.join("; ");
            result.test_anomalies.push(TestAnomaly {
                kind: "summary-mismatch".to_string(),
                suite: String::new(),
                count: mismatches.len(),
                detail: detail.clone(),
            });
            let msg = format!("Runner summary.json disagrees with the parsed test results: {detail}");
            if !result.warnings.contains(&msg) {
                result.warnings.push(msg);
            }
        }
    }
    push_anomaly_warnings(result);
}

pub fn analyze_file(
    path: &Path,
    sanitize: bool,
    dump_path: Option<&Path>,
    metrics_paths: &[String],
) -> Result<AnalysisResult, String> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let abs = std::path::absolute(path)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| path.display().to_string());
    let mut result = analyze_bytes(&data, &name, &abs, sanitize);
    merge_results_json(&mut result, path, sanitize);
    merge_run_summary(&mut result, path);
    enrich_analysis(&mut result, sanitize, dump_path, metrics_paths)?;
    // A Wine/Proton `+seh` trace saved next to the log is attached automatically.
    if let Some(wine_log) = crate::wine::find_wine_log(path.parent()) {
        let _ = crate::wine::attach_wine_trace(&mut result, &wine_log, sanitize);
    }
    Ok(result)
}

pub fn analyze_dump_only(
    dump_path: &Path,
    sanitize: bool,
    metrics_paths: &[String],
) -> Result<AnalysisResult, String> {
    let dump = parse_minidump_file(dump_path, sanitize, None)?;
    let abs = std::path::absolute(dump_path)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| dump_path.display().to_string());
    let name = dump_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| dump_path.display().to_string());
    let meta = LogMeta {
        source_path: if sanitize { sanitize_text(&abs) } else { abs },
        source_name: name,
        sha256: dump.sha256.clone(),
        size_bytes: dump.size_bytes,
        ..Default::default()
    };
    let mut result = AnalysisResult {
        meta,
        crash_dump: Some(dump),
        ..Default::default()
    };
    result
        .warnings
        .push("No log was supplied; this report covers the crash dump only.".to_string());
    for metrics_path in metrics_paths {
        result.sidecar.push(load_sidecar(Path::new(metrics_path), sanitize)?);
    }
    Ok(result)
}
