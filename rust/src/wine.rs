//! Wine / Proton (including macOS Game Porting Toolkit) `WINEDEBUG=+seh` trace parsing.
//!
//! Wine's SEH trace is written to stderr as text lines such as:
//!
//! ```text
//! 0024:trace:seh:dispatch_exception code=c0000005 flags=0 addr=00000001401C85C2 ip=1401C85C2
//! 0024:trace:seh:dispatch_exception  info[0]=0000000000000000
//! 0024:trace:seh:dispatch_exception  rip=00000001401C85C2 rsp=0000000000A1E2F0 ...
//! 0024:warn:seh:virtual_unwind backtrace: 00000001401C85C2: L"C:\\game\\game.exe" + 0x1c85c2.
//! ```
//!
//! Handled exceptions (for example an access violation that REFramework's VEH swallows and
//! retries) repeat the same `dispatch_exception` at the same address thousands of times; those
//! are grouped into `flood_groups`. Dispatches that reach `virtual_unwind backtrace` are kept as
//! `crash_events` with their registers and top frames.
use crate::models::*;
use crate::sanitize::sanitize_text;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// A repeated (thread, code, addr) group needs at least this many dispatches to count as a flood.
pub const FLOOD_MIN_COUNT: usize = 20;
const MAX_FLOOD_GROUPS: usize = 12;
const MAX_CRASH_EVENTS: usize = 5;
const MAX_BACKTRACE_FRAMES: usize = 16;
const MAX_REGISTERS: usize = 24;

/// File names looked for next to the REFramework log when no `--wine-log` is given.
pub const WINE_LOG_NAMES: &[&str] = &[
    "wine_seh.log",
    "wine_stderr.log",
    "wine_stderr.txt",
    "proton_seh.log",
    "seh_trace.log",
    "wine.log",
    "seh.log",
];

fn dispatch_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:\d+\.\d+:\s*)?([0-9a-f]+):\w+:seh:dispatch_exception\s+code=([0-9a-f]+)\s+(?:flags=([0-9a-f]+)\s+)?addr=([0-9a-f]+)(?:\s+ip=([0-9a-f]+))?").unwrap()
    })
}

fn reg_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:\d+\.\d+:\s*)?([0-9a-f]+):\w+:seh:dispatch_exception\s+(\S+=.+)$").unwrap()
    })
}

fn backtrace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)^(?:\d+\.\d+:\s*)?([0-9a-f]+):\w+:seh:(?:virtual_unwind backtrace|backtrace):\s*([0-9a-f]+):\s*(?:L"([^"]*)"|"([^"]*)"|([^\s+]+))\s*\+\s*(0x[0-9a-f]+|\d+)"#).unwrap()
    })
}

fn seh_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(?:\d+\.\d+:\s*)?[0-9a-f]+:\w+:seh:").unwrap())
}

fn module_basename(module: &str) -> &str {
    module.rsplit(['\\', '/']).next().unwrap_or(module).trim()
}

/// Find a Wine/Proton `+seh` trace saved next to the REFramework log.
pub fn find_wine_log(dir: Option<&Path>) -> Option<PathBuf> {
    let dir = dir?;
    let entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();
    for wanted in WINE_LOG_NAMES {
        if let Some(hit) = entries.iter().find(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().eq_ignore_ascii_case(wanted))
                .unwrap_or(false)
        }) {
            return Some(hit.clone());
        }
    }
    None
}

/// Parse a Wine/Proton `+seh` trace. Never fails: unrecognised lines are ignored.
pub fn parse_wine_trace(data: &[u8], source_name: &str, sanitize: bool) -> WineTraceSummary {
    let raw = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    let text = String::from_utf8_lossy(raw);
    let mut digest = Sha256::new();
    digest.update(data);

    let mut events: Vec<WineCrashEvent> = Vec::new();
    let mut group_counts: HashMap<(String, String, String), (usize, bool)> = HashMap::new();
    let mut cur: Option<usize> = None;
    let mut total_lines = 0usize;
    let mut seh_lines = 0usize;
    let mut total_dispatches = 0usize;
    let mut unwound_total = 0usize;

    for line in text.lines() {
        total_lines += 1;
        if !seh_re().is_match(line) {
            continue;
        }
        seh_lines += 1;
        if let Some(c) = dispatch_re().captures(line) {
            let thread = c[1].to_lowercase();
            let code = c[2].to_lowercase();
            let addr = c[4].to_lowercase();
            let ip = c.get(5).map(|m| m.as_str().to_lowercase()).unwrap_or_default();
            total_dispatches += 1;
            group_counts
                .entry((thread.clone(), code.clone(), addr.clone()))
                .or_insert((0, false))
                .0 += 1;
            events.push(WineCrashEvent {
                thread,
                code,
                addr,
                ip,
                ..Default::default()
            });
            cur = Some(events.len() - 1);
            continue;
        }
        if let Some(c) = reg_line_re().captures(line) {
            if let Some(idx) = cur {
                let ev = &mut events[idx];
                for token in c[2].split_whitespace() {
                    let Some((key, value)) = token.split_once('=') else {
                        continue;
                    };
                    let key = key.to_lowercase();
                    let value = value.to_lowercase();
                    if value.is_empty() || !value.chars().all(|ch| ch.is_ascii_hexdigit()) {
                        continue;
                    }
                    if !key.chars().next().map(|ch| ch.is_ascii_alphabetic()).unwrap_or(false)
                        || !key.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '[' || ch == ']')
                    {
                        continue;
                    }
                    if let Some(pos) = key.strip_prefix("info[").and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse::<usize>().ok()) {
                        while ev.info.len() <= pos {
                            ev.info.push(String::new());
                        }
                        ev.info[pos] = value;
                    } else {
                        if key == "rip" && ev.ip.is_empty() {
                            ev.ip = value.clone();
                        }
                        if ev.registers.len() < MAX_REGISTERS {
                            ev.registers.insert(key, value);
                        }
                    }
                }
            }
            continue;
        }
        if let Some(c) = backtrace_re().captures(line) {
            if let Some(idx) = cur {
                let module = c
                    .get(3)
                    .or_else(|| c.get(4))
                    .or_else(|| c.get(5))
                    .map(|m| m.as_str().trim())
                    .unwrap_or("");
                let offset = c.get(6).map(|m| m.as_str()).unwrap_or("0x0");
                let module = if sanitize { sanitize_text(module) } else { module.to_string() };
                let ev = &mut events[idx];
                if ev.backtrace.len() < MAX_BACKTRACE_FRAMES {
                    ev.backtrace.push(format!("{} + {}", module_basename(&module), offset));
                }
                let key = (ev.thread.clone(), ev.code.clone(), ev.addr.clone());
                let slot = group_counts.entry(key).or_insert((0, false));
                slot.1 = true;
            }
            continue;
        }
    }

    let mut flood: Vec<WineExceptionGroup> = group_counts
        .iter()
        .filter(|(_, (count, _))| *count >= FLOOD_MIN_COUNT)
        .map(|((thread, code, addr), (count, unwound))| WineExceptionGroup {
            thread: thread.clone(),
            code: code.clone(),
            addr: addr.clone(),
            count: *count,
            unwound: *unwound,
        })
        .collect();
    flood.sort_by(|a, b| (-(a.count as i64), &a.thread, &a.code, &a.addr).cmp(&(-(b.count as i64), &b.thread, &b.code, &b.addr)));
    let flood_total: usize = flood.iter().map(|g| g.count).sum();
    flood.truncate(MAX_FLOOD_GROUPS);

    // Keep only unwound events (with backtrace) as crash candidates, last ones first kept.
    let unwound: Vec<WineCrashEvent> = events
        .into_iter()
        .filter(|e| !e.backtrace.is_empty())
        .collect();
    unwound_total = unwound.len();
    let skip = unwound.len().saturating_sub(MAX_CRASH_EVENTS);
    let crash_events: Vec<WineCrashEvent> = unwound.into_iter().skip(skip).collect();

    let mut notes: Vec<String> = Vec::new();
    if seh_lines == 0 {
        notes.push("No Wine +seh trace lines were found (enable them with WINEDEBUG=+seh and capture stderr).".to_string());
    } else if total_dispatches == 0 {
        notes.push("Wine +seh lines were found, but no dispatch_exception events were parsed.".to_string());
    }
    if flood_total > 0 && crash_events.is_empty() {
        notes.push("Only handled exception loops were seen; no unwound (fatal) exception with a backtrace.".to_string());
    }

    WineTraceSummary {
        source_name: source_name.to_string(),
        sha256: format!("{:x}", digest.finalize()),
        size_bytes: data.len() as u64,
        total_lines,
        seh_lines,
        total_dispatches,
        flood_groups: flood,
        flood_total,
        unwound_total,
        crash_events,
        notes,
    }
}

pub fn load_wine_trace(path: &Path, sanitize: bool) -> Result<WineTraceSummary, String> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    Ok(parse_wine_trace(&data, &name, sanitize))
}

/// Attach a parsed Wine/Proton `+seh` trace and add the warnings the renderers/UI already show.
pub fn attach_wine_bytes(result: &mut AnalysisResult, data: &[u8], source_name: &str, sanitize: bool) {
    let summary = parse_wine_trace(data, source_name, sanitize);
    if summary.total_dispatches == 0 {
        result.warnings.push(format!(
            "Wine/Proton trace {}: no +seh dispatch_exception events were recognized (save stderr from WINEDEBUG=+seh).",
            summary.source_name
        ));
    } else {
        if let Some(top) = summary.flood_groups.first() {
            result.warnings.push(format!(
                "Wine/Proton +seh trace: {} of {} dispatch_exception events repeat at the same address (top: thread {} {} at 0x{} x{}). Repeated handled exceptions usually cause stutter/perf loss, not necessarily the crash.",
                summary.flood_total, summary.total_dispatches, top.thread, top.code, top.addr, top.count
            ));
        }
        if let Some(ev) = summary.crash_events.last() {
            let frame = ev.backtrace.first().map(|s| s.as_str()).unwrap_or("(no backtrace)");
            result.warnings.push(format!(
                "Wine/Proton +seh trace: {} exception dispatch(es) unwound; last 0x{} at 0x{} (thread {}), top frame: {}.",
                summary.unwound_total, ev.code, ev.addr, ev.thread, frame
            ));
        }
    }
    result.wine_trace = Some(summary);
}

/// Attach a Wine/Proton `+seh` trace file to an analysis.
pub fn attach_wine_trace(result: &mut AnalysisResult, path: &Path, sanitize: bool) -> Result<(), String> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    attach_wine_bytes(result, &data, &name, sanitize);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
0100:fixme:heap:RtlSetHeapInformation stub
0024:trace:seh:dispatch_exception code=c0000005 flags=0 addr=00000001401C85C2 ip=1401C85C2
0024:trace:seh:dispatch_exception  info[0]=0000000000000000
0024:trace:seh:dispatch_exception  info[1]=0000000000000042
0024:trace:seh:dispatch_exception  rip=00000001401C85C2 rsp=0000000000A1E2F0 rbp=0000000000000000
0024:trace:seh:dispatch_exception  rax=0000000000000001 rcx=0000000000000000
0024:warn:seh:virtual_unwind backtrace: 00000001401C85C2: L"C:\Games\Onimusha\game.exe" + 0x1c85c2.
0024:warn:seh:virtual_unwind backtrace: 00007FFE12340000: L"C:\windows\system32\KERNEL32.dll" + 0x1234.
0024:trace:seh:dispatch_exception code=c0000005 flags=0 addr=00007FF600001010 ip=7ff600001010
0024:trace:seh:dispatch_exception  rip=00007FF600001010 rcx=0000000000000001
"#;

    #[test]
    fn parses_dispatch_backtrace_and_registers() {
        let s = parse_wine_trace(SAMPLE.as_bytes(), "seh.log", true);
        assert_eq!(s.total_dispatches, 2);
        assert_eq!(s.unwound_total, 1);
        assert_eq!(s.crash_events.len(), 1);
        let ev = &s.crash_events[0];
        assert_eq!(ev.thread, "0024");
        assert_eq!(ev.code, "c0000005");
        assert_eq!(ev.addr, "00000001401c85c2");
        assert_eq!(ev.info, vec!["0000000000000000", "0000000000000042"]);
        assert_eq!(ev.registers.get("rcx").map(|s| s.as_str()), Some("0000000000000000"));
        assert_eq!(ev.backtrace[0], "game.exe + 0x1c85c2");
        assert!(ev.backtrace[1].to_lowercase().starts_with("kernel32.dll + 0x1234"));
        assert!(s.flood_groups.is_empty());
    }

    #[test]
    fn groups_handled_exception_floods() {
        let mut text = String::new();
        for _ in 0..75 {
            text.push_str("0024:trace:seh:dispatch_exception code=c0000005 flags=0 addr=00007FF600001010 ip=7ff600001010\n");
            text.push_str("0024:trace:seh:dispatch_exception  rip=00007FF600001010 rcx=0000000000000001\n");
        }
        text.push_str(SAMPLE);
        let s = parse_wine_trace(text.as_bytes(), "seh.log", true);
        assert_eq!(s.total_dispatches, 77);
        assert_eq!(s.flood_groups.len(), 1);
        let g = &s.flood_groups[0];
        assert_eq!(g.count, 76);
        assert_eq!(g.addr, "00007ff600001010");
        assert_eq!(s.flood_total, 76);
        assert!(!g.unwound);
        assert_eq!(s.unwound_total, 1);
    }

    #[test]
    fn tolerates_garbage_and_empty_input() {
        let s = parse_wine_trace(b"\x00\x01garbage 0024:trace:seh:dispatch_exception code=zzz\n", "x.log", true);
        assert_eq!(s.total_dispatches, 0);
        assert!(!s.notes.is_empty());
    }
}
