//! Optional integration with rust-minidump's `minidump-stackwalk` (port of stackwalk.py).
//! External process only: the core stays dependency-free and offline unless the
//! user passes --stackwalk (and optionally --symbols-url).

use crate::models::{StackFrame, StackwalkInfo};
use crate::sanitize::sanitize_text;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_FRAMES: usize = 48;
const NOT_FOUND: &str = "minidump-stackwalk was not found on PATH; install it with 'cargo install minidump-stackwalk' or pass --stackwalk PATH";

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn lookup_on_path(explicit: Option<&str>) -> Option<String> {
    let names: Vec<String> = match explicit {
        Some(n) if n != "auto" && n != "yes" => vec![n.to_string()],
        _ => vec!["minidump-stackwalk".to_string(), "minidump-stackwalk.exe".to_string()],
    };
    for name in names {
        if Path::new(&name).is_file() {
            return Some(name);
        }
        if let Some(found) = find_in_path(&name) {
            return Some(found.to_string_lossy().to_string());
        }
    }
    None
}

/// Resolve the minidump-stackwalk binary. `None` = optional lookup (returns None if absent);
/// explicit path or "auto"/"yes" = required (error when missing).
pub fn find_stackwalk_binary(explicit: Option<&str>) -> Result<Option<String>, String> {
    if let Some(value) = explicit {
        if value != "auto" && value != "yes" {
            if let Some(found) = lookup_on_path(Some(value)) {
                return Ok(Some(found));
            }
            return Err(format!("minidump-stackwalk not found: {value}"));
        }
        if let Some(found) = lookup_on_path(None) {
            return Ok(Some(found));
        }
        return Err(NOT_FOUND.to_string());
    }
    Ok(lookup_on_path(None))
}

fn clean(value: Option<&Value>, sanitize: bool) -> String {
    let raw = match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => {
            if *b { "True".to_string() } else { "False".to_string() }
        }
        Some(other) => other.to_string(),
    };
    if sanitize && !raw.is_empty() {
        sanitize_text(&raw)
    } else {
        raw
    }
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

fn as_int(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_u64().map(|u| u as i64)),
        _ => None,
    }
}

/// Parse the stable JSON output of minidump-stackwalk (all fields optional).
pub fn parse_stackwalk_json(payload: &Value, sanitize: bool, binary: &str) -> Result<StackwalkInfo, String> {
    let Value::Object(root) = payload else {
        return Err("minidump-stackwalk JSON root is not an object".to_string());
    };
    let mut info = StackwalkInfo {
        source: "minidump-stackwalk".to_string(),
        binary: if binary.is_empty() { String::new() } else { clean(Some(&Value::String(binary.to_string())), sanitize) },
        ..Default::default()
    };
    let crash_info = root.get("crash_info").filter(|v| v.is_object());
    if let Some(ci) = crash_info {
        info.crash_type = clean(ci.get("type"), sanitize);
        info.crash_address = clean(ci.get("address"), sanitize);
    }
    let threads = root.get("threads").and_then(|v| v.as_array());
    if let Some(crashing) = root.get("crashing_thread").filter(|v| v.is_object()) {
        let mut tid: Option<i64> = None;
        if let (Some(threads), Some(idx)) = (threads, as_int(crashing.get("threads_index"))) {
            if idx >= 0 && (idx as usize) < threads.len() {
                if let Some(t) = threads.get(idx as usize) {
                    if t.is_object() {
                        tid = as_int(t.get("thread_id"));
                    }
                }
            }
        }
        if tid.is_none() {
            if let Some(ci) = crash_info {
                tid = as_int(ci.get("crashing_thread"));
            }
        }
        info.crashing_thread_id = tid.and_then(|t| u32::try_from(t).ok());
        if let Some(frames) = crashing.get("frames").and_then(|v| v.as_array()) {
            for (pos, raw) in frames.iter().take(MAX_FRAMES).enumerate() {
                if !raw.is_object() {
                    continue;
                }
                let index = as_int(raw.get("frame")).filter(|i| *i >= 0).map(|i| i as usize).unwrap_or(pos);
                let offset_val = if truthy(raw.get("module_offset")) {
                    raw.get("module_offset")
                } else {
                    raw.get("offset")
                };
                let line = as_int(raw.get("line")).and_then(|l| u32::try_from(l).ok());
                info.frames.push(StackFrame {
                    index,
                    module: clean(raw.get("module"), sanitize),
                    module_offset: clean(offset_val, sanitize),
                    function: clean(raw.get("function"), sanitize),
                    file: clean(raw.get("file"), sanitize),
                    line,
                    trust: clean(raw.get("trust"), sanitize),
                });
            }
        }
    }
    if let Some(modules) = root.get("modules").and_then(|v| v.as_array()) {
        info.module_count = modules.len();
        info.loaded_symbols = modules
            .iter()
            .filter(|m| m.is_object() && truthy(m.get("loaded_symbols")))
            .count();
    }
    Ok(info)
}

pub fn build_args(exe: &str, dump_path: &str, symbols_urls: &[String]) -> Vec<String> {
    let mut args = vec![
        exe.to_string(),
        "--json".to_string(),
        "--pretty".to_string(),
        "--no-interactive".to_string(),
        dump_path.to_string(),
    ];
    for url in symbols_urls {
        args.push("--symbols-url".to_string());
        args.push(url.clone());
    }
    args
}

/// Run minidump-stackwalk on `dump_path` and parse its JSON output.
pub fn run_stackwalk(
    dump_path: &str,
    binary: Option<&str>,
    symbols_urls: &[String],
    timeout_secs: u64,
    sanitize: bool,
) -> Result<StackwalkInfo, String> {
    let exe = find_stackwalk_binary(binary)?.ok_or_else(|| NOT_FOUND.to_string())?;
    let args = build_args(&exe, dump_path, symbols_urls);
    let mut cmd = Command::new(&args[0]);
    cmd.args(&args[1..]).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd.spawn().map_err(|e| format!("minidump-stackwalk failed to start: {e}"))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = stdout_pipe.as_mut() {
            use std::io::Read;
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = stderr_pipe.as_mut() {
            use std::io::Read;
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("minidump-stackwalk timed out after {timeout_secs}s"));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("minidump-stackwalk failed to start: {e}")),
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    if !status.success() {
        let detail_raw = String::from_utf8_lossy(&stderr).trim().to_string();
        let detail: String = detail_raw.chars().take(300).collect();
        let code = status.code().map(|c| c.to_string()).unwrap_or_else(|| "?".to_string());
        return Err(format!("minidump-stackwalk exited with {code}: {detail}"));
    }
    let text = String::from_utf8_lossy(&stdout).trim().to_string();
    let payload: Value = serde_json::from_str(&text).map_err(|e| format!("minidump-stackwalk returned invalid JSON: {e}"))?;
    parse_stackwalk_json(&payload, sanitize, &exe)
}

/// One-line plain-text description used in summaries and matrix cells.
pub fn stackwalk_text(info: &StackwalkInfo) -> String {
    if info.frames.is_empty() {
        return "minidump-stackwalk: no frames".to_string();
    }
    let top = &info.frames[0];
    let label = if !top.function.is_empty() {
        top.function.clone()
    } else {
        format!(
            "{} + {}",
            if top.module.is_empty() { "?" } else { &top.module },
            if top.module_offset.is_empty() { "?" } else { &top.module_offset }
        )
    };
    format!(
        "minidump-stackwalk: {} frame(s), top {label} [{}]",
        info.frames.len(),
        if top.trust.is_empty() { "?" } else { &top.trust }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("tests").join("fixtures").join("sample_stackwalk.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn parses_fixture_json() {
        let info = parse_stackwalk_json(&sample(), true, r"C:\Tools\minidump-stackwalk.exe").unwrap();
        assert_eq!(info.source, "minidump-stackwalk");
        assert_eq!(info.crash_type, "EXCEPTION_ACCESS_VIOLATION");
        assert_eq!(info.crash_address, "0x000000007ff100001234");
        assert_eq!(info.crashing_thread_id, Some(4321));
        assert_eq!(info.frames.len(), 3);
        let f0 = &info.frames[0];
        assert_eq!((f0.index, f0.module.as_str(), f0.module_offset.as_str(), f0.function.as_str(), f0.trust.as_str()), (0, "my_mod.dll", "0x0000000000001234", "my_mod!boom()", "context"));
        assert_eq!(info.frames[1].function, "REFrameworkNET::ManagedObject::Internal_Finalize()");
        assert_eq!(info.frames[2].function, "");
        assert_eq!(info.frames[2].line, Some(42));
        assert!(info.frames[2].file.contains("<USER>"));
        assert!(!info.frames[2].file.contains("alice"));
        assert_eq!(info.module_count, 3);
        assert_eq!(info.loaded_symbols, 2);
        assert!(stackwalk_text(&info).contains("minidump-stackwalk: 3 frame(s), top my_mod!boom() [context]"));
    }

    #[test]
    fn keeps_path_when_not_sanitizing() {
        let info = parse_stackwalk_json(&sample(), false, "").unwrap();
        assert!(info.frames[2].file.contains("alice"));
    }

    #[test]
    fn optional_fields_and_wrong_root() {
        let info = parse_stackwalk_json(&serde_json::json!({"status": "OK"}), true, "").unwrap();
        assert!(info.frames.is_empty());
        assert_eq!(info.module_count, 0);
        assert_eq!(info.crashing_thread_id, None);
        assert!(parse_stackwalk_json(&serde_json::json!(["not", "an", "object"]), true, "").is_err());
    }

    #[test]
    fn crashing_thread_id_falls_back_to_crash_info() {
        let info = parse_stackwalk_json(&serde_json::json!({"crash_info": {"crashing_thread": 777}, "crashing_thread": {"threads_index": 9, "frames": []}}), true, "").unwrap();
        assert_eq!(info.crashing_thread_id, Some(777));
    }

    #[test]
    fn binary_lookup_and_args() {
        assert!(find_stackwalk_binary(None).unwrap().is_none() || find_stackwalk_binary(None).is_ok());
        assert!(find_stackwalk_binary(Some(r"C:\definitely-missing\minidump-stackwalk.exe")).is_err());
        let args = build_args("minidump-stackwalk", r"C:\dumps\reframework_crash.dmp", &["https://msdl.microsoft.com/download/symbols/".to_string()]);
        assert_eq!(args[0], "minidump-stackwalk");
        assert!(args.contains(&"--json".to_string()));
        assert!(args.contains(&"--pretty".to_string()));
        assert!(args.contains(&"--no-interactive".to_string()));
        assert!(args.contains(&r"C:\dumps\reframework_crash.dmp".to_string()));
        let idx = args.iter().position(|a| a == "--symbols-url").unwrap();
        assert_eq!(args[idx + 1], "https://msdl.microsoft.com/download/symbols/");
    }
}
