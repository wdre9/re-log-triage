//! Run-bundle resolution: drag a whole folder (or ZIP) instead of picking files one by one, and
//! auto-attach companion evidence (crash dump, previous log, config pair, Wine `+seh` trace).
use crate::models::AnalysisResult;
use crate::wine;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct Bundle {
    pub root: PathBuf,
    pub log: Option<PathBuf>,
    pub prev_log: Option<PathBuf>,
    /// All `*.dmp` files in the bundle, newest modified first.
    pub dumps: Vec<PathBuf>,
    pub config: Option<PathBuf>,
    pub prev_config: Option<PathBuf>,
    pub wine: Option<PathBuf>,
}

fn modified_key(path: &Path) -> u128 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn list_files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file()).collect())
        .unwrap_or_default()
}

fn find_named(files: &[PathBuf], names: &[&str]) -> Option<PathBuf> {
    for wanted in names {
        if let Some(hit) = files.iter().find(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().eq_ignore_ascii_case(wanted))
                .unwrap_or(false)
        }) {
            return Some(hit.clone());
        }
    }
    None
}

fn file_name_lower(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default()
}

const PREV_LOG_NAMES: &[&str] = &[
    "re2_framework_log.prev.txt",
    "re2_framework_log.prev",
    "re2_framework_log.bak.txt",
    "re2_framework_log.bak",
    "re2_framework_log.old.txt",
];
const PREV_CONFIG_NAMES: &[&str] = &[
    "re2_fw_config.prev.txt",
    "re2_fw_config.txt.bak",
    "re2_fw_config.bak.txt",
    "re2_fw_config.prev",
    "re2_fw_config.old.txt",
];

fn bundle_from_files(root: &Path, files: &[PathBuf]) -> Bundle {
    let mut log = find_named(files, &["re2_framework_log.txt"]);
    if log.is_none() {
        let mut candidates: Vec<PathBuf> = files
            .iter()
            .filter(|p| {
                let n = file_name_lower(p);
                (n.contains("framework_log") || n == "reframework.log")
                    && !n.contains(".prev")
                    && !n.contains(".bak")
                    && !n.contains(".old")
                    && (n.ends_with(".txt") || n.ends_with(".log"))
            })
            .cloned()
            .collect();
        candidates.sort_by(|a, b| modified_key(b).cmp(&modified_key(a)).then_with(|| a.cmp(b)));
        log = candidates.into_iter().next();
    }
    let mut dumps: Vec<PathBuf> = files
        .iter()
        .filter(|p| file_name_lower(p).ends_with(".dmp"))
        .cloned()
        .collect();
    dumps.sort_by(|a, b| modified_key(b).cmp(&modified_key(a)).then_with(|| a.cmp(b)));
    Bundle {
        root: root.to_path_buf(),
        log,
        prev_log: find_named(files, PREV_LOG_NAMES),
        dumps,
        config: find_named(files, &["re2_fw_config.txt"]),
        prev_config: find_named(files, PREV_CONFIG_NAMES),
        wine: wine::find_wine_log(Some(root)),
    }
}

/// Resolve a directory into a bundle.
pub fn from_dir(dir: &Path) -> Bundle {
    bundle_from_files(dir, &list_files(dir))
}

/// Companion files sitting next to a single log path.
pub fn companions_for_log(log: &Path) -> Bundle {
    let parent = log.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let files = if parent.as_os_str().is_empty() { list_files(Path::new(".")) } else { list_files(&parent) };
    let mut b = bundle_from_files(if parent.as_os_str().is_empty() { Path::new(".") } else { &parent }, &files);
    b.log = Some(log.to_path_buf());
    if b.prev_log.as_ref().map(|p| p == log).unwrap_or(false) {
        b.prev_log = None;
    }
    // Never auto-attach the log itself as a dump/config.
    b
}

fn zip_target(input: &Path) -> Result<PathBuf, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("rlt_bundle_{}_{}", std::process::id(), stamp));
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create temp dir {}: {e}", dir.display()))?;
    let out = std::process::Command::new("tar")
        .arg("-xf")
        .arg(input)
        .arg("-C")
        .arg(&dir)
        .output();
    match out {
        Ok(o) if o.status.success() => Ok(dir),
        Ok(o) => Err(format!(
            "cannot extract ZIP {}: tar exited with {} ({})",
            input.display(),
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!(
            "cannot extract ZIP {}: failed to run tar ({e}); extract it manually and pass the folder",
            input.display()
        )),
    }
}

fn descend_single_dir(mut dir: PathBuf) -> PathBuf {
    for _ in 0..4 {
        let entries: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
            .unwrap_or_default();
        if entries.len() == 1 && entries[0].is_dir() {
            dir = entries[0].clone();
        } else {
            break;
        }
    }
    dir
}

/// Resolve a log file, a run folder, or a `.zip` archive of a run folder into a bundle.
/// The extracted ZIP stays in the system temp folder (unique per call).
pub fn resolve_input(input: &Path) -> Result<Bundle, String> {
    if input.is_dir() {
        let b = from_dir(input);
        if b.log.is_none() && b.dumps.is_empty() {
            return Err(format!(
                "folder {} has no REFramework log (re2_framework_log.txt) or *.dmp crash dump",
                input.display()
            ));
        }
        return Ok(b);
    }
    if !input.is_file() {
        return Err(format!("{}: no such file or folder", input.display()));
    }
    let is_zip = input
        .extension()
        .map(|e| e.to_string_lossy().eq_ignore_ascii_case("zip"))
        .unwrap_or(false);
    if is_zip {
        let extracted = descend_single_dir(zip_target(input)?);
        let b = from_dir(&extracted);
        if b.log.is_none() && b.dumps.is_empty() {
            return Err(format!(
                "ZIP {} extracted, but it contains no REFramework log or *.dmp crash dump",
                input.display()
            ));
        }
        return Ok(b);
    }
    Ok(companions_for_log(input))
}

fn norm_rip(value: &str) -> String {
    value.trim().to_lowercase().trim_start_matches("0x").to_string()
}

/// Pick the dump that matches the last `Exception occurred` block in the analyzed log
/// (same RIP and exception code). Falls back to the newest parseable dump when none matches.
pub fn pick_dump_for_log(log: &AnalysisResult, dumps: &[PathBuf], sanitize: bool) -> Option<PathBuf> {
    if dumps.is_empty() {
        return None;
    }
    if dumps.len() == 1 {
        return Some(dumps[0].clone());
    }
    let last = log.global_exceptions.last();
    let mut newest_parseable: Option<PathBuf> = None;
    for dump_path in dumps {
        let Ok(info) = crate::minidump::parse_minidump_file(dump_path, sanitize, None) else {
            continue;
        };
        if newest_parseable.is_none() {
            newest_parseable = Some(dump_path.clone());
        }
        if let Some(exc) = last {
            let rip_ok = !exc.rip.is_empty() && norm_rip(&exc.rip) == norm_rip(&info.exception_address);
            let code_ok = exc.code.is_empty() || exc.code.eq_ignore_ascii_case(&info.exception_code);
            if rip_ok && code_ok {
                return Some(dump_path.clone());
            }
        }
    }
    newest_parseable
}

/// Human-readable lines describing what auto-evidence attached (printed to stderr by the CLI).
pub fn describe(b: &Bundle, chosen_dump: Option<&Path>) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!("Bundle root: {}", b.root.display()));
    if let Some(l) = &b.log {
        out.push(format!("  log: {}", l.display()));
    }
    if let Some(d) = chosen_dump {
        let matched = b.dumps.len() > 1;
        out.push(format!(
            "  dump: {}{}",
            d.display(),
            if matched { format!(" (picked from {} dumps)", b.dumps.len()) } else { String::new() }
        ));
    }
    if let Some(p) = &b.prev_log {
        out.push(format!("  previous log: {}", p.display()));
    }
    if let Some(c) = &b.config {
        out.push(format!(
            "  config: {}{}",
            c.display(),
            if b.prev_config.is_some() { " (+ previous config)" } else { "" }
        ));
    }
    if let Some(w) = &b.wine {
        out.push(format!("  wine +seh trace: {}", w.display()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_folder_and_companions() {
        let dir = std::env::temp_dir().join(format!("rlt_bundle_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("re2_framework_log.txt"), "log").unwrap();
        std::fs::write(dir.join("re2_framework_log.prev.txt"), "old").unwrap();
        std::fs::write(dir.join("reframework_crash.dmp"), "MDMP").unwrap();
        std::fs::write(dir.join("re2_fw_config.txt"), "A=1").unwrap();
        std::fs::write(dir.join("re2_fw_config.prev.txt"), "A=0").unwrap();
        std::fs::write(dir.join("wine_seh.log"), "trace").unwrap();
        let b = resolve_input(&dir).unwrap();
        assert_eq!(b.log.as_deref(), Some(dir.join("re2_framework_log.txt").as_path()));
        assert!(b.prev_log.is_some());
        assert_eq!(b.dumps.len(), 1);
        assert!(b.config.is_some());
        assert!(b.prev_config.is_some());
        assert!(b.wine.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn companions_of_single_log_do_not_pick_self() {
        let dir = std::env::temp_dir().join(format!("rlt_bundle_single_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let log = dir.join("re2_framework_log.txt");
        std::fs::write(&log, "log").unwrap();
        let b = companions_for_log(&log);
        assert_eq!(b.log.as_deref(), Some(log.as_path()));
        assert!(b.prev_log.is_none());
        assert!(b.dumps.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
