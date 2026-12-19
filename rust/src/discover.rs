//! Zero-config discovery of REFramework game folders ("true one-click").
//!
//! Double-clicking the binary starts the UI, which calls `discover_runs` to find
//! Steam libraries and locate the newest `re2_framework_log.txt`, its `.prev`
//! log, `reframework_crash.dmp`, `re2_fw_config.txt`, etc. Everything is local
//! and read-only.
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredRun {
    pub game: String,
    pub game_dir: String,
    pub log_path: String,
    pub log_mtime: u64,
    pub log_modified: String,
    pub prev_log: Option<String>,
    pub dump: Option<String>,
    pub config: Option<String>,
    pub revision: Option<String>,
    pub probe: Option<String>,
}

fn file_str(p: &Path) -> Option<String> {
    if p.is_file() {
        Some(p.to_string_lossy().to_string())
    } else {
        None
    }
}

fn fmt_mtime(secs: u64) -> String {
    use chrono::{Local, TimeZone};
    match Local.timestamp_opt(secs as i64, 0).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        None => String::new(),
    }
}

/// Parse Pipedrive/Steam `libraryfolders.vdf` for `"path" "..."` entries.
pub fn parse_library_folders(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let segs: Vec<&str> = trimmed.split('"').collect();
        // Quoted tokens live at odd indices: [.., "path", .., "<value>", ..]
        if segs.len() >= 4 && segs[1].eq_ignore_ascii_case("path") {
            let path = segs[3].trim().replace("\\\\", "\\");
            if !path.is_empty() && !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

#[cfg(windows)]
fn steam_root_from_registry() -> Option<String> {
    // `reg.exe` is a console tool: CREATE_NO_WINDOW keeps it invisible.
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("reg")
        .args(["query", r"HKCU\Software\Valve\Steam", "/v", "SteamPath"])
        .creation_flags(0x0800_0000)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(pos) = line.find("REG_SZ") {
            let value = line[pos + 6..].trim();
            if !value.is_empty() {
                return Some(value.replace('/', "\\"));
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn steam_root_from_registry() -> Option<String> {
    None
}

pub const BACKUP_DIRNAME: &str = "re_log_triage_backup";

/// True when any path component is our own backup folder. Backup snapshots
/// (including the original `re2_fw_config.txt` / `re2_framework_log.txt` copies)
/// must never be mistaken for live game evidence.
pub fn is_backup_path(p: &Path) -> bool {
    p.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        s.eq_ignore_ascii_case(BACKUP_DIRNAME)
    })
}

fn push_unique(list: &mut Vec<PathBuf>, p: PathBuf) {
    if p.as_os_str().is_empty() {
        return;
    }
    let key = p.to_string_lossy().to_lowercase();
    if !list.iter().any(|x| x.to_string_lossy().to_lowercase() == key) {
        list.push(p);
    }
}

/// Scan a user/Steam-provided folder up to `max_depth` levels below it
/// (0 = the folder itself, 2 = folder + children + grandchildren, e.g.
/// `E:\Dev\rftest-bench\runs\1923-1page-master`). `re_log_triage_backup` subtrees
/// are pruned at every level so action snapshots are never re-discovered.
fn collect_scan_dir(dir: &Path, depth: usize, max_depth: usize, dirs: &mut Vec<PathBuf>) {
    if depth > max_depth || is_backup_path(dir) {
        return;
    }
    push_unique(dirs, dir.to_path_buf());
    if depth == max_depth {
        return;
    }
    if let Ok(rd) = std::fs::read_dir(dir) {
        let mut children: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && !is_backup_path(p))
            .collect();
        children.sort();
        for child in children {
            collect_scan_dir(&child, depth + 1, max_depth, dirs);
        }
    }
}

fn candidate_game_dirs(extra_dirs: &[String]) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    // Test/screenshot hook: skip the machine's Steam libraries and scan only explicit dirs.
    let ignore_steam = std::env::var("RE_LOG_TRIAGE_DISCOVER_IGNORE_STEAM").map(|v| v == "1").unwrap_or(false);
    if !ignore_steam {
        let mut roots: Vec<PathBuf> = Vec::new();
        if let Some(r) = steam_root_from_registry() {
            push_unique(&mut roots, PathBuf::from(r));
        }
        for r in [
            r"C:\Program Files (x86)\Steam",
            r"C:\Program Files\Steam",
            r"D:\Steam",
            r"D:\SteamLibrary",
            r"E:\SteamLibrary",
            r"C:\SteamLibrary",
            r"E:\Steam",
            r"F:\SteamLibrary",
        ] {
            push_unique(&mut roots, PathBuf::from(r));
        }
        let mut libraries: Vec<PathBuf> = Vec::new();
        for root in &roots {
            push_unique(&mut libraries, root.clone());
            let vdf = root.join("steamapps").join("libraryfolders.vdf");
            if let Ok(text) = std::fs::read_to_string(&vdf) {
                for lib in parse_library_folders(&text) {
                    push_unique(&mut libraries, PathBuf::from(lib));
                }
            }
        }
        for lib in &libraries {
            let common = lib.join("steamapps").join("common");
            if let Ok(rd) = std::fs::read_dir(&common) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() && !is_backup_path(&p) {
                        // Skip Steam's own runtime/tool folders to keep the scan quick.
                        let name = entry.file_name().to_string_lossy().to_lowercase();
                        if name.contains("steamworks") || name.contains("proton") || name.contains("steam linux runtime") || name == BACKUP_DIRNAME {
                            continue;
                        }
                        push_unique(&mut dirs, p);
                    }
                }
            }
        }
    }
    // Explicit scan directories (CLI --scan-dir and env RE_LOG_TRIAGE_SCAN_DIRS):
    // the directory itself plus immediate subdirectories (e.g. a portable game folder).
    let mut scan: Vec<String> = extra_dirs.to_vec();
    if let Ok(env) = std::env::var("RE_LOG_TRIAGE_SCAN_DIRS") {
        for part in env.split(';') {
            let t = part.trim();
            if !t.is_empty() {
                scan.push(t.to_string());
            }
        }
    }
    for raw in scan {
        let base = PathBuf::from(raw.trim().trim_matches('"'));
        if base.is_dir() && !is_backup_path(&base) {
            // Depth 2: base, direct children and grandchildren (bench layout:
            // rftest-bench\runs\<run-name>\re2_framework_log.txt).
            collect_scan_dir(&base, 0, 2, &mut dirs);
        }
    }
    dirs
}

/// Inspect one game folder and build a DiscoveredRun if it holds any REFramework evidence.
pub fn probe_dir(dir: &Path) -> Option<DiscoveredRun> {
    if is_backup_path(dir) {
        return None;
    }
    let log = file_str(&dir.join("re2_framework_log.txt"));
    let prev = file_str(&dir.join("re2_framework_log.prev.txt"));
    let dump = file_str(&dir.join("reframework_crash.dmp"));
    let config = file_str(&dir.join("re2_fw_config.txt"));
    let revision = file_str(&dir.join("reframework_revision.txt"));
    let probe = file_str(&dir.join("probe.json"));
    if log.is_none() && prev.is_none() && dump.is_none() {
        return None;
    }
    let log_path = log.clone().or(prev.clone()).unwrap_or_default();
    let log_mtime = if log_path.is_empty() {
        0
    } else {
        std::fs::metadata(&log_path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0)
    };
    let game = dir.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    Some(DiscoveredRun {
        game,
        game_dir: dir.to_string_lossy().to_string(),
        log_path,
        log_mtime,
        log_modified: fmt_mtime(log_mtime),
        prev_log: if log.is_some() { prev } else { None },
        dump,
        config,
        revision,
        probe,
    })
}

/// Discover REFramework game folders, newest log first.
pub fn discover_runs(extra_dirs: &[String]) -> Vec<DiscoveredRun> {
    if let Ok(cap) = std::env::var("RE_LOG_TRIAGE_DISCOVER_LIMIT") {
        let _ = cap; // documented hook for tests / huge libraries
    }
    let mut runs: Vec<DiscoveredRun> = Vec::new();
    let dirs = candidate_game_dirs(extra_dirs);
    for dir in dirs.iter().take(1500) {
        if let Some(run) = probe_dir(dir) {
            if !runs.iter().any(|r| r.game_dir.eq_ignore_ascii_case(&run.game_dir)) {
                runs.push(run);
            }
        }
    }
    runs.sort_by(|a, b| b.log_mtime.cmp(&a.log_mtime).then_with(|| a.game.to_lowercase().cmp(&b.game.to_lowercase())));
    runs.truncate(24);
    runs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_library_folders() {
        let vdf = "\"libraryfolders\"\n{\n\t\"0\"\n\t{\n\t\t\"path\"\t\t\"C:\\\\Program Files (x86)\\\\Steam\"\n\t}\n\t\"1\"\n\t{\n\t\t\"path\"\t\t\"E:\\\\SteamLibrary\"\n\t}\n}";
        let libs = parse_library_folders(vdf);
        assert_eq!(libs, vec![r"C:\Program Files (x86)\Steam".to_string(), r"E:\SteamLibrary".to_string()]);
    }

    #[test]
    fn probe_requires_log_or_dump() {
        let tmp = std::env::temp_dir().join(format!("rlt_discover_probe_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        assert!(probe_dir(&tmp).is_none());
        std::fs::write(tmp.join("re2_framework_log.txt"), "x").unwrap();
        std::fs::write(tmp.join("reframework_crash.dmp"), "MDMP").unwrap();
        let run = probe_dir(&tmp).unwrap();
        assert!(run.log_path.ends_with("re2_framework_log.txt"));
        assert!(run.dump.is_some());
        assert!(run.prev_log.is_none());
        // Scratch files stay on disk: this project never deletes user-visible files.
    }

    #[test]
    fn scan_depth_two_finds_bench_layout() {
        let base = std::env::temp_dir().join(format!("rlt_discover_depth2_{}", std::process::id()));
        let run_dir = base.join("runs").join("1923-1page-master");
        let _ = std::fs::create_dir_all(&run_dir);
        std::fs::write(run_dir.join("re2_framework_log.txt"), "x").unwrap();
        std::fs::write(run_dir.join("re2_fw_config.txt"), "A=1\n").unwrap();
        // Depth 3 (base/runs/a/b) must NOT be scanned.
        let too_deep = base.join("runs").join("group").join("too-deep-run");
        let _ = std::fs::create_dir_all(&too_deep);
        std::fs::write(too_deep.join("re2_framework_log.txt"), "x").unwrap();
        let runs = discover_runs(&[base.to_string_lossy().into_owned()]);
        let hit = runs.iter().find(|r| r.game == "1923-1page-master");
        assert!(hit.is_some(), "depth-2 run folder should be discovered");
        let hit = hit.unwrap();
        assert_eq!(hit.game_dir, run_dir.to_string_lossy());
        assert!(hit.config.as_ref().map(|p| p.ends_with("re2_fw_config.txt")).unwrap_or(false));
        assert!(runs.iter().all(|r| r.game != "too-deep-run"), "depth 3 must stay unscanned");
    }

    #[test]
    fn backup_dirs_are_pruned_and_never_become_evidence() {
        let base = std::env::temp_dir().join(format!("rlt_discover_backup_{}", std::process::id()));
        let game = base.join("runs").join("GameActioned");
        let backup = game.join(BACKUP_DIRNAME).join("20261219-010101");
        let _ = std::fs::create_dir_all(&backup);
        std::fs::write(game.join("re2_framework_log.txt"), "live log").unwrap();
        std::fs::write(game.join("re2_fw_config.txt"), "LiveKey=1\n").unwrap();
        // Snapshot copies inside the backup folder (older config + log + manifest).
        std::fs::write(backup.join("re2_fw_config.txt"), "StaleBackupKey=1\n").unwrap();
        std::fs::write(backup.join("before_log.txt"), "old log").unwrap();
        std::fs::write(backup.join("re2_framework_log.txt"), "backup log").unwrap();
        // A game-looking folder nested inside the backup must never be discovered.
        let decoy = backup.join("DecoyGame");
        let _ = std::fs::create_dir_all(&decoy);
        std::fs::write(decoy.join("re2_framework_log.txt"), "decoy").unwrap();
        // Passing the backup dir itself as a scan dir yields nothing.
        let direct_backup = discover_runs(&[game.join(BACKUP_DIRNAME).to_string_lossy().into_owned()]);
        assert!(direct_backup.iter().all(|r| !r.game_dir.to_lowercase().contains(BACKUP_DIRNAME)));
        let runs = discover_runs(&[base.to_string_lossy().into_owned()]);
        assert!(runs.iter().all(|r| !r.game_dir.to_lowercase().contains(BACKUP_DIRNAME) && r.game != "DecoyGame"));
        let live = runs.iter().find(|r| r.game == "GameActioned").expect("live game discovered");
        assert!(live.config.as_ref().unwrap().ends_with("GameActioned\\re2_fw_config.txt") || live.config.as_ref().unwrap().ends_with("GameActioned/re2_fw_config.txt"));
        assert!(!live.config.as_ref().unwrap().to_lowercase().contains(BACKUP_DIRNAME));
        assert!(probe_dir(&backup).is_none());
        assert!(is_backup_path(&backup.join("anything")));
        assert!(!is_backup_path(&game));
    }
}
