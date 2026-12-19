//! Executable, reversible next steps: backup → quarantine a plugin or change a
//! config value → let the player reproduce → re-run diagnosis against the saved
//! baseline → undo. Nothing is ever deleted: every change is a move/copy into
//! `<game_dir>\re_log_triage_backup\<id>\` with a manifest for restore.
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const BACKUP_DIRNAME: &str = "re_log_triage_backup";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRecord {
    pub id: String,
    pub action: String, // disable-plugin | config-set
    pub game_dir: String,
    pub target: String,
    pub original_path: String,
    pub backup_path: String,
    pub created: String,
    pub log_snapshot: Option<String>,
    pub undone: bool,
}

fn backup_root(game_dir: &Path) -> PathBuf {
    game_dir.join(BACKUP_DIRNAME)
}

fn now_stamp() -> String {
    chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()
}

fn new_action_dir(game_dir: &Path) -> Result<(String, PathBuf), String> {
    let root = backup_root(game_dir);
    std::fs::create_dir_all(&root).map_err(|e| format!("cannot create {}: {e}", root.display()))?;
    let base = now_stamp();
    let mut id = base.clone();
    let mut n = 2;
    while root.join(&id).exists() {
        id = format!("{base}-{n}");
        n += 1;
    }
    let dir = root.join(&id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    Ok((id, dir))
}

fn snapshot_log(game_dir: &Path, action_dir: &Path) -> Option<String> {
    let log = game_dir.join("re2_framework_log.txt");
    if !log.is_file() {
        return None;
    }
    let dst = action_dir.join("before_log.txt");
    std::fs::copy(&log, &dst).ok()?;
    Some(dst.to_string_lossy().to_string())
}

fn write_manifest(action_dir: &Path, rec: &ActionRecord) -> Result<(), String> {
    let text = serde_json::to_string_pretty(rec).map_err(|e| e.to_string())?;
    std::fs::write(action_dir.join("manifest.json"), text)
        .map_err(|e| format!("cannot write manifest: {e}"))
}

fn read_manifest(action_dir: &Path) -> Option<ActionRecord> {
    let text = std::fs::read_to_string(action_dir.join("manifest.json")).ok()?;
    serde_json::from_str(&text).ok()
}

/// Validate a bare plugin file name (no path traversal, no separators).
pub fn valid_plugin_name(name: &str) -> bool {
    let t = name.trim();
    !t.is_empty()
        && t.len() <= 128
        && !t.contains('/')
        && !t.contains('\\')
        && !t.contains("..")
        && !t.contains(':')
        && !t.contains('*')
}

fn find_plugin_file(game_dir: &Path, name: &str) -> Option<PathBuf> {
    let plugins_dir = game_dir.join("reframework").join("plugins");
    let direct = plugins_dir.join(name);
    if direct.is_file() {
        return Some(direct);
    }
    fn walk(dir: &Path, name: &str, depth: usize, hits: &mut Vec<PathBuf>) {
        if depth > 2 {
            return;
        }
        if let Ok(rd) = std::fs::read_dir(dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file() && entry.file_name().to_string_lossy().eq_ignore_ascii_case(name) {
                    hits.push(p);
                } else if p.is_dir() && depth < 2 {
                    walk(&p, name, depth + 1, hits);
                }
            }
        }
    }
    let mut hits = Vec::new();
    walk(&plugins_dir, name, 0, &mut hits);
    hits.into_iter().next()
}

/// Move a plugin from `reframework\plugins` into the backup folder (never deleted).
pub fn disable_plugin(game_dir: &Path, plugin: &str) -> Result<ActionRecord, String> {
    let name = plugin.trim();
    if !valid_plugin_name(name) {
        return Err(format!("invalid plugin name '{plugin}'"));
    }
    if !game_dir.is_dir() {
        return Err(format!("game folder not found: {}", game_dir.display()));
    }
    let src = find_plugin_file(game_dir, name).ok_or_else(|| {
        format!(
            "plugin {name} not found under {} (it may already be moved out)",
            game_dir.join("reframework").join("plugins").display()
        )
    })?;
    let (id, dir) = new_action_dir(game_dir)?;
    // Keep the backup path short (plugin file directly under plugin\) so long
    // Steam library paths stay below the legacy Windows 260-character limit;
    // the original location is recorded in manifest.json.
    let file_name = src.file_name().map(|n| n.to_os_string()).unwrap_or_else(|| name.into());
    let dst = dir.join("plugin").join(&file_name);
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let log_snapshot = snapshot_log(game_dir, &dir);
    std::fs::rename(&src, &dst).map_err(|e| format!("cannot move {} to backup: {e}", src.display()))?;
    let rec = ActionRecord {
        id,
        action: "disable-plugin".to_string(),
        game_dir: game_dir.to_string_lossy().to_string(),
        target: name.to_string(),
        original_path: src.to_string_lossy().to_string(),
        backup_path: dst.to_string_lossy().to_string(),
        created: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        log_snapshot,
        undone: false,
    };
    write_manifest(&dir, &rec)?;
    Ok(rec)
}

/// Set `Key=Value` in `re2_fw_config.txt` (backup first; REF config is line based).
pub fn config_set(game_dir: &Path, key: &str, value: &str) -> Result<ActionRecord, String> {
    let k = key.trim();
    if k.is_empty() || k.len() > 96 || k.contains('=') || k.chars().any(|c| c.is_whitespace()) {
        return Err(format!("invalid config key '{key}'"));
    }
    if value.contains('\n') || value.contains('\r') {
        return Err("config value must be a single line".to_string());
    }
    if !game_dir.is_dir() {
        return Err(format!("game folder not found: {}", game_dir.display()));
    }
    let cfg = game_dir.join("re2_fw_config.txt");
    let text = std::fs::read_to_string(&cfg).unwrap_or_default();
    let (id, dir) = new_action_dir(game_dir)?;
    let backup = dir.join("re2_fw_config.txt");
    if cfg.is_file() {
        std::fs::copy(&cfg, &backup).map_err(|e| format!("cannot back up config: {e}"))?;
    }
    let log_snapshot = snapshot_log(game_dir, &dir);
    let mut found = false;
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    for line in lines.iter_mut() {
        if let Some((lk, _)) = line.split_once('=') {
            if lk.trim() == k {
                *line = format!("{k}={value}");
                found = true;
                break;
            }
        }
    }
    if !found {
        lines.push(format!("{k}={value}"));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    std::fs::write(&cfg, out).map_err(|e| format!("cannot write config: {e}"))?;
    let rec = ActionRecord {
        id,
        action: "config-set".to_string(),
        game_dir: game_dir.to_string_lossy().to_string(),
        target: format!("{k}={value}"),
        original_path: cfg.to_string_lossy().to_string(),
        backup_path: if backup.is_file() { backup.to_string_lossy().to_string() } else { String::new() },
        created: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        log_snapshot,
        undone: false,
    };
    write_manifest(&dir, &rec)?;
    Ok(rec)
}

/// List action records for a game folder (newest first).
pub fn list_actions(game_dir: &Path) -> Vec<ActionRecord> {
    let mut out: Vec<ActionRecord> = Vec::new();
    let root = backup_root(game_dir);
    if let Ok(rd) = std::fs::read_dir(&root) {
        for entry in rd.flatten() {
            if entry.path().is_dir() {
                if let Some(rec) = read_manifest(&entry.path()) {
                    out.push(rec);
                }
            }
        }
    }
    out.sort_by(|a, b| b.id.cmp(&a.id));
    out
}

/// Undo one action (`id` empty = newest active action). Never overwrites an existing file.
pub fn undo(game_dir: &Path, id: &str) -> Result<ActionRecord, String> {
    let root = backup_root(game_dir);
    let mut actions = list_actions(game_dir);
    let rec = if id.trim().is_empty() {
        actions.iter_mut().find(|r| !r.undone).cloned()
    } else {
        actions.iter_mut().find(|r| r.id == id.trim()).cloned()
    };
    let mut rec = rec.ok_or_else(|| "no backup action to undo".to_string())?;
    if rec.undone {
        return Err(format!("action {} was already undone", rec.id));
    }
    let dir = root.join(&rec.id);
    match rec.action.as_str() {
        "disable-plugin" => {
            let backup = PathBuf::from(&rec.backup_path);
            let original = PathBuf::from(&rec.original_path);
            if original.exists() {
                return Err(format!(
                    "cannot undo: {} already exists (restore manually from {} if needed)",
                    original.display(),
                    dir.display()
                ));
            }
            if !backup.is_file() {
                return Err(format!("backup file missing: {}", backup.display()));
            }
            if let Some(parent) = original.parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            }
            if let Err(e) = std::fs::rename(&backup, &original) {
                // Cross-device fallback: copy back, then park the backup beside itself
                // instead of deleting it.
                std::fs::copy(&backup, &original)
                    .map_err(|_| format!("cannot restore {}: {e}", original.display()))?;
                let parked_name = format!(
                    "restored_{}",
                    backup.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "backup".to_string())
                );
                let _ = std::fs::rename(&backup, backup.with_file_name(parked_name));
            }
        }
        "config-set" => {
            let backup = PathBuf::from(&rec.backup_path);
            let original = PathBuf::from(&rec.original_path);
            if let Some(parent) = original.parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            }
            if original.is_file() {
                // Keep the post-change config beside the manifest (never delete it),
                // then put the backed-up original content back.
                let keep = dir.join("after_undo_re2_fw_config.txt");
                if !keep.exists() {
                    let _ = std::fs::copy(&original, &keep);
                }
            }
            if backup.is_file() {
                std::fs::copy(&backup, &original).map_err(|e| format!("cannot restore {}: {e}", original.display()))?;
            } else {
                // No original config existed before config-set: park the generated one.
                let keep = dir.join("after_undo_re2_fw_config.txt");
                if original.is_file() && !keep.exists() {
                    let _ = std::fs::rename(&original, &keep);
                }
            }
        }
        other => return Err(format!("unknown action type '{other}'")),
    }
    rec.undone = true;
    write_manifest(&dir, &rec)?;
    Ok(rec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_name_validation() {
        assert!(valid_plugin_name("REFramework.NET.dll"));
        assert!(valid_plugin_name("my_mod.dll"));
        assert!(!valid_plugin_name("../evil.dll"));
        assert!(!valid_plugin_name("a\\b.dll"));
        assert!(!valid_plugin_name(""));
    }

    #[test]
    fn disable_then_undo_roundtrip() {
        let base = std::env::temp_dir().join(format!("rlt_actions_test_{}", std::process::id()));
        let game = base.join("Game");
        let plugins = game.join("reframework").join("plugins");
        let _ = std::fs::create_dir_all(&plugins);
        let plugin = plugins.join("sample_mod.dll");
        std::fs::write(&plugin, b"MZ sample").unwrap();
        std::fs::write(game.join("re2_framework_log.txt"), "log line\n").unwrap();
        let rec = disable_plugin(&game, "sample_mod.dll").unwrap();
        assert!(!plugin.exists());
        assert!(PathBuf::from(&rec.backup_path).is_file());
        assert!(rec.log_snapshot.as_ref().map(|p| PathBuf::from(p).is_file()).unwrap_or(false));
        let restored = undo(&game, &rec.id).unwrap();
        assert!(restored.undone);
        assert!(plugin.is_file());
    }

    #[test]
    fn config_set_backs_up_and_undoes() {
        let base = std::env::temp_dir().join(format!("rlt_actions_cfg_{}", std::process::id()));
        let game = base.join("Game2");
        let _ = std::fs::create_dir_all(&game);
        std::fs::write(game.join("re2_fw_config.txt"), "A=1\nCamera_Enabled=false\n").unwrap();
        let rec = config_set(&game, "Camera_Enabled", "true").unwrap();
        let text = std::fs::read_to_string(game.join("re2_fw_config.txt")).unwrap();
        assert!(text.contains("Camera_Enabled=true"));
        undo(&game, &rec.id).unwrap();
        let back = std::fs::read_to_string(game.join("re2_fw_config.txt")).unwrap();
        assert_eq!(back, "A=1\nCamera_Enabled=false\n");
    }
}
