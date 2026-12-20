//! Multi-run evidence matrix (port of matrix.py): rows from logs / run folders,
//! issue-bundle companions (previous log delta, config summary, revision, sidecars),
//! summary, JSON and Markdown renderers.
use crate::models::{
    dump_category_label, test_totals, AnalysisResult, EvidenceTest, MatrixCoverage, MatrixEvidence, MatrixRow,
    MatrixResult, WindowsEvent,
};
use crate::parser::{analyze_file, fmt_commas};
use crate::render::{clip_detail, fmt_g, env_ref_text};
use crate::sanitize::sanitize_text;
use crate::sidecar::load_sidecar;
use crate::win_events::{attach_windows_events, describe_event};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

pub const PREV_LOG_NAME: &str = "re2_framework_log.prev.txt";
pub const FW_CONFIG_NAME: &str = "re2_fw_config.txt";
pub const REVISION_NAME: &str = "reframework_revision.txt";

#[derive(Default)]
pub struct Bundle {
    pub prev_log: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub revision: Option<PathBuf>,
    pub sidecars: Vec<PathBuf>,
}

fn abs_path(p: &Path) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}

fn basename(p: &Path) -> String {
    p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Resolve a log file or a run / issue folder into (log_path, dump_path).
pub fn resolve_run_input(path: &str) -> Result<(PathBuf, Option<PathBuf>), String> {
    let p = PathBuf::from(path);
    let log_path = if p.is_dir() {
        let direct = p.join("re2_framework_log.txt");
        if direct.is_file() {
            direct
        } else {
            let mut candidates: Vec<String> = Vec::new();
            if let Ok(entries) = std::fs::read_dir(&p) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let lower = name.to_lowercase();
                    if lower.ends_with(".txt") && lower.contains("log") {
                        candidates.push(name);
                    }
                }
            }
            candidates.sort();
            match candidates.first() {
                Some(name) => p.join(name),
                None => return Err(format!("no REFramework log found in {path}")),
            }
        }
    } else {
        p
    };
    if !log_path.is_file() {
        return Err(format!("log file not found: {}", log_path.display()));
    }
    let abs_log = abs_path(&log_path);
    let dump = abs_log.parent().map(|d| d.join("reframework_crash.dmp")).filter(|d| d.is_file());
    Ok((log_path, dump))
}

pub fn discover_bundle(log_path: &Path) -> Bundle {
    let mut bundle = Bundle::default();
    let abs_log = abs_path(log_path);
    let Some(folder) = abs_log.parent() else {
        return bundle;
    };
    if !folder.is_dir() {
        return bundle;
    }
    let prev = folder.join(PREV_LOG_NAME);
    if prev.is_file() && abs_path(&prev) != abs_log {
        bundle.prev_log = Some(prev);
    }
    let config = folder.join(FW_CONFIG_NAME);
    if config.is_file() {
        bundle.config = Some(config);
    }
    let revision = folder.join(REVISION_NAME);
    if revision.is_file() && abs_path(&revision) != abs_log {
        bundle.revision = Some(revision);
    }
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    for name in names {
        let lower = name.to_lowercase();
        let full = folder.join(&name);
        if !full.is_file() {
            continue;
        }
        // `probe.json` is the standard sidecar; other `*metrics*.json` files are only
        // attached when they are named after this specific log (`<log_stem>_metrics.json`).
        // Otherwise a folder with several logs would attach every metrics file to every row.
        let log_stem = log_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let stem_metrics = format!("{log_stem}_metrics.json");
        if lower == "probe.json" || lower == stem_metrics {
            bundle.sidecars.push(full);
        }
    }
    bundle
}

pub fn summarize_fw_config(path: &Path, sanitize: bool) -> Result<String, String> {
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw);
    let mut settings = 0usize;
    let mut true_count = 0usize;
    let mut enabled_flags: Vec<String> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') || !trimmed.contains('=') {
            continue;
        }
        let (key, value) = trimmed.split_once('=').unwrap();
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() {
            continue;
        }
        settings += 1;
        if value.eq_ignore_ascii_case("true") {
            true_count += 1;
        }
        if key.to_lowercase().ends_with("_enabled") && value.eq_ignore_ascii_case("true") {
            enabled_flags.push(key[..key.len() - "_enabled".len()].to_string());
        }
    }
    let mut summary = format!("{settings} setting(s), {true_count} set to true");
    if !enabled_flags.is_empty() {
        let shown = enabled_flags.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
        let more = if enabled_flags.len() > 6 { format!(" (+{} more)", enabled_flags.len() - 6) } else { String::new() };
        summary.push_str(&format!("; enabled flags: {shown}{more}"));
    }
    Ok(if sanitize { sanitize_text(&summary) } else { summary })
}

pub fn summarize_revision(path: &Path, sanitize: bool) -> Result<String, String> {
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw);
    for line in text.lines() {
        let stripped = line.trim();
        if !stripped.is_empty() {
            let clipped = clip_detail(stripped, 160);
            return Ok(if sanitize { sanitize_text(&clipped) } else { clipped });
        }
    }
    Ok("(empty)".to_string())
}

pub fn summarize_prev_log(current: &AnalysisResult, prev: &AnalysisResult) -> String {
    let mut parts: Vec<String> = Vec::new();
    let cur_env = &current.environment;
    let prev_env = &prev.environment;
    if !cur_env.commit.is_empty() && !prev_env.commit.is_empty() && cur_env.commit != prev_env.commit {
        parts.push(format!(
            "REF commit {} -> {}",
            prev_env.commit.chars().take(8).collect::<String>(),
            cur_env.commit.chars().take(8).collect::<String>()
        ));
    }
    if !current.test_suites.is_empty() || !prev.test_suites.is_empty() {
        let (cp, cf, cs, cpen, _) = test_totals(&current.test_suites);
        let (pp, pf, ps, ppen, _) = test_totals(&prev.test_suites);
        parts.push(format!("tests {pp}/{pf}/{ps}/{ppen} -> {cp}/{cf}/{cs}/{cpen}"));
        let mut before: Vec<((String, String), String)> = Vec::new();
        for s in &prev.test_suites {
            for c in &s.tests {
                before.push(((c.suite.clone(), c.name.clone()), c.status.clone()));
            }
        }
        let mut after: Vec<((String, String), String)> = Vec::new();
        for s in &current.test_suites {
            for c in &s.tests {
                after.push(((c.suite.clone(), c.name.clone()), c.status.clone()));
            }
        }
        let lookup = |map: &Vec<((String, String), String)>, key: &(String, String)| -> Option<String> {
            map.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
        };
        let mut new_failures = 0usize;
        let mut fixed = 0usize;
        for (key, status) in &after {
            let prev_status = lookup(&before, key);
            if (status == "FAIL" || status == "PENDING")
                && matches!(prev_status.as_deref(), Some("PASS") | Some("SKIP") | None)
            {
                new_failures += 1;
            }
            if status == "PASS" && matches!(prev_status.as_deref(), Some("FAIL") | Some("PENDING")) {
                fixed += 1;
            }
        }
        parts.push(format!("new failures {new_failures}, fixed {fixed}"));
    }
    parts.push(format!("dumps {} -> {}", prev.call_stack_total, current.call_stack_total));
    let prev_action = prev.event_groups.iter().filter(|g| !g.is_noise).count();
    let cur_action = current.event_groups.iter().filter(|g| !g.is_noise).count();
    parts.push(format!("actionable groups {prev_action} -> {cur_action}"));
    parts.push(format!(
        "global exceptions {} -> {}",
        prev.global_exceptions.len(),
        current.global_exceptions.len()
    ));
    parts.join("; ")
}

fn format_scalar(value: &Value) -> String {
    match value {
        Value::Bool(true) => "true".to_string(),
        Value::Bool(false) => "false".to_string(),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if n.is_f64() {
                    if f.fract() == 0.0 && f.abs() < 1e15 {
                        return format!("{}", f as i64);
                    }
                    return fmt_g(f);
                }
            }
            n.to_string()
        }
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub fn default_label(log_path: &str) -> String {
    let p = Path::new(log_path);
    let name = basename(p);
    let parent = abs_path(p).parent().map(basename).unwrap_or_default();
    if name.to_lowercase() == "re2_framework_log.txt" && !parent.is_empty() {
        parent
    } else {
        name
    }
}

/// Runtime platform for the matrix column: `wine/proton` when a Wine `+seh` trace is attached or
/// the log lives under a Wine/Proton path, otherwise empty (native Windows run).
fn detect_platform(result: &AnalysisResult, log_path: &str) -> String {
    if result.wine_trace.is_some() {
        return "wine/proton".to_string();
    }
    let lower = log_path.to_lowercase().replace('\\', "/");
    if lower.contains("/proton") || lower.contains("/wine") || lower.contains("wine-") || lower.contains("proton_") {
        return "wine/proton".to_string();
    }
    String::new()
}

fn row_from_result(label: &str, log_path: &str, dump_path: Option<&Path>, result: &AnalysisResult) -> MatrixRow {
    let env = &result.environment;
    let (passed, failed, skipped, pending, _) = test_totals(&result.test_suites);
    let suites = result
        .test_suites
        .iter()
        .map(|s| format!("{} {}/{}/{}/{}", s.suite, s.passed, s.failed, s.skipped, s.pending))
        .collect::<Vec<_>>()
        .join("; ");
    let mut failing: Vec<String> = Vec::new();
    for suite in &result.test_suites {
        for case in &suite.tests {
            if case.status == "PASS" {
                continue;
            }
            let detail = if case.detail.is_empty() {
                String::new()
            } else {
                format!(" -- {}", clip_detail(&case.detail, 160))
            };
            failing.push(format!(
                "{}: {} [{}]{detail}",
                suite.suite,
                case.name,
                case.status.to_lowercase()
            ));
        }
    }
    let top_fault = result
        .fault_groups
        .first()
        .map(|g| format!("{} x{}", g.method, g.count))
        .unwrap_or_default();
    let mut crash_dump = String::new();
    let mut crash_match = String::new();
    if let Some(dump) = &result.crash_dump {
        crash_match = dump.log_match.clone();
        if !dump.exception_address.is_empty() {
            let where_text = if !dump.faulting_module.is_empty() {
                format!(
                    "{} + {} ({})",
                    dump.faulting_module,
                    dump.faulting_module_offset,
                    dump_category_label(&dump.faulting_category)
                )
            } else if dump.faulting_category == "unmapped" {
                "unmapped address (no module)".to_string()
            } else {
                "unknown module".to_string()
            };
            let kind = if dump.exception_kind.is_empty() { String::new() } else { format!(" ({})", dump.exception_kind) };
            crash_dump = format!(
                "{}: 0x{}{kind} at 0x{} in {where_text}; log cross-check: {}",
                dump.source_name, dump.exception_code, dump.exception_address, dump.log_match
            );
        } else {
            crash_dump = format!("{}: no exception stream", dump.source_name);
        }
    }
    MatrixRow {
        label: label.to_string(),
        source_name: result.meta.source_name.clone(),
        log_path: log_path.to_string(),
        platform: detect_platform(result, log_path),
        dump_source: dump_path.map(basename).unwrap_or_default(),
        game: env.game.clone(),
        tdb_version: env.tdb_version.clone(),
        ref_commit: env.commit.chars().take(8).collect(),
        ref_tag: if env.tag.is_empty() || env.tag == "no_tag" { String::new() } else { env.tag.clone() },
        ref_build: [env.build_date.as_str(), env.build_time.as_str()]
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" "),
        plugins_loaded: env.plugins.iter().filter(|p| p.status == "loaded").count(),
        dumps: result.call_stack_total,
        top_fault,
        tests_passed: passed,
        tests_failed: failed,
        tests_skipped: skipped,
        tests_pending: pending,
        suppressed: result.suppressed_total,
        test_anomalies: result
            .test_anomalies
            .iter()
            .map(|a| format!("{} {} x{}", a.kind, a.suite, a.count))
            .collect(),
        suites,
        failing,
        crash_dump,
        crash_match,
        windows_event: result.windows_events.iter().map(describe_event).collect::<Vec<_>>().join("; "),
        warnings: result.warnings.clone(),
        ..Default::default()
    }
}

fn attach_bundle(row: &mut MatrixRow, log_path: &str, result: &AnalysisResult, sanitize: bool) {
    let bundle = discover_bundle(Path::new(log_path));
    if let Some(prev_path) = &bundle.prev_log {
        row.prev_log = basename(prev_path);
        match analyze_file(prev_path, sanitize, None, &[]) {
            Ok(prev) => row.prev_summary = summarize_prev_log(result, &prev),
            Err(exc) => {
                row.prev_summary = "could not be parsed".to_string();
                row.warnings.push(format!("Previous log {} could not be parsed: {exc}", row.prev_log));
            }
        }
    }
    if let Some(config) = &bundle.config {
        row.config_source = basename(config);
        match summarize_fw_config(config, sanitize) {
            Ok(s) => row.config_summary = s,
            Err(exc) => {
                row.config_summary = "could not be read".to_string();
                row.warnings.push(format!("Config {} could not be read: {exc}", row.config_source));
            }
        }
    }
    if let Some(revision) = &bundle.revision {
        row.revision_source = basename(revision);
        match summarize_revision(revision, sanitize) {
            Ok(s) => row.revision_summary = s,
            Err(exc) => {
                row.revision_summary = "could not be read".to_string();
                row.warnings.push(format!("Revision file {} could not be read: {exc}", row.revision_source));
            }
        }
    }
    let many = bundle.sidecars.len() > 1;
    let mut sources: Vec<String> = Vec::new();
    let mut values: Map<String, Value> = Map::new();
    for path in &bundle.sidecars {
        match load_sidecar(path, sanitize) {
            Ok(metrics) => {
                sources.push(metrics.source.clone());
                for (key, value) in metrics.values.iter() {
                    let out_key = if many { format!("{}:{key}", metrics.source) } else { key.clone() };
                    values.insert(out_key, Value::String(format_scalar(value)));
                }
            }
            Err(exc) => {
                row.warnings.push(format!("Sidecar {} could not be parsed: {exc}", basename(path)));
            }
        }
    }
    row.sidecar_source = sources.join(", ");
    row.sidecar = values;
}

pub struct MatrixOptions<'a> {
    pub labels: &'a [String],
    pub sanitize: bool,
    pub auto_dump: bool,
    pub auto_bundle: bool,
    pub events: Option<&'a [WindowsEvent]>,
    pub event_window: f64,
}

fn evidence_outcome(baseline: Option<&str>, later: &[&str], last: &str) -> &'static str {
    match baseline {
        None => {
            if later.iter().any(|s| *s == "FAIL" || *s == "PENDING") {
                "new-failure"
            } else if last == "SKIP" {
                "added-skip"
            } else if last == "PASS" {
                "added-pass"
            } else if last.is_empty() {
                "absent"
            } else {
                "changed"
            }
        }
        Some("FAIL") | Some("PENDING") => match last {
            "PASS" => "red-to-green",
            "SKIP" => "became-skip",
            "" => "removed",
            "FAIL" | "PENDING" => "still-failing",
            _ => "changed",
        },
        Some("PASS") => match last {
            "FAIL" | "PENDING" => "regressed",
            "SKIP" => "became-skip",
            "PASS" => {
                if later.iter().any(|s| *s == "FAIL" || *s == "PENDING") {
                    "changed"
                } else {
                    "pass-pass"
                }
            }
            "" => "removed",
            _ => "changed",
        },
        Some("SKIP") => match last {
            "PASS" => "unskipped-pass",
            "FAIL" | "PENDING" => "new-failure",
            "SKIP" => "skipped",
            "" => "removed",
            _ => "changed",
        },
        Some(_) => "changed",
    }
}

type RowCase = (String, String, String, String);

fn find_case<'a>(row: &'a [RowCase], suite: &str, name: &str) -> Option<&'a RowCase> {
    row.iter().find(|(s, n, _, _)| s == suite && n == name)
}

fn build_evidence(rows: &[MatrixRow], cases: &[Vec<RowCase>]) -> Option<MatrixEvidence> {
    if rows.len() < 2 || rows.len() != cases.len() {
        return None;
    }
    if !rows.iter().any(|r| !r.suites.is_empty()) {
        return None;
    }
    let find = find_case;
    let mut keys: Vec<(String, String)> = Vec::new();
    for row in cases {
        for (suite, name, _, _) in row {
            let key = (suite.clone(), name.clone());
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    let mut tests: Vec<EvidenceTest> = Vec::new();
    for (suite, name) in &keys {
        let statuses: Vec<String> = cases
            .iter()
            .map(|row| find(row, suite, name).map(|c| c.2.clone()).unwrap_or_default())
            .collect();
        let baseline = statuses.first().cloned().filter(|s| !s.is_empty());
        let baseline_detail = cases.first().and_then(|row| find(row, suite, name)).map(|c| c.3.clone()).unwrap_or_default();
        // The latest state is the last row: a test that is absent from it is "removed", not "unchanged".
        let last_status = statuses.last().map(|s| s.as_str()).unwrap_or("");
        let last_detail = statuses
            .iter()
            .rposition(|s| !s.is_empty())
            .and_then(|i| find(&cases[i], suite, name))
            .map(|c| c.3.clone())
            .unwrap_or_default();
        let later: Vec<&str> = statuses.iter().skip(1).filter(|s| !s.is_empty()).map(|s| s.as_str()).collect();
        let outcome = evidence_outcome(baseline.as_deref(), &later, last_status);
        tests.push(EvidenceTest {
            suite: suite.clone(),
            name: name.clone(),
            baseline,
            statuses,
            outcome: outcome.to_string(),
            baseline_detail,
            last_detail,
        });
    }
    let rank = |o: &str| -> u8 {
        match o {
            "regressed" => 0,
            "red-to-green" => 1,
            "new-failure" => 2,
            "became-skip" => 3,
            "still-failing" => 4,
            "unskipped-pass" => 5,
            "added-pass" => 6,
            "changed" => 7,
            "removed" => 8,
            "added-skip" => 9,
            "skipped" => 10,
            "pass-pass" => 11,
            _ => 12,
        }
    };
    tests.sort_by(|a, b| (rank(&a.outcome), &a.suite, &a.name).cmp(&(rank(&b.outcome), &b.suite, &b.name)));

    // Flakiness: the same build identity (game, TDB, REF core) run more than once gives different test statuses.
    let identity = |r: &MatrixRow| -> String {
        format!("{}|{}|{}|{}|{}", r.game, r.tdb_version, r.ref_commit, r.ref_tag, r.ref_build)
    };
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let id = identity(row);
        if id.trim_matches('|').is_empty() {
            continue;
        }
        if let Some((_, idxs)) = groups.iter_mut().find(|(g, _)| *g == id) {
            idxs.push(i);
        } else {
            groups.push((id, vec![i]));
        }
    }
    let mut flaky: Vec<String> = Vec::new();
    for (_id, idxs) in &groups {
        if idxs.len() < 2 {
            continue;
        }
        for t in &tests {
            let seen: Vec<&str> = idxs
                .iter()
                .filter_map(|&i| {
                    let s = t.statuses.get(i).map(|s| s.as_str()).unwrap_or("");
                    if s.is_empty() { None } else { Some(s) }
                })
                .collect();
            if seen.len() >= 2 && seen.iter().any(|s| *s != seen[0]) {
                let runs: Vec<&str> = idxs.iter().map(|&i| rows[i].label.as_str()).collect();
                flaky.push(format!("{}: {} (same build across {}: {})", t.suite, t.name, runs.join(", "), seen.join(" -> ")));
            }
        }
    }

    let mut coverage: Vec<MatrixCoverage> = Vec::new();
    for row in rows {
        let game = if row.game.is_empty() { "?".to_string() } else { row.game.clone() };
        let tdb = if row.tdb_version.is_empty() { "?".to_string() } else { row.tdb_version.clone() };
        if let Some(c) = coverage.iter_mut().find(|c| c.game == game && c.tdb == tdb) {
            c.runs.push(row.label.clone());
        } else {
            coverage.push(MatrixCoverage { game, tdb, runs: vec![row.label.clone()] });
        }
    }

    let count = |o: &str| tests.iter().filter(|t| t.outcome == o).count();
    let mut notes: Vec<String> = Vec::new();
    if coverage.len() == 1 {
        if let Some(c) = coverage.first() {
            if c.tdb != "?" {
                notes.push(format!(
                    "TDB coverage: only {} (game {}); tests/TESTING.md asks for games on both sides of TDB 74 when the code branches on the version.",
                    c.tdb, c.game
                ));
            }
        }
    }
    let no_tests: Vec<&str> = rows.iter().filter(|r| r.suites.is_empty()).map(|r| r.label.as_str()).collect();
    if !no_tests.is_empty() {
        notes.push(format!("No test results in: {} (cannot serve as test evidence).", no_tests.join(", ")));
    }
    if count("pass-pass") > 0 {
        notes.push(format!(
            "{} test(s) pass in every run (unchanged controls or not covered by the change; they do not demonstrate a fix).",
            count("pass-pass")
        ));
    }
    for row in rows {
        if !row.test_anomalies.is_empty() {
            notes.push(format!("{}: {}", row.label, row.test_anomalies.join("; ")));
        }
    }

    Some(MatrixEvidence {
        baseline: rows[0].label.clone(),
        rows: rows.iter().map(|r| r.label.clone()).collect(),
        tests,
        flaky,
        coverage,
        notes,
    })
}

pub fn build_matrix(paths: &[String], opts: &MatrixOptions) -> Result<MatrixResult, String> {
    let mut rows: Vec<MatrixRow> = Vec::new();
    let mut cases_per_row: Vec<Vec<(String, String, String, String)>> = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        let (log_path, dump_path) = resolve_run_input(path)?;
        let mut result = analyze_file(&log_path, opts.sanitize, dump_path.as_deref().filter(|_| opts.auto_dump), &[])?;
        if let Some(events) = opts.events {
            if !events.is_empty() {
                attach_windows_events(&mut result, events, opts.event_window, None, 30.0);
            }
        }
        let label = opts
            .labels
            .get(index)
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| default_label(&log_path.to_string_lossy()));
        let mut row = row_from_result(&label, &log_path.to_string_lossy(), dump_path.as_deref().filter(|_| opts.auto_dump), &result);
        if opts.auto_bundle {
            attach_bundle(&mut row, &log_path.to_string_lossy(), &result, opts.sanitize);
        }
        cases_per_row.push(
            result
                .test_suites
                .iter()
                .flat_map(|s| {
                    s.tests
                        .iter()
                        .map(|c| (c.suite.clone(), c.name.clone(), c.status.clone(), c.detail.clone()))
                        .collect::<Vec<_>>()
                })
                .collect(),
        );
        rows.push(row);
    }
    let evidence = build_evidence(&rows, &cases_per_row);
    Ok(MatrixResult { rows, evidence })
}

fn ref_text(row: &MatrixRow) -> String {
    let mut parts = vec![if row.ref_commit.is_empty() { "unknown".to_string() } else { row.ref_commit.clone() }];
    if !row.ref_tag.is_empty() {
        parts.push(row.ref_tag.clone());
    }
    if !row.ref_build.is_empty() {
        parts.push(row.ref_build.clone());
    }
    parts.join(" ")
}

fn tests_text(row: &MatrixRow) -> String {
    let mut summary = format!(
        "{}/{}/{}/{}",
        row.tests_passed, row.tests_failed, row.tests_skipped, row.tests_pending
    );
    if !row.suites.is_empty() {
        if !row.suites.contains(';') {
            let first = row.suites.split_whitespace().next().unwrap_or("");
            summary.push_str(&format!(" ({first})"));
        } else {
            summary.push_str(&format!(" ({} suites)", row.suites.split(';').count()));
        }
    }
    summary
}

fn md_escape(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ").replace('|', "\\|")
}

fn sidecar_pairs(row: &MatrixRow, limit: usize) -> (String, usize) {
    let items: Vec<(&String, &Value)> = row.sidecar.iter().collect();
    let shown = items
        .iter()
        .take(limit)
        .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or("")))
        .collect::<Vec<_>>()
        .join(", ");
    (shown, items.len())
}

pub fn render_matrix_markdown(matrix: &MatrixResult, version: &str) -> String {
    let stamp = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let mut out: Vec<String> = Vec::new();
    out.push("# REFramework Run Matrix".to_string());
    out.push(String::new());
    out.push(format!("Generated by re-log-triage {version} at {stamp}"));
    out.push(String::new());
    let show_platform = matrix.rows.iter().any(|r| !r.platform.is_empty());
    if show_platform {
        out.push("| Run | Platform | Game / TDB | REF core | Dumps | Top fault | Tests (pass/fail/skip/pending) | Crash dump | Windows events |".to_string());
        out.push("|---|---|---|---|---:|---|---|---|---|".to_string());
    } else {
        out.push("| Run | Game / TDB | REF core | Dumps | Top fault | Tests (pass/fail/skip/pending) | Crash dump | Windows events |".to_string());
        out.push("|---|---|---|---:|---|---|---|---|".to_string());
    }
    for row in &matrix.rows {
        let game = format!(
            "{}",
            if row.game.is_empty() { "?".to_string() } else { row.game.clone() }
        ) + &if row.tdb_version.is_empty() { String::new() } else { format!(" / {}", row.tdb_version) };
        let tests = tests_text(row);
        let mut cells: Vec<String> = vec![md_escape(&row.label)];
        if show_platform {
            cells.push(md_escape(if row.platform.is_empty() { "windows" } else { &row.platform }));
        }
        cells.push(md_escape(&game));
        cells.push(md_escape(&ref_text(row)));
        cells.push(fmt_commas(row.dumps));
        cells.push(md_escape(if row.top_fault.is_empty() { "—" } else { &row.top_fault }));
        cells.push(md_escape(if tests.is_empty() { "—" } else { &tests }));
        cells.push(md_escape(if row.crash_dump.is_empty() { "—" } else { &row.crash_dump }));
        cells.push(md_escape(if row.windows_event.is_empty() { "—" } else { &row.windows_event }));
        out.push(format!("| {} |", cells.join(" | ")));
    }
    if let Some(ev) = &matrix.evidence {
        out.push(String::new());
        out.push(format!("## Evidence (first run = baseline: {})", md_escape(&ev.baseline)));
        out.push(String::new());
        let count = |o: &str| ev.tests.iter().filter(|t| t.outcome == o).count();
        out.push(format!(
            "Outcomes: {} red-to-green, {} regressed, {} new-failure, {} still-failing, {} became-skip, {} skipped, {} unskipped-pass, {} added-pass, {} pass-pass, {} removed.",
            count("red-to-green"), count("regressed"), count("new-failure"), count("still-failing"),
            count("became-skip"), count("skipped"), count("unskipped-pass"), count("added-pass"),
            count("pass-pass"), count("removed")
        ));
        out.push(String::new());
        let interesting: Vec<&EvidenceTest> = ev.tests.iter().filter(|t| t.outcome != "pass-pass").collect();
        if !interesting.is_empty() {
            let labels: Vec<String> = ev.rows.iter().map(|r| md_escape(r)).collect();
            out.push(format!("| Test | Outcome | {}", labels.join(" | ")));
            out.push(format!("|---|---|{}", "---|".repeat(ev.rows.len())));
            for t in interesting.iter().take(60) {
                let cells: Vec<String> = t.statuses.iter().map(|s| if s.is_empty() { "—".to_string() } else { s.clone() }).collect();
                out.push(format!(
                    "| {} / {} | {} | {} |",
                    md_escape(&t.suite),
                    md_escape(&t.name),
                    t.outcome,
                    cells.join(" | ")
                ));
            }
            if interesting.len() > 60 {
                out.push(format!("| … {} more test(s) in the JSON output | | |", fmt_commas(interesting.len() - 60)));
            }
            out.push(String::new());
        } else {
            out.push("No changed tests: every test has the same status in every run.".to_string());
            out.push(String::new());
        }
        let red: Vec<&EvidenceTest> = ev.tests.iter().filter(|t| t.outcome == "red-to-green").collect();
        if !red.is_empty() {
            out.push("**Red -> green (failing on the baseline, passing after the change):**".to_string());
            out.push(String::new());
            for t in red.iter().take(12) {
                out.push(format!(
                    "- `{}` / `{}` — baseline: {}; latest: {}",
                    md_escape(&t.suite),
                    md_escape(&t.name),
                    if t.baseline_detail.is_empty() { "FAIL".to_string() } else { clip_detail(&t.baseline_detail, 300) },
                    if t.last_detail.is_empty() { "PASS".to_string() } else { clip_detail(&t.last_detail, 300) }
                ));
            }
            if red.len() > 12 {
                out.push(format!("- … {} more in the JSON output", fmt_commas(red.len() - 12)));
            }
            out.push(String::new());
        }
        if !ev.flaky.is_empty() {
            out.push("**Flaky (same build, different status across runs):**".to_string());
            out.push(String::new());
            for f in &ev.flaky {
                out.push(format!("- {}", md_escape(f)));
            }
            out.push(String::new());
        }
        out.push("**Coverage:**".to_string());
        out.push(String::new());
        for c in &ev.coverage {
            out.push(format!("- game {} / TDB {}: {}", c.game, c.tdb, c.runs.join(", ")));
        }
        out.push(String::new());
        if !ev.notes.is_empty() {
            out.push("**Notes:**".to_string());
            out.push(String::new());
            for n in &ev.notes {
                out.push(format!("- {n}"));
            }
            out.push(String::new());
        }
    }
    out.push(String::new());
    out.push("## Details".to_string());
    out.push(String::new());
    for row in &matrix.rows {
        out.push(format!("### {}", row.label));
        out.push(String::new());
        out.push(format!("- File: `{}`", row.source_name));
        if !row.suites.is_empty() {
            out.push(format!("- Suites: {}", row.suites));
        }
        if !row.failing.is_empty() {
            out.push(format!("- Failing / pending tests ({}):", fmt_commas(row.failing.len())));
            for item in row.failing.iter().take(12) {
                out.push(format!("  - {item}"));
            }
            if row.failing.len() > 12 {
                out.push(format!("  - … {} more in the JSON output", fmt_commas(row.failing.len() - 12)));
            }
        }
        if !row.crash_dump.is_empty() {
            out.push(format!("- Crash dump: {}", row.crash_dump));
        }
        if !row.windows_event.is_empty() {
            out.push(format!("- Windows events: {}", row.windows_event));
        }
        if !row.prev_log.is_empty() {
            out.push(format!("- Previous log (`{}`): {}", row.prev_log, row.prev_summary));
        }
        if !row.config_source.is_empty() {
            out.push(format!("- Config (`{}`): {}", row.config_source, row.config_summary));
        }
        if !row.revision_source.is_empty() {
            out.push(format!("- Revision (`{}`): {}", row.revision_source, row.revision_summary));
        }
        if !row.sidecar_source.is_empty() {
            let (shown, total) = sidecar_pairs(row, 10);
            let more = if total > 10 { format!(" … {} more key(s) in the JSON output", total - 10) } else { String::new() };
            out.push(format!("- Sidecar (`{}`): {shown}{more}", row.sidecar_source));
        }
        if !row.warnings.is_empty() {
            out.push("- Signals:".to_string());
            for warning in row.warnings.iter().take(8) {
                out.push(format!("  - {warning}"));
            }
            if row.warnings.len() > 8 {
                out.push(format!("  - … {} more in the JSON output", fmt_commas(row.warnings.len() - 8)));
            }
        }
        if row.suites.is_empty()
            && row.failing.is_empty()
            && row.crash_dump.is_empty()
            && row.windows_event.is_empty()
            && row.prev_log.is_empty()
            && row.config_source.is_empty()
            && row.revision_source.is_empty()
            && row.sidecar_source.is_empty()
            && row.warnings.is_empty()
        {
            out.push("- No test suites, crash dump or signals in this log.".to_string());
        }
        out.push(String::new());
    }
    format!("{}\n", out.join("\n").trim_end())
}

pub fn render_matrix_summary(matrix: &MatrixResult) -> String {
    let mut lines: Vec<String> = vec!["REFramework run matrix".to_string(), String::new()];
    for row in &matrix.rows {
        lines.push(format!("Run: {} ({})", row.label, row.source_name));
        let mut env_bits: Vec<String> = Vec::new();
        if !row.platform.is_empty() {
            env_bits.push(format!("platform {}", row.platform));
        }
        if !row.game.is_empty() {
            env_bits.push(format!("game {}", row.game));
        }
        if !row.tdb_version.is_empty() {
            env_bits.push(format!("TDB {}", row.tdb_version));
        }
        env_bits.push(format!("REF core {}", ref_text(row)));
        env_bits.push(format!("{} plugin(s) loaded", row.plugins_loaded));
        lines.push(format!("  {}", env_bits.join("; ")));
        let mut dump_bits = format!("Dumps: {}", row.dumps);
        if !row.top_fault.is_empty() {
            dump_bits.push_str(&format!("; top fault: {}", row.top_fault));
        }
        lines.push(format!("  {dump_bits}"));
        if !row.suites.is_empty() {
            lines.push(format!(
                "  Tests: {} passed, {} failed, {} skipped, {} pending [{}]",
                fmt_commas(row.tests_passed),
                fmt_commas(row.tests_failed),
                fmt_commas(row.tests_skipped),
                fmt_commas(row.tests_pending),
                row.suites
            ));
        } else {
            lines.push("  Tests: none".to_string());
        }
        for item in row.failing.iter().take(6) {
            lines.push(format!("    {item}"));
        }
        if row.failing.len() > 6 {
            lines.push(format!("    ... {} more in the full report", fmt_commas(row.failing.len() - 6)));
        }
        if !row.crash_dump.is_empty() {
            lines.push(format!("  Crash dump: {}", row.crash_dump));
        }
        if !row.windows_event.is_empty() {
            lines.push(format!("  Windows events: {}", row.windows_event));
        }
        if !row.prev_log.is_empty() {
            lines.push(format!("  Previous log ({}): {}", row.prev_log, row.prev_summary));
        }
        if !row.config_source.is_empty() {
            lines.push(format!("  Config ({}): {}", row.config_source, row.config_summary));
        }
        if !row.revision_source.is_empty() {
            lines.push(format!("  Revision ({}): {}", row.revision_source, row.revision_summary));
        }
        if !row.sidecar_source.is_empty() {
            let (shown, total) = sidecar_pairs(row, 8);
            let more = if total > 8 { format!(" (+{} more in the full report)", total - 8) } else { String::new() };
            lines.push(format!("  Sidecar ({}): {shown}{more}", row.sidecar_source));
        }
        for warning in row.warnings.iter().take(4) {
            lines.push(format!("  Signal: {warning}"));
        }
        if row.warnings.len() > 4 {
            lines.push(format!("  ... {} more signal(s) in the full report", fmt_commas(row.warnings.len() - 4)));
        }
        lines.push(String::new());
    }
    if let Some(ev) = &matrix.evidence {
        let count = |o: &str| ev.tests.iter().filter(|t| t.outcome == o).count();
        lines.push(format!("Evidence (first run = baseline: {}):", ev.baseline));
        lines.push(format!(
            "  red-to-green {}; regressed {}; new-failure {}; still-failing {}; became-skip {}; skipped {}; pass-pass {}",
            count("red-to-green"), count("regressed"), count("new-failure"), count("still-failing"),
            count("became-skip"), count("skipped"), count("pass-pass")
        ));
        for t in ev.tests.iter().filter(|t| t.outcome == "red-to-green" || t.outcome == "regressed").take(8) {
            lines.push(format!(
                "  [{}] {}: {} -- baseline: {}; latest: {}",
                t.outcome,
                t.suite,
                t.name,
                if t.baseline_detail.is_empty() { t.baseline.clone().unwrap_or_default() } else { clip_detail(&t.baseline_detail, 160) },
                if t.last_detail.is_empty() { "PASS".to_string() } else { clip_detail(&t.last_detail, 160) }
            ));
        }
        for f in &ev.flaky {
            lines.push(format!("  flaky: {f}"));
        }
        for c in &ev.coverage {
            lines.push(format!("  coverage: game {} / TDB {} -- {}", c.game, c.tdb, c.runs.join(", ")));
        }
        for n in &ev.notes {
            lines.push(format!("  note: {n}"));
        }
        lines.push(String::new());
    }
    format!("{}\n", lines.join("\n").trim_end().replace('`', "'"))
}

fn esc(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Self-contained HTML table (simplified layout compared with the Python full report page).
pub fn render_matrix_html(matrix: &MatrixResult, version: &str) -> String {
    let show_platform = matrix.rows.iter().any(|r| !r.platform.is_empty());
    let platform_th = if show_platform { "<th>Platform</th>" } else { "" };
    let mut rows = String::new();
    for row in &matrix.rows {
        let game = format!(
            "{}",
            if row.game.is_empty() { "?".to_string() } else { row.game.clone() }
        ) + &if row.tdb_version.is_empty() { String::new() } else { format!(" / {}", row.tdb_version) };
        let platform_td = if show_platform {
            format!("<td>{}</td>", esc(if row.platform.is_empty() { "windows" } else { &row.platform }))
        } else {
            String::new()
        };
        rows.push_str(&format!(
            "<tr><td>{}</td>{}<td>{}</td><td>{}</td><td class=\"num\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&row.label),
            platform_td,
            esc(&game),
            esc(&ref_text(row)),
            fmt_commas(row.dumps),
            if row.top_fault.is_empty() { "—".to_string() } else { format!("<code>{}</code>", esc(&row.top_fault)) },
            esc(&if tests_text(row).is_empty() { "—".to_string() } else { tests_text(row) }),
            esc(&if row.crash_dump.is_empty() { "—".to_string() } else { row.crash_dump.clone() }),
            esc(&if row.windows_event.is_empty() { "—".to_string() } else { row.windows_event.clone() }),
        ));
    }
    let mut details = String::new();
    for row in &matrix.rows {
        details.push_str(&format!("<div class=\"panel\"><b>{}</b> · <code>{}</code>", esc(&row.label), esc(&row.source_name)));
        if !row.suites.is_empty() {
            details.push_str(&format!("<div class=\"small\">Suites: {}</div>", esc(&row.suites)));
        }
        let mut items: Vec<String> = Vec::new();
        for it in row.failing.iter().take(12) {
            items.push(esc(it));
        }
        if row.failing.len() > 12 {
            items.push(format!("… {} more in the JSON output", fmt_commas(row.failing.len() - 12)));
        }
        if !row.crash_dump.is_empty() {
            items.push(format!("<b>Crash dump</b>: {}", esc(&row.crash_dump)));
        }
        if !row.windows_event.is_empty() {
            items.push(format!("<b>Windows events</b>: {}", esc(&row.windows_event)));
        }
        if !row.prev_log.is_empty() {
            items.push(format!("<b>Previous log</b> (<code>{}</code>): {}", esc(&row.prev_log), esc(&row.prev_summary)));
        }
        if !row.config_source.is_empty() {
            items.push(format!("<b>Config</b> (<code>{}</code>): {}", esc(&row.config_source), esc(&row.config_summary)));
        }
        if !row.revision_source.is_empty() {
            items.push(format!("<b>Revision</b> (<code>{}</code>): {}", esc(&row.revision_source), esc(&row.revision_summary)));
        }
        if !row.sidecar_source.is_empty() {
            let (shown, total) = sidecar_pairs(row, 10);
            let more = if total > 10 { format!(" … {} more key(s) in the JSON output", total - 10) } else { String::new() };
            items.push(format!("<b>Sidecar</b> (<code>{}</code>): {}", esc(&row.sidecar_source), esc(&format!("{shown}{more}"))));
        }
        for warning in row.warnings.iter().take(8) {
            items.push(format!("<b>Signal</b>: {}", esc(warning)));
        }
        if row.warnings.len() > 8 {
            items.push(format!("… {} more in the JSON output", fmt_commas(row.warnings.len() - 8)));
        }
        if !items.is_empty() {
            details.push_str("<ul>");
            for it in items {
                details.push_str(&format!("<li>{it}</li>"));
            }
            details.push_str("</ul>");
        } else {
            details.push_str("<div class=\"small\">No test suites, crash dump or signals.</div>");
        }
        details.push_str("</div>");
    }
    let stamp = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>REFramework run matrix</title><style>\
body{{margin:0;font:14px/1.5 -apple-system,\"Segoe UI\",Roboto,Arial,sans-serif;background:#f4f6f9;color:#1b2430}}\
.wrap{{max-width:1200px;margin:0 auto;padding:24px}}h2{{margin:18px 0 8px}}\
.table-wrap{{overflow-x:auto;background:#fff;border:1px solid #d9dee7;border-radius:10px}}\
table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #e6eaf0;vertical-align:top}}\
th{{background:#f1f4f9;font-size:12.5px}}.num{{text-align:right}}\
code{{background:#eef1f5;border-radius:4px;padding:1px 5px;font:12.5px ui-monospace,Consolas,monospace}}\
.panel{{background:#fff;border:1px solid #d9dee7;border-radius:10px;padding:12px 16px;margin:10px 0}}\
.small{{font-size:12.5px;color:#5b6675}}footer{{color:#6b7787;font-size:12px;text-align:center;margin:18px 0}}\
</style></head><body><div class=\"wrap\"><h2>Run matrix</h2><div class=\"table-wrap\"><table><thead><tr><th>Run</th>{platform_th}<th>Game / TDB</th><th>REF core</th><th class=\"num\">Dumps</th><th>Top fault</th><th>Tests (pass/fail/skip/pending)</th><th>Crash dump</th><th>Windows events</th></tr></thead><tbody>{rows}</tbody></table></div>\
<h2>Run details</h2>{details}\
<footer>Generated offline by re-log-triage {version} at {stamp}. Paths are sanitised unless --no-sanitize was passed.</footer></div></body></html>\n"
    )
}
