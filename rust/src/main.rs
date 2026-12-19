//! re-log-triage Rust rewrite (stage 2: analyze, compare, check).
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use re_log_triage_rs::diagnose::DiagOptions;
use re_log_triage_rs::matrix::{build_matrix, render_matrix_html, render_matrix_markdown, render_matrix_summary, MatrixOptions};
use re_log_triage_rs::{check, compare, diagnose, parser, render, render_html, render_md, stackwalk, webui, win_events};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn usage() -> String {
    format!(
        "re-log-triage {VERSION} — offline triage and diagnosis for REFramework logs (single native executable, no Python needed).\n\
Running with no arguments (double-click) starts the local one-click web UI, which auto-discovers\n\
Steam game folders (libraryfolders.vdf + common install paths), picks the newest REFramework log,\n\
attaches its crash dump / previous log and shows the diagnosis immediately.\n\n\
USAGE:\n  re-log-triage ui [--port 0] [--idle-exit SECONDS] [--no-open] [--scan-dir DIR]...\n\
  re-log-triage diagnose [LOG] [--dump PATH] [--before OLD] [OPTIONS]\n\
  re-log-triage diagnose --auto [--scan-dir DIR]... [OPTIONS]\n\
  re-log-triage action list|disable-plugin|config-set|undo --game-dir DIR [OPTIONS]\n\
  re-log-triage analyze [LOG] [OPTIONS]\n  re-log-triage compare BEFORE AFTER [OPTIONS]\n  re-log-triage check LOG [--before OLD] [OPTIONS]\n  re-log-triage matrix PATHS... [OPTIONS]\n  re-log-triage --version\n\n\
ACTIONS (backup-first, undoable; nothing is deleted, everything is moved/copied into\n<game-dir>\\re_log_triage_backup\\<id>\\ with a manifest):\n\
  re-log-triage action list --game-dir DIR\n\
  re-log-triage action disable-plugin --game-dir DIR --plugin NAME.dll\n\
  re-log-triage action config-set --game-dir DIR --key KEY --value VALUE\n\
  re-log-triage action undo --game-dir DIR [--id ID]   (default: newest active action)\n\n\
MATRIX (multi-run evidence table; folders auto-attach sibling dump and issue-bundle companions):\n  --label TEXT       row label per path (repeatable)\n\
  --summary, --md PATH, --html PATH, --json PATH   outputs (default: Markdown to stdout)\n\
  --no-auto-dump     do not attach sibling reframework_crash.dmp\n\
  --no-bundle        do not discover prev log / config / revision / probe metrics\n\
  --events, --events-xml PATH, --event-window MIN, --no-sanitize\n\n\
UI: serves a self-contained page on http://127.0.0.1:<port>/?token=<session-token> with\n\
auto-discovery one-click diagnosis (newest log + dump + previous log), drag-and-drop for a\n\
log, an optional older log and an optional crash dump, player/author modes, who-to-contact\n\
routing, copy-ready ask card, backup-first disable/undo actions with before/after retest,\n\
in-page summary analysis, full evidence card text and a downloadable HTML card.\n\
Hardened: random free port by default (0; falls back to a free port if a fixed port is busy),\n\
per-run session token required for the page and API, Host/Origin checked, loopback only,\n\
auto-exits after --idle-exit seconds without requests (default 1800, 0 disables).\n\
No Python, no external network.\n\n\
DIAGNOSE (one-shot evidence-based diagnosis: verdict, confidence, evidence, next steps):\n  --auto             auto-discover the newest REFramework log in Steam libraries (and scan dirs)\n\
  --scan-dir DIR     extra folder to scan with --auto / ui (repeatable; env RE_LOG_TRIAGE_SCAN_DIRS)\n\
  --dump PATH        attach a crash dump (or diagnose a dump alone without LOG)\n\
  --before OLD       compare LOG against an older log and include regressions\n\
  --for player|author  output persona (default: player; author = mod developer debugging their mod)\n\
  --mod NAME         your mod/plugin name (with --for author; focuses findings on your mod)\n\
  --events           query the live Windows Application event log (Event 1026 / 1000)\n\
  --events-xml PATH  attach a saved wevtutil /f:xml export of Event 1026 / 1000 (repeatable)\n\
  --event-window MIN minutes after the last log line to accept events (default 5)\n\
  --metrics PATH     attach sidecar metrics to the checked log (repeatable)\n\
  --json PATH        write the machine-readable diagnosis report\n\
  --html PATH        write a self-contained HTML diagnosis card\n\
  --no-sanitize      keep user names in paths\n\n\
ANALYZE also accepts --events, --events-xml and --event-window; CHECK accepts them for the checked log.\n\n\
ANALYZE OPTIONS:\n  --dump PATH        attach a reframework_crash.dmp (or analyze a dump alone without LOG)\n\
  --metrics PATH     attach a JSON sidecar metrics file (repeatable)\n\
  --summary          print the plain-text evidence card\n\
  --md PATH          write the full Markdown report\n\
  --html PATH        write the full self-contained HTML report\n\
  --json PATH        write machine-readable JSON to PATH\n\
  --stackwalk [PATH] run minidump-stackwalk on --dump for real crashing-thread frames\n\
                     (PATH optional; default looks for minidump-stackwalk on PATH;\n\
                     install with: cargo install minidump-stackwalk)\n\
  --symbols-url URL  symbol server URL passed to minidump-stackwalk (repeatable; implies\n\
                     network access; requires --stackwalk; default offline)\n\
  --no-sanitize      keep user names in paths\n\
  Without --summary/--md/--html/--json the Markdown report is printed to stdout.\n\n\
COMPARE OPTIONS:\n  --before-metrics PATH / --after-metrics PATH   sidecar metrics (repeatable)\n\
  --summary, --md PATH, --html PATH, --json PATH, --no-sanitize\n\
  Without --summary/--md/--html/--json the comparison Markdown is printed to stdout.\n\n\
CHECK OPTIONS:\n  --before LOG       check regressions of LOG against this older log\n\
  --dump PATH        attach a crash dump to the checked log\n\
  --metrics PATH     attach sidecar metrics to the checked log (repeatable)\n\
  --checks NAMES     comma-separated check names (default single: test-failed,test-pending,\n\
                     suite-mismatch,dump-mismatch; default with --before: regression,dump-mismatch)\n\
  --json PATH        write check results as JSON\n\
  Exit codes: 0 pass, 1 check failed, 2 usage error.\n\n\
Everything (ui, diagnose, analyze, compare, check, matrix, actions, Windows events) runs\n\
in this single Rust executable. The Python implementation remains only as a parity oracle.\n"
    )
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    let text = serde_json::to_string_pretty(value).map_err(|e| format!("JSON serialization failed: {e}"))?;
    std::fs::File::create(path)
        .and_then(|mut f| {
            writeln!(f, "{text}")?;
            Ok(())
        })
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    eprintln!("Wrote JSON: {}", path.display());
    Ok(())
}

fn value_arg(args: &[String], i: &mut usize, name: &str) -> Result<String, String> {
    *i += 1;
    if *i >= args.len() {
        Err(format!("{name} requires a value"))
    } else {
        Ok(args[*i].clone())
    }
}

fn require_file(path: &str, label: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(path);
    if !p.is_file() {
        return Err(format!("{label} not found: {path}"));
    }
    Ok(p)
}

fn attach_events_from_args(
    live: bool,
    xml_paths: &[String],
    window: f64,
    sanitize: bool,
    result: &mut re_log_triage_rs::models::AnalysisResult,
) -> Result<(), String> {
    if !live && xml_paths.is_empty() {
        return Ok(());
    }
    for path in xml_paths {
        require_file(path, "events XML")?;
    }
    let events = win_events::collect_events(live, xml_paths, sanitize)?;
    win_events::attach_windows_events(result, &events, window, None, 30.0);
    Ok(())
}

fn cmd_analyze(args: &[String]) -> Result<u8, String> {
    let mut log: Option<PathBuf> = None;
    let mut dump: Option<PathBuf> = None;
    let mut metrics: Vec<String> = Vec::new();
    let mut summary = false;
    let mut json: Option<PathBuf> = None;
    let mut sanitize = true;
    let mut events_live = false;
    let mut events_xml: Vec<String> = Vec::new();
    let mut event_window = 5.0f64;
    let mut md: Option<PathBuf> = None;
    let mut html: Option<PathBuf> = None;
    let mut stackwalk_bin: Option<String> = None;
    let mut symbols_urls: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dump" => dump = Some(require_file(&value_arg(args, &mut i, "--dump")?, "crash dump")?),
            "--metrics" => {
                let v = value_arg(args, &mut i, "--metrics")?;
                require_file(&v, "metrics file")?;
                metrics.push(v);
            }
            "--json" => json = Some(PathBuf::from(value_arg(args, &mut i, "--json")?)),
            "--md" => md = Some(PathBuf::from(value_arg(args, &mut i, "--md")?)),
            "--html" => html = Some(PathBuf::from(value_arg(args, &mut i, "--html")?)),
            "--summary" => summary = true,
            "--no-sanitize" => sanitize = false,
            "--events" => events_live = true,
            "--events-xml" => events_xml.push(value_arg(args, &mut i, "--events-xml")?),
            "--event-window" => {
                event_window = value_arg(args, &mut i, "--event-window")?.parse::<f64>().map_err(|_| "--event-window must be a number".to_string())?;
            }
            "--stackwalk" => {
                // argparse nargs="?": optional PATH value, default "auto".
                if i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    i += 1;
                    stackwalk_bin = Some(args[i].clone());
                } else {
                    stackwalk_bin = Some("auto".to_string());
                }
            }
            "--symbols-url" => symbols_urls.push(value_arg(args, &mut i, "--symbols-url")?),
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            other => {
                if log.is_some() {
                    return Err(format!("unexpected extra argument '{other}'"));
                }
                log = Some(require_file(other, "log file")?);
            }
        }
        i += 1;
    }
    if log.is_none() && dump.is_none() {
        return Err("provide a log path, or --dump to analyze a crash dump".to_string());
    }
    if !symbols_urls.is_empty() && stackwalk_bin.is_none() {
        return Err("--symbols-url requires --stackwalk".to_string());
    }
    if stackwalk_bin.is_some() && dump.is_none() {
        return Err("--stackwalk requires --dump".to_string());
    }
    let mut result = if let Some(log) = &log {
        parser::analyze_file(log, sanitize, dump.as_deref(), &metrics).map_err(|e| e.to_string())?
    } else {
        parser::analyze_dump_only(dump.as_ref().unwrap(), sanitize, &metrics).map_err(|e| e.to_string())?
    };
    attach_events_from_args(events_live, &events_xml, event_window, sanitize, &mut result)?;
    if let (Some(sw), Some(dump_path)) = (&stackwalk_bin, &dump) {
        if let Some(dump_info) = result.crash_dump.as_mut() {
            let binary = if sw == "auto" { None } else { Some(sw.as_str()) };
            let info = stackwalk::run_stackwalk(
                &dump_path.to_string_lossy(),
                binary,
                &symbols_urls,
                90,
                sanitize,
            )?;
            dump_info.stackwalk = Some(info);
        }
    }
    let mut wrote = false;
    if summary {
        print!("{}", render::render_analysis_summary(&result));
        wrote = true;
    }
    if let Some(path) = &md {
        write_text(path, &render_md::render_analysis_markdown(&result), "Markdown")?;
        wrote = true;
    }
    if let Some(path) = &html {
        write_text(path, &render_html::render_analysis_html(&result), "HTML")?;
        wrote = true;
    }
    if let Some(path) = &json {
        write_json(path, &result)?;
        wrote = true;
    }
    if !wrote {
        print!("{}", render_md::render_analysis_markdown(&result));
    }
    Ok(0)
}

fn cmd_compare(args: &[String]) -> Result<u8, String> {
    let mut before: Option<PathBuf> = None;
    let mut after: Option<PathBuf> = None;
    let mut before_metrics: Vec<String> = Vec::new();
    let mut after_metrics: Vec<String> = Vec::new();
    let mut summary = false;
    let mut json: Option<PathBuf> = None;
    let mut md: Option<PathBuf> = None;
    let mut html: Option<PathBuf> = None;
    let mut sanitize = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--before-metrics" => {
                let v = value_arg(args, &mut i, "--before-metrics")?;
                require_file(&v, "metrics file")?;
                before_metrics.push(v);
            }
            "--after-metrics" => {
                let v = value_arg(args, &mut i, "--after-metrics")?;
                require_file(&v, "metrics file")?;
                after_metrics.push(v);
            }
            "--json" => json = Some(PathBuf::from(value_arg(args, &mut i, "--json")?)),
            "--md" => md = Some(PathBuf::from(value_arg(args, &mut i, "--md")?)),
            "--html" => html = Some(PathBuf::from(value_arg(args, &mut i, "--html")?)),
            "--summary" => summary = true,
            "--no-sanitize" => sanitize = false,
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            other => {
                let path = require_file(other, "log file")?;
                if before.is_none() {
                    before = Some(path);
                } else if after.is_none() {
                    after = Some(path);
                } else {
                    return Err(format!("unexpected extra argument '{other}'"));
                }
            }
        }
        i += 1;
    }
    let (Some(before), Some(after)) = (before, after) else {
        return Err("compare requires BEFORE and AFTER log paths".to_string());
    };
    let b = parser::analyze_file(&before, sanitize, None, &before_metrics).map_err(|e| e.to_string())?;
    let a = parser::analyze_file(&after, sanitize, None, &after_metrics).map_err(|e| e.to_string())?;
    let cmp = compare::compare_analyses(&b, &a);
    let mut wrote = false;
    if summary {
        print!("{}", render::render_comparison_summary(&cmp));
        wrote = true;
    }
    if let Some(path) = &md {
        write_text(path, &render_md::render_comparison_markdown(&cmp), "Markdown")?;
        wrote = true;
    }
    if let Some(path) = &html {
        write_text(path, &render_html::render_comparison_html(&cmp), "HTML")?;
        wrote = true;
    }
    if let Some(path) = &json {
        write_json(path, &cmp)?;
        wrote = true;
    }
    if !wrote {
        print!("{}", render_md::render_comparison_markdown(&cmp));
    }
    Ok(0)
}

fn cmd_check(args: &[String]) -> Result<u8, String> {
    let mut log: Option<PathBuf> = None;
    let mut before: Option<PathBuf> = None;
    let mut dump: Option<PathBuf> = None;
    let mut metrics: Vec<String> = Vec::new();
    let mut checks_arg: Option<String> = None;
    let mut json: Option<PathBuf> = None;
    let mut sanitize = true;
    let mut events_live = false;
    let mut events_xml: Vec<String> = Vec::new();
    let mut event_window = 5.0f64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--before" => before = Some(require_file(&value_arg(args, &mut i, "--before")?, "before log")?),
            "--dump" => dump = Some(require_file(&value_arg(args, &mut i, "--dump")?, "crash dump")?),
            "--metrics" => {
                let v = value_arg(args, &mut i, "--metrics")?;
                require_file(&v, "metrics file")?;
                metrics.push(v);
            }
            "--checks" => checks_arg = Some(value_arg(args, &mut i, "--checks")?),
            "--json" => json = Some(PathBuf::from(value_arg(args, &mut i, "--json")?)),
            "--no-sanitize" => sanitize = false,
            "--events" => events_live = true,
            "--events-xml" => events_xml.push(value_arg(args, &mut i, "--events-xml")?),
            "--event-window" => {
                event_window = value_arg(args, &mut i, "--event-window")?.parse::<f64>().map_err(|_| "--event-window must be a number".to_string())?;
            }
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            other => {
                if log.is_some() {
                    return Err(format!("unexpected extra argument '{other}'"));
                }
                log = Some(require_file(other, "log file")?);
            }
        }
        i += 1;
    }
    let Some(log) = log else {
        return Err("check requires a log path".to_string());
    };
    let mode = if before.is_some() { "compare" } else { "single" };
    let checks: Vec<String> = match &checks_arg {
        Some(text) => check::parse_checks(text, mode)?,
        None => {
            let defaults: &[&str] = if mode == "compare" { &check::DEFAULT_COMPARE } else { &check::DEFAULT_SINGLE };
            defaults.iter().map(|s| s.to_string()).collect()
        }
    };
    let mut after = parser::analyze_file(&log, sanitize, dump.as_deref(), &metrics).map_err(|e| e.to_string())?;
    attach_events_from_args(events_live, &events_xml, event_window, sanitize, &mut after)?;
    let result = if let Some(before_path) = &before {
        let b = parser::analyze_file(before_path, sanitize, None, &[]).map_err(|e| e.to_string())?;
        let cmp = compare::compare_analyses(&b, &after);
        check::evaluate_compare(&cmp, &checks)?
    } else {
        check::evaluate_single(&after, &checks)?
    };
    print!("{}", check::render_check_text(&result));
    if let Some(path) = &json {
        write_json(path, &result)?;
    }
    Ok(if result.passed { 0 } else { 1 })
}

fn cmd_diagnose(args: &[String]) -> Result<u8, String> {
    let mut log: Option<PathBuf> = None;
    let mut dump: Option<PathBuf> = None;
    let mut before: Option<PathBuf> = None;
    let mut metrics: Vec<String> = Vec::new();
    let mut json: Option<PathBuf> = None;
    let mut html: Option<PathBuf> = None;
    let mut sanitize = true;
    let mut persona = "player".to_string();
    let mut mod_name = String::new();
    let mut events_live = false;
    let mut events_xml: Vec<String> = Vec::new();
    let mut event_window = 5.0f64;
    let mut auto_mode = false;
    let mut scan_dirs: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--auto" => auto_mode = true,
            "--scan-dir" => scan_dirs.push(value_arg(args, &mut i, "--scan-dir")?),
            "--dump" => dump = Some(require_file(&value_arg(args, &mut i, "--dump")?, "crash dump")?),
            "--before" => before = Some(require_file(&value_arg(args, &mut i, "--before")?, "before log")?),
            "--metrics" => {
                let v = value_arg(args, &mut i, "--metrics")?;
                require_file(&v, "metrics file")?;
                metrics.push(v);
            }
            "--json" => json = Some(PathBuf::from(value_arg(args, &mut i, "--json")?)),
            "--html" => html = Some(PathBuf::from(value_arg(args, &mut i, "--html")?)),
            "--for" => {
                let v = value_arg(args, &mut i, "--for")?.to_lowercase();
                if v != "player" && v != "author" {
                    return Err("--for must be 'player' or 'author'".to_string());
                }
                persona = v;
            }
            "--mod" => mod_name = value_arg(args, &mut i, "--mod")?,
            "--events" => events_live = true,
            "--events-xml" => events_xml.push(value_arg(args, &mut i, "--events-xml")?),
            "--event-window" => {
                event_window = value_arg(args, &mut i, "--event-window")?.parse::<f64>().map_err(|_| "--event-window must be a number".to_string())?;
            }
            "--no-sanitize" => sanitize = false,
            "--md" | "--summary" => {
                return Err(format!("{} is not a diagnose option; diagnose always prints its text card (use --html/--json for files)", args[i]));
            }
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            other => {
                if log.is_some() {
                    return Err(format!("unexpected extra argument '{other}'"));
                }
                log = Some(require_file(other, "log file")?);
            }
        }
        i += 1;
    }
    if auto_mode {
        let runs = re_log_triage_rs::discover::discover_runs(&scan_dirs);
        let Some(run) = runs.iter().find(|r| !r.log_path.is_empty() || r.dump.is_some()) else {
            return Err("auto-discovery found no re2_framework_log.txt / reframework_crash.dmp (use --scan-dir DIR or RE_LOG_TRIAGE_SCAN_DIRS)".to_string());
        };
        eprintln!(
            "Discovered: {} ({}) — log modified {}",
            run.game,
            run.game_dir,
            if run.log_modified.is_empty() { "(no log)" } else { &run.log_modified }
        );
        if log.is_none() && !run.log_path.is_empty() {
            log = Some(PathBuf::from(&run.log_path));
        }
        if dump.is_none() {
            if let Some(d) = &run.dump {
                dump = Some(PathBuf::from(d));
            }
        }
        if before.is_none() {
            // Prefer the log snapshot captured right before our own last action.
            for rec in re_log_triage_rs::actions::list_actions(Path::new(&run.game_dir)) {
                if let Some(snap) = &rec.log_snapshot {
                    if Path::new(snap).is_file() {
                        before = Some(PathBuf::from(snap));
                        break;
                    }
                }
            }
            if before.is_none() {
                if let Some(p) = &run.prev_log {
                    before = Some(PathBuf::from(p));
                }
            }
        }
    }
    if log.is_none() && dump.is_none() {
        return Err("provide a log path, or --dump to diagnose a crash dump, or --auto".to_string());
    }
    let opts = DiagOptions {
        persona: persona.clone(),
        mod_name: mod_name.clone(),
    };
    let report = if let Some(before_path) = &before {
        let Some(log_path) = &log else {
            return Err("--before requires a log path".to_string());
        };
        let b = parser::analyze_file(before_path, sanitize, None, &[]).map_err(|e| e.to_string())?;
        let mut a = parser::analyze_file(log_path, sanitize, dump.as_deref(), &metrics).map_err(|e| e.to_string())?;
        attach_events_from_args(events_live, &events_xml, event_window, sanitize, &mut a)?;
        diagnose::diagnose_compare(&compare::compare_analyses(&b, &a), &opts)
    } else if let Some(log_path) = &log {
        let mut r = parser::analyze_file(log_path, sanitize, dump.as_deref(), &metrics).map_err(|e| e.to_string())?;
        attach_events_from_args(events_live, &events_xml, event_window, sanitize, &mut r)?;
        diagnose::diagnose_single(&r, &opts)
    } else {
        let mut r = parser::analyze_dump_only(dump.as_ref().unwrap(), sanitize, &metrics).map_err(|e| e.to_string())?;
        attach_events_from_args(events_live, &events_xml, event_window, sanitize, &mut r)?;
        diagnose::diagnose_single(&r, &opts)
    };
    if let Some(path) = &html {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            }
        }
        std::fs::write(path, diagnose::render_diagnosis_html(&report))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        eprintln!("Wrote HTML: {}", path.display());
    }
    if let Some(path) = &json {
        write_json(path, &report)?;
    }
    print!("{}", diagnose::render_diagnosis_text(&report));
    Ok(0)
}

fn write_text(path: &Path, text: &str, label: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    std::fs::write(path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    eprintln!("Wrote {label}: {}", path.display());
    Ok(())
}

fn cmd_matrix(args: &[String]) -> Result<u8, String> {
    let mut paths: Vec<String> = Vec::new();
    let mut labels: Vec<String> = Vec::new();
    let mut md: Option<PathBuf> = None;
    let mut html: Option<PathBuf> = None;
    let mut json: Option<PathBuf> = None;
    let mut summary = false;
    let mut auto_dump = true;
    let mut auto_bundle = true;
    let mut sanitize = true;
    let mut events_live = false;
    let mut events_xml: Vec<String> = Vec::new();
    let mut event_window = 5.0f64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--label" => labels.push(value_arg(args, &mut i, "--label")?),
            "--md" => md = Some(PathBuf::from(value_arg(args, &mut i, "--md")?)),
            "--html" => html = Some(PathBuf::from(value_arg(args, &mut i, "--html")?)),
            "--json" => json = Some(PathBuf::from(value_arg(args, &mut i, "--json")?)),
            "--summary" => summary = true,
            "--no-auto-dump" => auto_dump = false,
            "--no-bundle" => auto_bundle = false,
            "--no-sanitize" => sanitize = false,
            "--events" => events_live = true,
            "--events-xml" => events_xml.push(value_arg(args, &mut i, "--events-xml")?),
            "--event-window" => {
                event_window = value_arg(args, &mut i, "--event-window")?.parse::<f64>().map_err(|_| "--event-window must be a number".to_string())?;
            }
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            other => paths.push(other.to_string()),
        }
        i += 1;
    }
    if paths.is_empty() {
        return Err("matrix requires at least one log path or run folder".to_string());
    }
    for path in &events_xml {
        require_file(path, "events XML")?;
    }
    let events = if events_live || !events_xml.is_empty() {
        Some(win_events::collect_events(events_live, &events_xml, sanitize)?)
    } else {
        None
    };
    let opts = MatrixOptions {
        labels: &labels,
        sanitize,
        auto_dump,
        auto_bundle,
        events: events.as_deref(),
        event_window,
    };
    let matrix = build_matrix(&paths, &opts)?;
    let mut wrote = false;
    if summary {
        print!("{}", render_matrix_summary(&matrix));
        wrote = true;
    }
    if let Some(path) = &md {
        write_text(path, &render_matrix_markdown(&matrix, VERSION), "Markdown")?;
        wrote = true;
    }
    if let Some(path) = &html {
        write_text(path, &render_matrix_html(&matrix, VERSION), "HTML")?;
        wrote = true;
    }
    if let Some(path) = &json {
        write_json(path, &matrix)?;
        wrote = true;
    }
    if !wrote {
        print!("{}", render_matrix_markdown(&matrix, VERSION));
    }
    Ok(0)
}

fn cmd_ui(args: &[String]) -> Result<u8, String> {
    let mut port: u16 = 0;
    let mut open_browser = true;
    let mut idle_secs: u64 = 1800;
    let mut scan_dirs: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                let v = value_arg(args, &mut i, "--port")?;
                port = v.parse::<u16>().map_err(|_| "--port must be a number between 0 and 65535".to_string())?;
            }
            "--idle-exit" => {
                let v = value_arg(args, &mut i, "--idle-exit")?;
                idle_secs = v.parse::<u64>().map_err(|_| "--idle-exit must be a non-negative number of seconds".to_string())?;
            }
            "--scan-dir" => scan_dirs.push(value_arg(args, &mut i, "--scan-dir")?),
            "--no-open" => open_browser = false,
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            other => return Err(format!("unexpected argument '{other}'")),
        }
        i += 1;
    }
    webui::serve_with_dirs(port, open_browser, idle_secs, scan_dirs)?;
    Ok(0)
}

fn cmd_action(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("action requires: list | disable-plugin | config-set | undo".to_string());
    }
    let op = args[0].as_str();
    let mut game_dir: Option<String> = None;
    let mut plugin = String::new();
    let mut key = String::new();
    let mut value = String::new();
    let mut id = String::new();
    let mut as_json = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--game-dir" => game_dir = Some(value_arg(args, &mut i, "--game-dir")?),
            "--plugin" => plugin = value_arg(args, &mut i, "--plugin")?,
            "--key" => key = value_arg(args, &mut i, "--key")?,
            "--value" => value = value_arg(args, &mut i, "--value")?,
            "--id" => id = value_arg(args, &mut i, "--id")?,
            "--json" => as_json = true,
            other => return Err(format!("unknown action option '{other}'")),
        }
        i += 1;
    }
    let Some(dir_raw) = game_dir else {
        return Err("--game-dir DIR is required".to_string());
    };
    let dir = PathBuf::from(&dir_raw);
    if !dir.is_dir() {
        return Err(format!("game folder not found: {dir_raw}"));
    }
    use re_log_triage_rs::actions;
    let record = match op {
        "list" => {
            let list = actions::list_actions(&dir);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?);
            } else if list.is_empty() {
                println!("No backup actions in {}", dir.join(actions::BACKUP_DIRNAME).display());
            } else {
                for r in &list {
                    println!("[{}] {} {} -> {} ({})", if r.undone { "undone" } else { "active" }, r.action, r.target, r.backup_path, r.created);
                }
            }
            return Ok(0);
        }
        "disable-plugin" => actions::disable_plugin(&dir, &plugin)?,
        "config-set" => actions::config_set(&dir, &key, &value)?,
        "undo" => actions::undo(&dir, &id)?,
        other => return Err(format!("unknown action '{other}' (use list, disable-plugin, config-set, undo)")),
    };
    if as_json {
        println!("{}", serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?);
    } else if record.undone {
        println!("Restored {} [{}]: {} -> {}", record.action, record.id, record.target, record.original_path);
    } else {
        // Backup paths are absolute; show the path relative to the game folder
        // instead of gluing a "backup/" prefix onto a drive-letter path.
        let shown = Path::new(&record.backup_path)
            .strip_prefix(&dir)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| record.backup_path.clone());
        println!("Done {} [{}]: {} -> backup folder: {}", record.action, record.id, record.target, shown);
        if let Some(snap) = &record.log_snapshot {
            println!("Log snapshot before the change: {snap}");
        }
    }
    Ok(0)
}

fn run() -> Result<u8, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        // Double-click / no arguments: start the one-click local UI directly.
        return cmd_ui(&[]);
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return Ok(0);
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("re-log-triage {VERSION}");
        return Ok(0);
    }
    match args[0].as_str() {
        "ui" => cmd_ui(&args[1..]),
        "diagnose" => cmd_diagnose(&args[1..]),
        "analyze" => cmd_analyze(&args[1..]),
        "compare" => cmd_compare(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "matrix" => cmd_matrix(&args[1..]),
        "action" => cmd_action(&args[1..]),
        other => Err(format!(
            "unsupported command '{other}' (supported: ui, diagnose, analyze, compare, check, matrix, action)"
        )),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            if err.starts_with("unknown command") || err.contains("not yet ported") {
                eprintln!("re-log-triage: {err}");
            } else {
                eprintln!("re-log-triage: {err}");
            }
            ExitCode::from(2)
        }
    }
}
