//! re-log-triage Rust rewrite (stage 1: analyze + crash dump + summary/JSON).
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use re_log_triage_rs::{parser, render};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn usage() -> String {
    format!(
        "re-log-triage (Rust rewrite) {VERSION}\n\
Offline triage for REFramework logs. Stage 1 of the Rust port.\n\n\
USAGE:\n  re-log-triage analyze [LOG] [OPTIONS]\n  re-log-triage --version\n\n\
OPTIONS (analyze):\n  --dump PATH        attach a reframework_crash.dmp (or analyze a dump alone without LOG)\n\
  --metrics PATH     attach a JSON sidecar metrics file (repeatable)\n\
  --summary          print the plain-text evidence card\n\
  --json PATH        write machine-readable JSON to PATH\n\
  --no-sanitize      keep user names in paths\n\n\
Rust-port status: analyze (log + dump + sidecars) with --summary and --json is ported\n\
and produces byte-identical summaries and deep-equal JSON against the Python reference\n\
on the fixtures and real logs in work/auto/rust_parity.py.\n\
Still in progress (use the Python version for now): Markdown/HTML reports, compare,\n\
matrix, check, --stackwalk, Windows events, sidecar in compare, and the local web UI.\n"
    )
}

struct Options {
    log: Option<PathBuf>,
    dump: Option<PathBuf>,
    metrics: Vec<String>,
    summary: bool,
    json: Option<PathBuf>,
    no_sanitize: bool,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("re-log-triage-rs {VERSION}");
        return ExitCode::SUCCESS;
    }
    if args[0] != "analyze" {
        eprintln!(
            "re-log-triage: unsupported command '{}' (Rust port stage 1 supports 'analyze' only)",
            args[0]
        );
        return ExitCode::from(2);
    }
    let mut opts = Options {
        log: None,
        dump: None,
        metrics: Vec::new(),
        summary: false,
        json: None,
        no_sanitize: false,
    };
    let mut i = 1;
    while i < args.len() {
        let arg = args[i].clone();
        let mut take_value = |name: &str| -> Option<String> {
            i += 1;
            if i >= args.len() {
                eprintln!("re-log-triage: {name} requires a value");
                None
            } else {
                Some(args[i].clone())
            }
        };
        match arg.as_str() {
            "--dump" => match take_value("--dump") {
                Some(v) => opts.dump = Some(PathBuf::from(v)),
                None => return ExitCode::from(2),
            },
            "--metrics" => match take_value("--metrics") {
                Some(v) => opts.metrics.push(v),
                None => return ExitCode::from(2),
            },
            "--json" => match take_value("--json") {
                Some(v) => opts.json = Some(PathBuf::from(v)),
                None => return ExitCode::from(2),
            },
            "--summary" => opts.summary = true,
            "--no-sanitize" => opts.no_sanitize = true,
            "--md" | "--html" => {
                eprintln!(
                    "re-log-triage: {arg} is not yet ported to the Rust binary; use --summary or --json"
                );
                return ExitCode::from(2);
            }
            other if other.starts_with('-') => {
                eprintln!("re-log-triage: unknown option '{other}'");
                return ExitCode::from(2);
            }
            other => {
                if opts.log.is_some() {
                    eprintln!("re-log-triage: unexpected extra argument '{other}'");
                    return ExitCode::from(2);
                }
                opts.log = Some(PathBuf::from(other));
            }
        }
        i += 1;
    }
    if opts.log.is_none() && opts.dump.is_none() {
        eprintln!("re-log-triage: provide a log path, or --dump to analyze a crash dump");
        return ExitCode::from(2);
    }
    let sanitize = !opts.no_sanitize;
    let result = if let Some(log) = &opts.log {
        if !log.is_file() {
            eprintln!("re-log-triage: log file not found: {}", log.display());
            return ExitCode::from(2);
        }
        if let Some(dump) = &opts.dump {
            if !dump.is_file() {
                eprintln!("re-log-triage: crash dump not found: {}", dump.display());
                return ExitCode::from(2);
            }
        }
        parser::analyze_file(log, sanitize, opts.dump.as_deref(), &opts.metrics)
    } else {
        let dump = opts.dump.as_ref().unwrap();
        if !dump.is_file() {
            eprintln!("re-log-triage: crash dump not found: {}", dump.display());
            return ExitCode::from(2);
        }
        parser::analyze_dump_only(dump, sanitize, &opts.metrics)
    };
    let result = match result {
        Ok(r) => r,
        Err(err) => {
            eprintln!("re-log-triage: {err}");
            return ExitCode::from(2);
        }
    };
    let mut wrote = false;
    if opts.summary {
        print!("{}", render::render_analysis_summary(&result));
        wrote = true;
    }
    if let Some(json_path) = &opts.json {
        if let Some(parent) = json_path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    eprintln!("re-log-triage: cannot create {}: {e}", parent.display());
                    return ExitCode::from(2);
                }
            }
        }
        match serde_json::to_string_pretty(&result) {
            Ok(text) => match std::fs::File::create(json_path).and_then(|mut f| {
                writeln!(f, "{text}")?;
                Ok(())
            }) {
                Ok(()) => {
                    eprintln!("Wrote JSON: {}", json_path.display());
                    wrote = true;
                }
                Err(e) => {
                    eprintln!("re-log-triage: cannot write {}: {e}", json_path.display());
                    return ExitCode::from(2);
                }
            },
            Err(e) => {
                eprintln!("re-log-triage: JSON serialization failed: {e}");
                return ExitCode::from(2);
            }
        }
    }
    if !wrote {
        print!("{}", render::render_analysis_summary(&result));
    }
    ExitCode::SUCCESS
}
