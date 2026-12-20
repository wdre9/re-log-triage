//! re-log-triage Rust rewrite (stage 2: analyze, compare, check).
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use re_log_triage_rs::diagnose::DiagOptions;
use re_log_triage_rs::matrix::{build_matrix, render_matrix_html, render_matrix_markdown, render_matrix_summary, MatrixOptions};
use re_log_triage_rs::{bundle, check, compare, diagnose, i18n, parser, render, render_html, render_md, stackwalk, webui, win_events, wine};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn usage() -> String {
    if i18n::global().is_zh() {
        return format!(
            "re-log-triage {VERSION} —— 离线 REFramework 日志分析与证据驱动诊断（单一原生可执行文件，无需 Python）。\n\
无参数运行（双击）会启动本地一键诊断网页：自动查找 Steam 游戏目录中最新的 REFramework 日志/旧日志/崩溃转储，\n\
直接给出结论、置信度、证据、该找谁（模组作者 / REFramework / 环境），并可复制提问卡片、备份移出插件、撤销与复测验收。\n\n\
用法：\n  re-log-triage [--lang en|zh] <命令> ...   全局语言开关（可放在命令前后；环境变量 RE_LOG_TRIAGE_LANG；默认 en）\n\
  re-log-triage ui [--port 0] [--idle-exit 秒] [--no-open] [--scan-dir 目录]...\n\
  re-log-triage diagnose [日志|运行目录|ZIP] [--dump 转储] [--before 旧日志] [--for player|author] [--mod 名称]\n\
                            [--auto] [--auto-evidence] [--wine-log +seh轨迹] [--scan-dir 目录]... [--events] [--events-xml 文件] [--json 文件] [--html 文件]\n\
  re-log-triage diagnose --auto [--scan-dir 目录]...\n\
  re-log-triage action list|disable-plugin|config-set|undo --game-dir 目录 [选项]\n\
  re-log-triage analyze [日志|运行目录|ZIP] [--dump 转储] [--auto-evidence] [--wine-log +seh轨迹] [--metrics JSON] [--summary] [--md 文件] [--html 文件] [--json 文件]\n\
                         [--stackwalk [路径]] [--symbols-url URL] [--events] [--events-xml 文件]\n\
  re-log-triage compare 旧日志 新日志 [--summary] [--md 文件] [--html 文件] [--json 文件]\n\
  re-log-triage check 日志 [--before 旧日志] [--checks 名称列表] [--json 文件]\n\
  re-log-triage matrix 路径... [--summary] [--md 文件] [--html 文件] [--json 文件]\n\
  re-log-triage --version\n\n\
语言：--lang en（默认，全英文）或 --lang zh（中文说明 + 英文技术术语）；UI 支持 ?lang=zh|en 切换。\n\
诊断置信度：confirmed 只来自交叉校验的事实（log+dump 匹配、Windows 事件 1026/1000、插件跳过原因、失败测试）；\n\
仅单份日志的推断最高为 likely，证据不足为 possible 并列出缺失证据。\n\
action 操作只移动/复制到 <game-dir>\\re_log_triage_backup\\<id>\\ 并写入 manifest，不删除任何文件，可一键撤销。\n\
check 退出码：0 通过，1 检查失败，2 用法错误。无需 Python，除显式 --symbols-url 外不联网。\n"
        );
    }
    format!(
        "re-log-triage {VERSION} — offline triage and diagnosis for REFramework logs (single native executable, no Python needed).\n\
Running with no arguments (double-click) starts the local one-click web UI, which auto-discovers\n\
Steam game folders (libraryfolders.vdf + common install paths), picks the newest REFramework log,\n\
attaches its crash dump / previous log and shows the diagnosis immediately.\n\n\
USAGE:\n  re-log-triage [--lang en|zh] <command> ...   (global option, may appear before or after the command;\n\
                                                env RE_LOG_TRIAGE_LANG as fallback; default: en)\n\
  re-log-triage ui [--port 0] [--idle-exit SECONDS] [--no-open] [--scan-dir DIR]...\n\
  re-log-triage diagnose [LOG] [--dump PATH] [--before OLD] [OPTIONS]\n\
  re-log-triage diagnose --auto [--scan-dir DIR]... [OPTIONS]\n\
  re-log-triage action list|disable-plugin|config-set|undo --game-dir DIR [OPTIONS]\n\
  re-log-triage analyze [LOG] [OPTIONS]\n  re-log-triage compare BEFORE AFTER [OPTIONS]\n  re-log-triage check LOG [--before OLD] [OPTIONS]\n  re-log-triage matrix PATHS... [OPTIONS]\n  re-log-triage --version\n\n\
ACTIONS (backup-first, undoable; nothing is deleted, everything is moved/copied into\n<game-dir>\\re_log_triage_backup\\<id>\\ with a manifest):\n\
  re-log-triage action list --game-dir DIR\n\
  re-log-triage action disable-plugin --game-dir DIR --plugin NAME.dll\n\
  re-log-triage action config-set --game-dir DIR --key KEY --value VALUE\n\
  re-log-triage action undo --game-dir DIR [--id ID]   (default: newest active action)\n\n\
PR-CARD (one command for PR evidence: compare + matrix evidence + check gate; first run = baseline):\n\
  re-log-triage pr-card BASELINE CANDIDATE [CANDIDATE...] [options]\n\
  --label TEXT       row label per path (repeatable; the first label belongs to the baseline)\n\
  --checks NAMES     comma-separated compare check names (default: regression,test-weakened,\n\
                     skip-growth,test-count-drop,test-infra,run-incomplete)\n\
  --out PATH         write the Markdown evidence card to PATH (default: print it)\n\
  --json PATH        write the whole card (comparison + checks + matrix evidence) as JSON\n\
  --github-comment REF   also post the paste-ready comment to a GitHub issue/PR (owner/repo#N or\n\
                     https://github.com/owner/repo/pull/N); needs curl and GH_TOKEN / GITHUB_TOKEN\n\
  --no-auto-dump, --no-bundle, --no-sanitize\n\
  Exit codes: 0 ready (all checks passed), 1 checks failed, 2 usage error.\n\n\
MATRIX (multi-run evidence table; folders auto-attach sibling dump and issue-bundle companions):\n\
  With two or more runs that contain tests, the first run is the baseline and an Evidence card\n\
  lists red-to-green / regressed / still-failing tests, pass-pass controls, flaky same-build runs\n\
  and game/TDB coverage (Markdown, summary and JSON; HTML stays the simplified table).\n\
  --label TEXT       row label per path (repeatable)\n\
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
  --before-config PATH / --config PATH   re2_fw_config.txt before/after (with --before); changed keys are\n\
                     listed as evidence and in a config-changes finding\n\
  --json PATH        write the machine-readable diagnosis report\n\
  --html PATH        write a self-contained HTML diagnosis card\n\
  --auto-evidence    attach companion files next to LOG (dump / previous log / config pair / Wine +seh trace)\n\
  --wine-log PATH    attach a Wine/Proton WINEDEBUG=+seh stderr trace (also auto-detected as wine_seh.log next to LOG)\n\
  --no-sanitize      keep user names in paths\n\
  LOG may also be a run folder or a .zip of a run folder: the log, dump (best match when several),\n\
  previous log, config pair and Wine +seh trace inside it are attached automatically.\n\n\
ANALYZE also accepts --events, --events-xml and --event-window; CHECK accepts them for the checked log.\n\n\
ANALYZE OPTIONS:\n  --dump PATH        attach a reframework_crash.dmp (or analyze a dump alone without LOG)\n\
  --auto-evidence    attach companion files next to LOG (dump / Wine +seh trace); LOG may also be a run folder or .zip\n\
  --wine-log PATH    attach a Wine/Proton WINEDEBUG=+seh stderr trace (also auto-detected as wine_seh.log next to LOG)\n\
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
  --before-config PATH / --after-config PATH     re2_fw_config.txt pair; changed keys are listed\n\
  --summary, --md PATH, --html PATH, --json PATH, --no-sanitize\n\
  Without --summary/--md/--html/--json the comparison Markdown is printed to stdout.\n\n\
CHECK OPTIONS:\n  --before LOG       check regressions of LOG against this older log\n\
  --dump PATH        attach a crash dump to the checked log\n\
  --metrics PATH     attach sidecar metrics to the checked log (repeatable)\n\
  --checks NAMES     comma-separated check names. Single: test-failed, test-pending, suite-mismatch,\n\
                     dump-mismatch, plugin-fault, any-dump, test-infra (missing/stale rftest helper),\n\
                     run-incomplete (tests cut off before shutdown). With --before also: regression,\n\
                     new-fault-groups, test-weakened (a test turned into SKIP), skip-growth, test-count-drop.\n\
                     Defaults: single test-failed,test-pending,suite-mismatch,dump-mismatch;\n\
                     with --before regression,dump-mismatch\n\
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
    if !p.exists() {
        return Err(crate::i18n::t_global(
            &format!("{label} not found: {path}"),
            &format!("找不到 {label}：{path}"),
        ));
    }
    if !p.is_file() {
        return Err(crate::i18n::t_global(
            &format!("{label} is not a file (directory?): {path}"),
            &format!("{label} 不是文件（这是目录？）：{path}"),
        ));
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

/// Attach the chosen Wine/Proton `+seh` trace unless analyze_file already auto-attached the same file.
fn attach_wine_choice(
    result: &mut re_log_triage_rs::models::AnalysisResult,
    wine_choice: Option<&PathBuf>,
    sanitize: bool,
) -> Result<(), String> {
    let Some(w) = wine_choice else {
        return Ok(());
    };
    let already = result
        .wine_trace
        .as_ref()
        .map(|t| {
            w.file_name()
                .map(|n| n.to_string_lossy().eq_ignore_ascii_case(&t.source_name))
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if !already {
        wine::attach_wine_trace(result, w, sanitize)?;
    }
    Ok(())
}

fn is_zip_path(p: &Path) -> bool {
    p.extension()
        .map(|e| e.to_string_lossy().eq_ignore_ascii_case("zip"))
        .unwrap_or(false)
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
    let mut wine_log: Option<PathBuf> = None;
    let mut auto_evidence = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dump" => dump = Some(require_file(&value_arg(args, &mut i, "--dump")?, "crash dump")?),
            "--wine-log" => wine_log = Some(require_file(&value_arg(args, &mut i, "--wine-log")?, "Wine +seh trace")?),
            "--auto-evidence" => auto_evidence = true,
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
                log = Some(PathBuf::from(other));
            }
        }
        i += 1;
    }
    // A folder or ZIP is resolved into a run bundle (log + companion dump/config/wine trace).
    let mut bundle_info: Option<bundle::Bundle> = None;
    if let Some(p) = log.clone() {
        if p.is_dir() || is_zip_path(&p) {
            let b = bundle::resolve_input(&p)?;
            log = b.log.clone();
            bundle_info = Some(b);
            auto_evidence = true;
        } else {
            if !p.exists() {
                return Err(format!("log file not found: {}", p.display()));
            }
            if !p.is_file() {
                return Err(format!("log file is not a file (directory?): {}", p.display()));
            }
            if auto_evidence {
                bundle_info = Some(bundle::companions_for_log(&p));
            }
        }
    }
    let mut chosen_dump = dump.clone();
    let mut auto_desc: Vec<String> = Vec::new();
    if let (Some(b), Some(lp)) = (&bundle_info, &log) {
        if chosen_dump.is_none() && !b.dumps.is_empty() {
            if b.dumps.len() == 1 {
                chosen_dump = Some(b.dumps[0].clone());
            } else {
                let probe = parser::analyze_file(lp, sanitize, None, &[]).map_err(|e| e.to_string())?;
                chosen_dump = bundle::pick_dump_for_log(&probe, &b.dumps, sanitize);
            }
        }
        auto_desc = bundle::describe(b, chosen_dump.as_deref());
    } else if let Some(b) = &bundle_info {
        if chosen_dump.is_none() {
            chosen_dump = b.dumps.first().cloned();
        }
        auto_desc = bundle::describe(b, chosen_dump.as_deref());
    }
    if log.is_none() && chosen_dump.is_none() {
        return Err("provide a log path (or a run folder / ZIP), or --dump to analyze a crash dump".to_string());
    }
    if !symbols_urls.is_empty() && stackwalk_bin.is_none() {
        return Err("--symbols-url requires --stackwalk".to_string());
    }
    if stackwalk_bin.is_some() && chosen_dump.is_none() {
        return Err("--stackwalk requires --dump".to_string());
    }
    if auto_evidence {
        for line in &auto_desc {
            eprintln!("{line}");
        }
    }
    let wine_choice: Option<PathBuf> = wine_log.clone().or_else(|| bundle_info.as_ref().and_then(|b| b.wine.clone()));
    let mut result = if let Some(log) = &log {
        parser::analyze_file(log, sanitize, chosen_dump.as_deref(), &metrics).map_err(|e| e.to_string())?
    } else {
        parser::analyze_dump_only(chosen_dump.as_ref().unwrap(), sanitize, &metrics).map_err(|e| e.to_string())?
    };
    attach_events_from_args(events_live, &events_xml, event_window, sanitize, &mut result)?;
    attach_wine_choice(&mut result, wine_choice.as_ref(), sanitize)?;
    if let (Some(sw), Some(dump_path)) = (&stackwalk_bin, &chosen_dump) {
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
        print!("{}", render::render_analysis_summary_lang(&result, i18n::global()));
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
    let mut before_config: Option<PathBuf> = None;
    let mut after_config: Option<PathBuf> = None;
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
            "--before-config" => before_config = Some(require_file(&value_arg(args, &mut i, "--before-config")?, "before config")?),
            "--after-config" => after_config = Some(require_file(&value_arg(args, &mut i, "--after-config")?, "after config")?),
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
    if before_config.is_some() != after_config.is_some() {
        return Err("--before-config and --after-config must be provided together".to_string());
    }
    let b = parser::analyze_file(&before, sanitize, None, &before_metrics).map_err(|e| e.to_string())?;
    let a = parser::analyze_file(&after, sanitize, None, &after_metrics).map_err(|e| e.to_string())?;
    let mut cmp = compare::compare_analyses(&b, &a);
    if let (Some(bc), Some(ac)) = (&before_config, &after_config) {
        let bt = std::fs::read_to_string(bc).map_err(|e| format!("cannot read {}: {e}", bc.display()))?;
        let at = std::fs::read_to_string(ac).map_err(|e| format!("cannot read {}: {e}", ac.display()))?;
        cmp.config_changes = compare::diff_fw_configs(&bt, &at);
    }
    let mut wrote = false;
    if summary {
        print!("{}", render::render_comparison_summary_lang(&cmp, i18n::global()));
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
    let mut config: Option<PathBuf> = None;
    let mut before_config: Option<PathBuf> = None;
    let mut wine_log: Option<PathBuf> = None;
    let mut auto_evidence = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--auto" => auto_mode = true,
            "--scan-dir" => scan_dirs.push(value_arg(args, &mut i, "--scan-dir")?),
            "--wine-log" => wine_log = Some(require_file(&value_arg(args, &mut i, "--wine-log")?, "Wine +seh trace")?),
            "--auto-evidence" => auto_evidence = true,
            "--config" => config = Some(require_file(&value_arg(args, &mut i, "--config")?, "config file")?),
            "--before-config" => before_config = Some(require_file(&value_arg(args, &mut i, "--before-config")?, "before config")?),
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
                log = Some(PathBuf::from(other));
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
        // Auto-discovery also picks up a saved Wine +seh trace and a config pair when present.
        let run_bundle = bundle::from_dir(Path::new(&run.game_dir));
        if wine_log.is_none() {
            wine_log = run_bundle.wine.clone();
        }
        if config.is_none() && before_config.is_none() && before.is_some() {
            if let (Some(c), Some(pc)) = (&run_bundle.config, &run_bundle.prev_config) {
                config = Some(c.clone());
                before_config = Some(pc.clone());
            }
        }
    }
    // A folder or ZIP is resolved into a run bundle; --auto-evidence pulls companions next to a single log.
    let mut bundle_info: Option<bundle::Bundle> = None;
    if let Some(p) = log.clone() {
        if p.is_dir() || is_zip_path(&p) {
            let b = bundle::resolve_input(&p)?;
            log = b.log.clone();
            bundle_info = Some(b);
            auto_evidence = true;
        } else {
            if !p.exists() {
                return Err(format!("log file not found: {}", p.display()));
            }
            if !p.is_file() {
                return Err(format!("log file is not a file (directory?): {}", p.display()));
            }
            if auto_evidence {
                bundle_info = Some(bundle::companions_for_log(&p));
            }
        }
    }
    let mut auto_desc: Vec<String> = Vec::new();
    if auto_evidence {
        if let Some(b) = &bundle_info {
            if dump.is_none() && !b.dumps.is_empty() {
                if b.dumps.len() == 1 || log.is_none() {
                    dump = Some(b.dumps[0].clone());
                } else if let Some(lp) = &log {
                    let probe = parser::analyze_file(lp, sanitize, None, &[]).map_err(|e| e.to_string())?;
                    dump = bundle::pick_dump_for_log(&probe, &b.dumps, sanitize);
                }
            }
            if before.is_none() {
                before = b.prev_log.clone();
            }
            if config.is_none() && before_config.is_none() {
                if let (Some(c), Some(pc)) = (&b.config, &b.prev_config) {
                    config = Some(c.clone());
                    before_config = Some(pc.clone());
                }
            }
            auto_desc = bundle::describe(b, dump.as_deref());
        }
    }
    if log.is_none() && dump.is_none() {
        return Err("provide a log path (or a run folder / ZIP), --dump to diagnose a crash dump, or --auto".to_string());
    }
    if config.is_some() != before_config.is_some() {
        return Err("--config and --before-config must be provided together".to_string());
    }
    if (config.is_some() || before_config.is_some()) && before.is_none() {
        return Err("--config/--before-config require --before (compare mode)".to_string());
    }
    let opts = DiagOptions {
        persona: persona.clone(),
        mod_name: mod_name.clone(),
        lang: i18n::global(),
    };
    let wine_choice: Option<PathBuf> = wine_log.clone().or_else(|| bundle_info.as_ref().and_then(|b| b.wine.clone()));
    if auto_evidence {
        for line in &auto_desc {
            eprintln!("{line}");
        }
    }
    let report = if let Some(before_path) = &before {
        let Some(log_path) = &log else {
            return Err("--before requires a log path".to_string());
        };
        let b = parser::analyze_file(before_path, sanitize, None, &[]).map_err(|e| e.to_string())?;
        let mut a = parser::analyze_file(log_path, sanitize, dump.as_deref(), &metrics).map_err(|e| e.to_string())?;
        attach_events_from_args(events_live, &events_xml, event_window, sanitize, &mut a)?;
        attach_wine_choice(&mut a, wine_choice.as_ref(), sanitize)?;
        let mut cmp = compare::compare_analyses(&b, &a);
        if let (Some(bc), Some(ac)) = (&before_config, &config) {
            let bt = std::fs::read_to_string(bc).map_err(|e| format!("cannot read {}: {e}", bc.display()))?;
            let at = std::fs::read_to_string(ac).map_err(|e| format!("cannot read {}: {e}", ac.display()))?;
            cmp.config_changes = compare::diff_fw_configs(&bt, &at);
        }
        diagnose::diagnose_compare(&cmp, &opts)
    } else if let Some(log_path) = &log {
        let mut r = parser::analyze_file(log_path, sanitize, dump.as_deref(), &metrics).map_err(|e| e.to_string())?;
        attach_events_from_args(events_live, &events_xml, event_window, sanitize, &mut r)?;
        attach_wine_choice(&mut r, wine_choice.as_ref(), sanitize)?;
        diagnose::diagnose_single(&r, &opts)
    } else {
        let mut r = parser::analyze_dump_only(dump.as_ref().unwrap(), sanitize, &metrics).map_err(|e| e.to_string())?;
        attach_events_from_args(events_live, &events_xml, event_window, sanitize, &mut r)?;
        attach_wine_choice(&mut r, wine_choice.as_ref(), sanitize)?;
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

fn cmd_pr_card(args: &[String]) -> Result<u8, String> {
    let mut paths: Vec<String> = Vec::new();
    let mut labels: Vec<String> = Vec::new();
    let mut out_md: Option<PathBuf> = None;
    let mut json: Option<PathBuf> = None;
    let mut checks_arg: Option<String> = None;
    let mut sanitize = true;
    let mut auto_dump = true;
    let mut auto_bundle = true;
    let mut github_comment: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--label" => labels.push(value_arg(args, &mut i, "--label")?),
            "--out" | "--md" => out_md = Some(PathBuf::from(value_arg(args, &mut i, "--out")?)),
            "--json" => json = Some(PathBuf::from(value_arg(args, &mut i, "--json")?)),
            "--checks" => checks_arg = Some(value_arg(args, &mut i, "--checks")?),
            "--github-comment" => github_comment = Some(value_arg(args, &mut i, "--github-comment")?),
            "--no-sanitize" => sanitize = false,
            "--no-auto-dump" => auto_dump = false,
            "--no-bundle" => auto_bundle = false,
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            other => paths.push(other.to_string()),
        }
        i += 1;
    }
    if paths.len() < 2 {
        return Err("pr-card requires a baseline and at least one candidate log or run folder".to_string());
    }
    let check_names: Vec<String> = match &checks_arg {
        Some(text) => check::parse_checks(text, "compare")?,
        None => re_log_triage_rs::pr_card::PR_CHECKS.iter().map(|s| s.to_string()).collect(),
    };
    let card = re_log_triage_rs::pr_card::build_pr_card(&paths, &labels, sanitize, auto_dump, auto_bundle, &check_names)?;
    let md = re_log_triage_rs::pr_card::render_pr_card_markdown(&card, VERSION);
    if let Some(path) = &out_md {
        write_text(path, &md, "Markdown")?;
        print!("{}", re_log_triage_rs::pr_card::render_pr_card_status(&card));
    } else {
        print!("{md}");
    }
    if let Some(path) = &json {
        write_json(path, &card)?;
    }
    if let Some(reference) = &github_comment {
        let (owner, repo, number) = re_log_triage_rs::pr_card::parse_issue_ref(reference)?;
        let token = std::env::var("GH_TOKEN")
            .or_else(|_| std::env::var("GITHUB_TOKEN"))
            .map_err(|_| "--github-comment needs a GitHub token in GH_TOKEN or GITHUB_TOKEN".to_string())?;
        let body = re_log_triage_rs::pr_card::render_pr_comment(&card, VERSION);
        let url = re_log_triage_rs::pr_card::post_github_comment(&format!("{owner}/{repo}"), number, &body, &token)?;
        eprintln!("Posted PR evidence comment: {url}");
    }
    Ok(if card.checks_passed { 0 } else { 1 })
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
    webui::serve_with_dirs(port, open_browser, idle_secs, scan_dirs, i18n::global())?;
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
                println!("{}", i18n::t_global(
                    &format!("No backup actions in {}", dir.join(actions::BACKUP_DIRNAME).display()),
                    &format!("{} 中没有备份操作记录", dir.join(actions::BACKUP_DIRNAME).display()),
                ));
            } else {
                for r in &list {
                    let state = if r.undone {
                        i18n::tr_global("undone", "已撤销")
                    } else {
                        i18n::tr_global("active", "生效中")
                    };
                    println!("[{state}] {} {} -> {} ({})", r.action, r.target, r.backup_path, r.created);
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
        if i18n::global().is_zh() {
            println!("已还原 {} [{}]：{} -> {}", record.action, record.id, record.target, record.original_path);
        } else {
            println!("Restored {} [{}]: {} -> {}", record.action, record.id, record.target, record.original_path);
        }
    } else {
        // Backup paths are absolute; show the path relative to the game folder
        // instead of gluing a "backup/" prefix onto a drive-letter path.
        let shown = Path::new(&record.backup_path)
            .strip_prefix(&dir)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| record.backup_path.clone());
        if i18n::global().is_zh() {
            println!("已完成 {} [{}]：{} -> 备份目录：{}", record.action, record.id, record.target, shown);
            if let Some(snap) = &record.log_snapshot {
                println!("操作前日志快照：{snap}");
            }
        } else {
            println!("Done {} [{}]: {} -> backup folder: {}", record.action, record.id, record.target, shown);
            if let Some(snap) = &record.log_snapshot {
                println!("Log snapshot before the change: {snap}");
            }
        }
    }
    Ok(0)
}

fn run() -> Result<u8, String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let (lang, args) = crate::i18n::extract_lang(raw)?;
    crate::i18n::set_global(lang);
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
        "pr-card" => cmd_pr_card(&args[1..]),
        "action" => cmd_action(&args[1..]),
        other => Err(format!(
            "unsupported command '{other}' (supported: ui, diagnose, analyze, compare, check, matrix, pr-card, action)"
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
