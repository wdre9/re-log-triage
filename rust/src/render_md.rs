//! Markdown renderer for triage reports and comparisons (port of render_markdown.py).
use crate::models::*;
use crate::parser::{fmt_commas, format_hex, kind_label};
use crate::render::{
    clip_detail, env_game_text, env_ref_text, fmt_delta_opt, fmt_g, fmt_pct_opt, fmt_scalar,
    suite_counts, BLOCK_SIZE_DEFINITION,
};
use serde_json::Value;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MD_LIMIT_FRAMES: usize = 10;

pub const TEST_CHANGE_LABELS: &[(&str, &str)] = &[
    ("fixed", "Fixed (FAIL -> PASS)"),
    ("resolved", "Pending resolved (PENDING -> PASS)"),
    ("skipped", "Now skipped (FAIL/PENDING -> SKIP)"),
    ("new_failure", "New failing tests"),
    ("regressed", "Regressed (PASS -> FAIL/PENDING)"),
    ("still_failing", "Still failing"),
    ("added", "Added tests"),
    ("removed", "Removed tests"),
    ("changed", "Other status changes"),
];
pub const TEST_CHANGE_ORDER: &[&str] = &[
    "fixed", "resolved", "skipped", "new_failure", "regressed", "still_failing", "added", "removed", "changed",
];

pub fn change_label(change: &str) -> &str {
    TEST_CHANGE_LABELS
        .iter()
        .find(|(k, _)| *k == change)
        .map(|(_, v)| *v)
        .unwrap_or(change)
}

pub fn md_code(value: &str) -> String {
    let fence = if value.contains('`') { "``" } else { "`" };
    let pad = if value.starts_with('`') || value.ends_with('`') { " " } else { "" };
    format!("{fence}{pad}{value}{pad}{fence}")
}

pub fn md_cell(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

fn int<T: std::fmt::Display>(v: T) -> String {
    fmt_commas(v.to_string().parse::<usize>().unwrap_or(0))
}

fn fmt_i64(v: i64) -> String {
    if v < 0 {
        format!("-{}", fmt_commas(v.unsigned_abs() as usize))
    } else {
        fmt_commas(v as usize)
    }
}

fn fmt_opt_i64(v: Option<i64>) -> String {
    match v {
        Some(x) => x.to_string(),
        None => "None".to_string(),
    }
}

pub fn fmt_duration_md(seconds: Option<f64>) -> String {
    let Some(seconds) = seconds else {
        return "unknown".to_string();
    };
    if seconds < 60.0 {
        return format!("{seconds:.1}s");
    }
    let total = seconds.round() as i64;
    let minutes = total / 60;
    let sec = total % 60;
    if minutes < 60 {
        return format!("{minutes}m {sec}s ({seconds:.1}s)");
    }
    let hours = minutes / 60;
    let minutes = minutes % 60;
    format!("{hours}h {minutes}m {sec}s")
}

fn fmt_delta(value: Option<f64>, unit: &str) -> String {
    fmt_delta_opt(value, unit)
}

fn fmt_pct(value: Option<f64>) -> String {
    fmt_pct_opt(value)
}

fn fmt_scalar_f(v: f64) -> String {
    fmt_scalar(&Value::from(v))
}

fn suite_last_done(suite: &TestSuiteResult) -> String {
    if suite.done_snapshots == 0 {
        return "—".to_string();
    }
    format!(
        "pass={} fail={} skip={} ({} snapshot(s))",
        fmt_opt_i64(suite.done_pass),
        fmt_opt_i64(suite.done_fail),
        fmt_opt_i64(suite.done_skip),
        suite.done_snapshots
    )
}

fn test_status_items<'a>(result: &'a AnalysisResult, status: &str) -> Vec<(&'a str, &'a TestCase)> {
    let mut out = Vec::new();
    for suite in &result.test_suites {
        for case in &suite.tests {
            if case.status == status {
                out.push((suite.suite.as_str(), case));
            }
        }
    }
    out
}

fn render_test_suites_md(result: &AnalysisResult) -> Vec<String> {
    let (passed, failed, skipped, pending, resolved) = test_totals(&result.test_suites);
    let mut out: Vec<String> = Vec::new();
    out.push(crate::i18n::tr(crate::i18n::global(), "## Test suites", "## 测试套件 (Test suites)").to_string());
    out.push(String::new());
    let mut head = format!(
        "rftest output found: {} suite(s), **{}** passed, **{}** failed, {} skipped, {} pending unresolved",
        result.test_suites.len(),
        fmt_commas(passed),
        fmt_commas(failed),
        fmt_commas(skipped),
        fmt_commas(pending)
    );
    if resolved > 0 {
        head.push_str(&format!(
            " ({} pending entr{} later resolved to PASS).",
            fmt_commas(resolved),
            if resolved == 1 { "y" } else { "ies" }
        ));
    } else {
        head.push('.');
    }
    out.push(head);
    out.push(String::new());
    out.push("| Suite | Passed | Failed | Skipped | Pending | Pending resolved | Last DONE | Matches DONE |".to_string());
    out.push("|---|---:|---:|---:|---:|---:|---|---|".to_string());
    for s in &result.test_suites {
        let m = match s.counts_match_done {
            None => "—",
            Some(true) => "yes",
            Some(false) => "no",
        };
        out.push(format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            md_code(&s.suite),
            fmt_commas(s.passed),
            fmt_commas(s.failed),
            fmt_commas(s.skipped),
            fmt_commas(s.pending),
            fmt_commas(s.pending_resolved),
            suite_last_done(s),
            m
        ));
    }
    out.push(String::new());
    out.push("Test states are the last outcome logged per test name (pending entries that were overwritten by a later PASS are counted as pending resolved, not as failures).".to_string());
    out.push(String::new());
    for (title, status) in [("Failed tests", "FAIL"), ("Unresolved pending tests", "PENDING"), ("Skipped tests", "SKIP")] {
        let items = test_status_items(result, status);
        if items.is_empty() {
            continue;
        }
        out.push(format!("**{title} ({}):**", fmt_commas(items.len())));
        out.push(String::new());
        for (suite_name, case) in items.iter().take(50) {
            let detail = if case.detail.is_empty() {
                String::new()
            } else {
                format!(" — {}", clip_detail(&case.detail, 400))
            };
            out.push(format!("- {}: {}{detail}", md_code(suite_name), md_code(&case.name)));
        }
        if items.len() > 50 {
            out.push(format!("- … {} more in the JSON output", fmt_commas(items.len() - 50)));
        }
        out.push(String::new());
    }
    if result.test_results_source == "results-json" {
        out.push("Suite results were read from `reframework/data/rftest/results/*.json` (the contract; log lines are informational).".to_string());
        out.push(String::new());
    }
    if !result.test_anomalies.is_empty() {
        out.push("**Test run issues:**".to_string());
        out.push(String::new());
        for anomaly in &result.test_anomalies {
            let label = match anomaly.kind.as_str() {
                "helper-missing" => "helper-missing (test setup problem)",
                "run-incomplete" => "run-incomplete (game exited before shutdown)",
                "run-crashed" => "run-crashed (runner summary reports a crash)",
                "expected-skip" => "expected-skip (TDB)",
                "skip-unexplained" => "skip-unexplained (SKIP without a reason)",
                "summary-mismatch" => "summary-mismatch (summary.json disagrees with parsed results)",
                _ => "test anomaly",
            };
            let scope = if anomaly.suite.is_empty() {
                format!("x{}: ", fmt_commas(anomaly.count))
            } else {
                format!("{} x{}: ", md_code(&anomaly.suite), fmt_commas(anomaly.count))
            };
            out.push(format!(
                "- {label} — {scope}{}",
                clip_detail(&anomaly.detail, 400)
            ));
        }
        out.push(String::new());
    }
    out
}

fn plugins_text(env: &EnvironmentInfo) -> String {
    let loaded = env.plugins.iter().filter(|p| p.status == "loaded").count();
    let skipped = env.plugins.iter().filter(|p| p.status == "skipped").count();
    let other = env.plugins.iter().filter(|p| p.status != "loaded" && p.status != "skipped").count();
    let mut parts = vec![format!("{loaded} loaded")];
    if skipped > 0 {
        parts.push(format!("{skipped} skipped"));
    }
    if other > 0 {
        parts.push(format!("{other} referenced"));
    }
    parts.join(", ")
}

fn dump_category(category: &str) -> String {
    match category {
        "game_exe" | "game_dir" | "reframework" | "plugin" | "system" | "other" | "unmapped" => {
            dump_category_label(category).to_string()
        }
        "" => "unknown".to_string(),
        other => other.to_string(),
    }
}

fn plain_frame(frame: &str) -> String {
    frame.replace('`', "'").replace('*', "")
}

/// Crash-dump registers in the reference parser's insertion order (Python dict).
pub fn ordered_register_items(regs: &std::collections::BTreeMap<String, String>) -> Vec<(&String, &String)> {
    const ORDER: [&str; 17] = [
        "rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    ];
    let mut out: Vec<(&String, &String)> = Vec::new();
    for key in ORDER {
        if let Some((k, v)) = regs.get_key_value(key) {
            out.push((k, v));
        }
    }
    for (k, v) in regs.iter() {
        if !ORDER.contains(&k.as_str()) {
            out.push((k, v));
        }
    }
    out
}

fn render_windows_events_md(result: &AnalysisResult) -> Vec<String> {
    let mut out: Vec<String> = vec![crate::i18n::tr(crate::i18n::global(), "## Windows events", "## Windows 事件").to_string(), String::new()];
    out.push("Matched from the Windows Application event log by time window and application name.".to_string());
    out.push(String::new());
    for event in &result.windows_events {
        if event.provider == ".NET Runtime" && event.event_id == 1026 {
            out.push(format!(
                "- **{} {}** at {} — application {}, CoreCLR {}, .NET {}",
                event.provider,
                event.event_id,
                md_code(&event.timestamp_utc),
                md_code(&event.application),
                md_code(&event.coreclr_version),
                md_code(&event.dotnet_version)
            ));
            if !event.description.is_empty() {
                out.push(format!("  - Description: {}", event.description));
            }
            if !event.stack.is_empty() {
                out.push(format!("  - Managed stack ({} frame(s)):", event.stack.len()));
                for frame in event.stack.iter().take(16) {
                    out.push(format!("    - {}", md_code(frame)));
                }
                if event.stack.len() > 16 {
                    out.push(format!("    - … {} more frame(s) in the JSON output", event.stack.len() - 16));
                }
            }
        } else if event.provider == "Application Error" && event.event_id == 1000 {
            out.push(format!(
                "- **{} {}** at {} — application {}, faulting module {} {} + {}, code {}",
                event.provider,
                event.event_id,
                md_code(&event.timestamp_utc),
                md_code(&event.application),
                md_code(&event.faulting_module),
                md_code(&event.module_version),
                md_code(&event.fault_offset),
                md_code(&event.exception_code)
            ));
            if !event.application_path.is_empty() {
                out.push(format!("  - Faulting app path: {}", md_code(&event.application_path)));
            }
        } else {
            let suffix = if event.summary.is_empty() {
                String::new()
            } else {
                format!(" — {}", clip_detail(&event.summary, 200))
            };
            out.push(format!(
                "- **{} {}** at {}{suffix}",
                event.provider,
                event.event_id,
                md_code(&event.timestamp_utc)
            ));
        }
    }
    out.push(String::new());
    out
}

fn render_environment_md(result: &AnalysisResult) -> Vec<String> {
    let env = &result.environment;
    let mut out: Vec<String> = vec![crate::i18n::tr(crate::i18n::global(), "## Environment", "## 环境").to_string(), String::new()];
    out.push(format!("- REFramework: {}", env_ref_text(env)));
    let mut game_bits: Vec<String> = Vec::new();
    if !env.game.is_empty() {
        game_bits.push(md_code(&env.game));
    }
    if !env.game_module_base.is_empty() {
        game_bits.push(format!("module base {}", md_code(&env.game_module_base)));
    }
    if !env.game_module_size.is_empty() {
        game_bits.push(format!("size {}", md_code(&env.game_module_size)));
    }
    if !game_bits.is_empty() {
        out.push(format!("- Game: {}", game_bits.join(", ")));
    }
    if !env.game_path.is_empty() {
        out.push(format!("- Game path: {}", md_code(&env.game_path)));
    }
    if !env.tdb_version.is_empty() {
        out.push(format!("- TDB version: {}", md_code(&env.tdb_version)));
    }
    if !env.os_version.is_empty() {
        out.push(format!("- OS: Windows {}", md_code(&env.os_version)));
    }
    if !env.plugins.is_empty() {
        out.push(format!("- Plugins: {}", plugins_text(env)));
        out.push(String::new());
        out.push("| Plugin | Status | Required version | Detail |".to_string());
        out.push("|---|---|---|---|".to_string());
        for p in &env.plugins {
            let detail = if !p.detail.is_empty() {
                p.detail.clone()
            } else if p.status == "skipped" {
                p.path.clone()
            } else {
                String::new()
            };
            let version = if p.required_version.is_empty() {
                "—".to_string()
            } else {
                md_code(&p.required_version)
            };
            let detail_cell = if detail.is_empty() {
                "—".to_string()
            } else {
                md_cell(&md_code(&detail))
            };
            out.push(format!("| {} | {} | {version} | {detail_cell} |", md_code(&p.name), p.status));
        }
        out.push(String::new());
    } else {
        out.push("- Plugins: none recorded".to_string());
    }
    if !result.scripts.is_empty() {
        out.push(format!(
            "- Scripts: {} path(s) seen (see Scripts observed)",
            fmt_commas(result.scripts.len())
        ));
    }
    out.push(String::new());
    out
}

fn render_crash_dump_md(dump: &CrashDumpInfo) -> Vec<String> {
    let mut out: Vec<String> = vec![crate::i18n::tr(crate::i18n::global(), "## Crash dump", "## Crash dump").to_string(), String::new()];
    out.push(format!(
        "- File: {} ({} bytes, SHA-256 {})",
        md_code(&dump.source_name),
        fmt_commas(dump.size_bytes as usize),
        md_code(&dump.sha256)
    ));
    let mut meta_bits: Vec<String> = Vec::new();
    if !dump.processor_arch.is_empty() {
        meta_bits.push(dump.processor_arch.clone());
    }
    if !dump.os_version.is_empty() {
        meta_bits.push(format!("Windows {}", dump.os_version));
    }
    meta_bits.push(format!("{} module(s)", fmt_commas(dump.module_count)));
    out.push(format!("- Dump: {}", meta_bits.join(", ")));
    if !dump.exception_address.is_empty() {
        let mut exc = format!("- Exception: {}", md_code(&format!("0x{}", dump.exception_code)));
        if !dump.exception_kind.is_empty() && dump.exception_kind != dump.exception_code {
            exc.push_str(&format!(" — {}", dump.exception_kind));
        }
        exc.push_str(&format!(" at {}", md_code(&format!("0x{}", dump.exception_address))));
        if let Some(tid) = dump.exception_thread_id {
            exc.push_str(&format!(" (thread {tid})"));
        }
        if !dump.exception_access_address.is_empty() {
            exc.push_str(&format!("; data address {}", md_code(&dump.exception_access_address)));
        }
        out.push(exc);
        if !dump.exception_parameters.is_empty() {
            out.push(format!(
                "- Exception parameters: {}",
                dump.exception_parameters
                    .iter()
                    .enumerate()
                    .map(|(i, v)| format!("#{} {}", i + 1, md_code(v)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !dump.faulting_module.is_empty() {
            out.push(format!(
                "- Faulting module: {} + {} — {}",
                md_code(&dump.faulting_module),
                md_code(&dump.faulting_module_offset),
                dump_category(&dump.faulting_category)
            ));
            out.push(format!("- Faulting module path: {}", md_code(&dump.faulting_module_path)));
        } else if dump.faulting_category == "unmapped" {
            out.push("- Faulting module: address is not inside any loaded module (bad pointer, JIT code or unmapped memory)".to_string());
        }
    } else {
        out.push("- Exception: the dump has no exception stream".to_string());
    }
    if !dump.log_note.is_empty() {
        out.push(format!("- Log cross-check: {}", dump.log_note));
    }
    if !dump.registers.is_empty() {
        out.push(format!(
            "- Registers (crashing thread context): {}",
            ordered_register_items(&dump.registers)
                .iter()
                .map(|(name, value)| format!("{} {}", name.to_uppercase(), md_code(value)))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        if !dump.context_note.is_empty() {
            out.push(format!("- Context note: {}", dump.context_note));
        }
    }
    if !dump.plugins.is_empty() {
        out.push(format!(
            "- Plugins loaded at crash: {}",
            dump.plugins.iter().map(|n| md_code(n)).collect::<Vec<_>>().join(", ")
        ));
    }
    if let Some(sw) = &dump.stackwalk {
        let mut crash_bits: Vec<String> = Vec::new();
        if !sw.crash_type.is_empty() {
            crash_bits.push(md_code(&sw.crash_type));
        }
        if !sw.crash_address.is_empty() {
            crash_bits.push(format!("at {}", md_code(&sw.crash_address)));
        }
        let crash_suffix = if crash_bits.is_empty() {
            String::new()
        } else {
            format!(" ({})", crash_bits.join(" "))
        };
        out.push(String::new());
        out.push(format!(
            "**Stackwalk ({}):** {} frame(s) on the crashing thread{crash_suffix}; symbols loaded for {}/{} module(s).",
            md_code(&sw.source),
            sw.frames.len(),
            sw.loaded_symbols,
            sw.module_count
        ));
        if !sw.frames.is_empty() {
            out.push(String::new());
            out.push("| # | Module | Offset | Function | Trust |".to_string());
            out.push("|---:|---|---|---|---|".to_string());
            for frame in sw.frames.iter().take(16) {
                let m = if frame.module.is_empty() { "—".to_string() } else { md_code(&frame.module) };
                let o = if frame.module_offset.is_empty() { "—".to_string() } else { md_code(&frame.module_offset) };
                let f = if frame.function.is_empty() { "—".to_string() } else { md_code(&frame.function) };
                let t = if frame.trust.is_empty() { "—".to_string() } else { frame.trust.clone() };
                out.push(format!("| {} | {m} | {o} | {f} | {t} |", frame.index));
            }
            if sw.frames.len() > 16 {
                out.push(format!(
                    "| … | | | {} more frame(s) in the JSON output | |",
                    sw.frames.len() - 16
                ));
            }
        }
    }
    if !dump.stack_candidates.is_empty() {
        out.push(String::new());
        out.push(format!(
            "**Stack scan candidates ({}):** {}",
            dump.stack_candidates.len(),
            dump.stack_scan_note
        ));
        out.push(String::new());
        out.push("| Stack offset | Value | Module | Module offset | Category |".to_string());
        out.push("|---|---|---|---|---|".to_string());
        for c in dump.stack_candidates.iter().take(16) {
            out.push(format!(
                "| {} | {} | {} | {} | {} |",
                md_code(&c.stack_offset),
                md_code(&c.value),
                md_code(&c.module),
                md_code(&c.module_offset),
                dump_category(&c.category)
            ));
        }
        if dump.stack_candidates.len() > 16 {
            out.push(format!(
                "| … | | | {} more candidate(s) in the JSON output | |",
                dump.stack_candidates.len() - 16
            ));
        }
    }
    if !dump.non_system_modules.is_empty() {
        out.push(String::new());
        out.push(format!(
            "Non-system modules loaded at crash ({}):",
            fmt_commas(dump.non_system_modules.len())
        ));
        out.push(String::new());
        out.push("| Module | Category | Base | Size | Path |".to_string());
        out.push("|---|---|---|---:|---|".to_string());
        for m in dump.non_system_modules.iter().take(40) {
            out.push(format!(
                "| {} | {} | {} | {} | {} |",
                md_code(&m.name),
                dump_category(&m.category),
                md_code(&m.base),
                fmt_commas(m.size as usize),
                md_cell(&md_code(&m.path))
            ));
        }
        if dump.non_system_modules.len() > 40 {
            out.push(format!(
                "| … | | | | {} more in the JSON output |",
                fmt_commas(dump.non_system_modules.len() - 40)
            ));
        }
    }
    out.push(String::new());
    out
}

fn render_event_digest_md(result: &AnalysisResult) -> Vec<String> {
    let actionable: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| !g.is_noise).collect();
    let noise: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| g.is_noise).collect();
    let mut out: Vec<String> = vec![crate::i18n::tr(crate::i18n::global(), "## Error and warning digest", "## 错误与警告摘要 (Error digest)").to_string(), String::new()];
    out.push(format!(
        "{} actionable group(s) ({} line(s)); {} known-noise group(s) ({} line(s)).",
        fmt_commas(actionable.len()),
        fmt_commas(actionable.iter().map(|g| g.count).sum::<usize>()),
        fmt_commas(noise.len()),
        fmt_commas(noise.iter().map(|g| g.count).sum::<usize>())
    ));
    out.push(String::new());
    out.push("Errors and warnings outside register dumps, invoke errors, managed exceptions and test results, grouped by component and message pattern (addresses are replaced with 0xADDR and numbers with N).".to_string());
    out.push(String::new());
    if !actionable.is_empty() {
        out.push(format!("**Actionable groups ({}):**", fmt_commas(actionable.len())));
        out.push(String::new());
        out.push("| Lines | Level | Component | Example | Last seen |".to_string());
        out.push("|---:|---|---|---|---|".to_string());
        for g in actionable.iter().take(30) {
            let last = g.last_seen.clone().unwrap_or_else(|| "unknown".to_string());
            out.push(format!(
                "| {} | {} | {} | {} | {} |",
                fmt_commas(g.count),
                g.level,
                md_code(&g.component),
                md_cell(&md_code(&clip_detail(&g.example, 220))),
                last
            ));
        }
        if actionable.len() > 30 {
            out.push(format!(
                "| … | | | {} more group(s) in the JSON output | |",
                fmt_commas(actionable.len() - 30)
            ));
        }
        out.push(String::new());
    } else {
        out.push("No actionable error or warning lines were found.".to_string());
        out.push(String::new());
    }
    if !noise.is_empty() {
        out.push(format!(
            "**Known noise ({} group(s), {} line(s)):**",
            fmt_commas(noise.len()),
            fmt_commas(noise.iter().map(|g| g.count).sum::<usize>())
        ));
        out.push(String::new());
        for g in &noise {
            out.push(format!(
                "- {}: {} × {} ({})",
                md_code(&g.component),
                md_code(&g.signature),
                fmt_commas(g.count),
                g.level
            ));
        }
        out.push(String::new());
    }
    out
}

fn render_sidecar_md(result: &AnalysisResult) -> Vec<String> {
    let mut out: Vec<String> = vec![crate::i18n::tr(crate::i18n::global(), "## Sidecar metrics", "## Sidecar metrics").to_string(), String::new()];
    for sm in &result.sidecar {
        out.push(format!("### {}", md_code(&sm.source)));
        out.push(String::new());
        if !sm.values.is_empty() {
            out.push("| Key | Value |".to_string());
            out.push("|---|---|".to_string());
            for (key, value) in sm.values.iter() {
                out.push(format!("| {} | {} |", md_code(key), md_cell(&fmt_scalar(value))));
            }
            out.push(String::new());
        } else {
            out.push("No scalar values were found in this file.".to_string());
            out.push(String::new());
        }
        let mut notes: Vec<String> = Vec::new();
        if sm.truncated {
            notes.push("truncated to the first scalar entries".to_string());
        }
        if sm.skipped > 0 {
            notes.push(format!("{} large/unflattenable item(s) skipped", fmt_commas(sm.skipped)));
        }
        if !notes.is_empty() {
            out.push(format!("Note: {}.", notes.join("; ")));
            out.push(String::new());
        }
    }
    out
}

fn register_summary(registers: &std::collections::BTreeMap<String, String>) -> String {
    let order = ["RIP", "RSP", "RCX", "RDX", "R8", "R9", "RAX", "RBX", "RBP", "RSI", "RDI"];
    let mut parts: Vec<String> = Vec::new();
    for k in order {
        if let Some(v) = registers.get(k) {
            let val = if k.starts_with("RIP") { format_hex(v) } else { v.clone() };
            parts.push(md_code(&format!("{k}={val}")));
        }
    }
    if parts.is_empty() {
        return "no register lines found".to_string();
    }
    parts.join(" ")
}

fn render_group_details(g: &FaultGroup, index: usize) -> Vec<String> {
    let mut lines: Vec<String> = vec![
        format!("### {index}. {} — {} dump(s)", md_code(&g.method), fmt_commas(g.count)),
        String::new(),
        format!("- Kind: {}", kind_label(&g.kind)),
        format!("- Faulting RIP: {}", md_code(&format_hex(&g.rip))),
        format!(
            "- First / last seen: {} → {}",
            g.first_seen.clone().unwrap_or_else(|| "unknown".to_string()),
            g.last_seen.clone().unwrap_or_else(|| "unknown".to_string())
        ),
        format!(
            "- Block size: {} lines on average ({}–{})",
            fmt_g(g.avg_block_lines),
            g.min_block_lines,
            g.max_block_lines
        ),
        format!("- Registers at fault: {}", register_summary(&g.registers)),
    ];
    if !g.sample_frames.is_empty() {
        lines.push("- Sample stack (first occurrence):".to_string());
        lines.push(String::new());
        lines.push("```text".to_string());
        lines.extend(g.sample_frames.iter().take(MD_LIMIT_FRAMES).cloned());
        lines.push("```".to_string());
    }
    lines.push(String::new());
    lines
}

pub fn render_analysis_markdown(result: &AnalysisResult) -> String {
    let m = &result.meta;
    let total = result.call_stack_total;
    let stamp = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let mut out: Vec<String> = Vec::new();
    out.push(crate::i18n::tr(crate::i18n::global(), "# REFramework Log Triage Report", "# REFramework 日志诊断报告").to_string());
    out.push(String::new());
    out.push(if crate::i18n::global().is_zh() { format!("由 re-log-triage {VERSION} 生成于 {stamp}") } else { format!("Generated by re-log-triage {VERSION} at {stamp}") });
    out.push(String::new());
    out.push(crate::i18n::tr(crate::i18n::global(), "## Source", "## 来源").to_string());
    out.push(String::new());
    out.push(format!("- File: {}", md_code(&m.source_name)));
    out.push(format!("- Size: {} bytes", fmt_commas(m.size_bytes as usize)));
    out.push(format!("- SHA-256: {}", md_code(&m.sha256)));
    out.push(format!(
        "- Lines: {} total, {} non-empty ({} blank)",
        fmt_commas(m.total_lines),
        fmt_commas(m.non_empty_lines),
        fmt_commas(m.total_lines.saturating_sub(m.non_empty_lines))
    ));
    out.push(format!(
        "- Session: {} → {} ({})",
        m.first_timestamp.clone().unwrap_or_else(|| "unknown".to_string()),
        m.last_timestamp.clone().unwrap_or_else(|| "unknown".to_string()),
        fmt_duration_md(m.duration_seconds)
    ));
    let level_text = if m.level_counts.is_empty() {
        "none".to_string()
    } else {
        m.level_counts
            .iter()
            .map(|(k, v)| format!("{k}={}", fmt_commas(*v)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    out.push(format!("- Log levels: {level_text}"));
    out.push(String::new());
    if result.environment.has_data() {
        out.extend(render_environment_md(result));
    }
    out.push(crate::i18n::tr(crate::i18n::global(), "## Summary", "## 摘要").to_string());
    out.push(String::new());
    let invoke_dumps = result.kind_counts.get("invoke").copied().unwrap_or(0);
    let global_dumps = result.kind_counts.get("global_crash").copied().unwrap_or(0);
    let other_dumps = result.kind_counts.get("other").copied().unwrap_or(0);
    out.push(format!(
        "- Call stack dumps: **{}** (invoke/translator: {}, global crash: {}, other: {})",
        fmt_commas(total),
        fmt_commas(invoke_dumps),
        fmt_commas(global_dumps),
        fmt_commas(other_dumps)
    ));
    if let Some(avg) = result.avg_invoke_block_lines {
        out.push(format!(
            "- Invoke dump block size: {} lines on average, median {}",
            fmt_g(avg),
            fmt_g(result.median_invoke_block_lines.unwrap_or(0.0))
        ));
    }
    out.push(format!(
        "- Invoke errors: {}; suppressed repeat lines: {}; managed exceptions: {}",
        fmt_commas(result.invoke_errors),
        fmt_commas(result.suppressed_total),
        fmt_commas(result.managed_exceptions)
    ));
    out.push(format!("- Unique fault groups: {}", fmt_commas(result.fault_groups.len())));
    if result.vtable_restores > 0 {
        out.push(format!("- VTable hook restores: {}", fmt_commas(result.vtable_restores)));
    }
    if !result.skipped_fonts.is_empty() {
        out.push(format!(
            "- Fonts skipped: {} (first: {})",
            fmt_commas(result.skipped_fonts.len()),
            clip_detail(&result.skipped_fonts[0], 200)
        ));
    }
    if result.job_restores > 0 {
        out.push(format!("- Job func restores (Restored descriptor): {}", fmt_commas(result.job_restores)));
    }
    if result.job_restore_skips > 0 {
        out.push(format!("- Job func restores skipped (noop_job): {}", fmt_commas(result.job_restore_skips)));
    }
    if result.nt_protect_failures > 0 {
        out.push(format!("- NtProtectVirtualMemory failures: {}", fmt_commas(result.nt_protect_failures)));
    }
    if m.info_line_count > 0 {
        out.push(format!(
            "- Info lines: {} (first {}, last {})",
            fmt_commas(m.info_line_count),
            m.first_info_timestamp.clone().unwrap_or_default(),
            m.last_info_timestamp.clone().unwrap_or_default()
        ));
    }
    if !result.test_suites.is_empty() {
        let (passed, failed, skipped, pending, _) = test_totals(&result.test_suites);
        out.push(format!(
            "- Test suites: {} suite(s) — {} passed, {} failed, {} skipped, {} pending unresolved",
            result.test_suites.len(),
            fmt_commas(passed),
            fmt_commas(failed),
            fmt_commas(skipped),
            fmt_commas(pending)
        ));
    }
    if !result.event_groups.is_empty() {
        let actionable: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| !g.is_noise).collect();
        let noise: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| g.is_noise).collect();
        out.push(format!(
            "- Error/warning digest: {} actionable group(s) ({} line(s)), {} known-noise group(s) ({} line(s))",
            fmt_commas(actionable.len()),
            fmt_commas(actionable.iter().map(|g| g.count).sum::<usize>()),
            fmt_commas(noise.len()),
            fmt_commas(noise.iter().map(|g| g.count).sum::<usize>())
        ));
    }
    out.push(String::new());
    if !result.warnings.is_empty() {
        out.push(crate::i18n::tr(crate::i18n::global(), "## Signals", "## 信号").to_string());
        out.push(String::new());
        for warning in &result.warnings {
            out.push(format!("- {warning}"));
        }
        out.push(String::new());
    }
    if !result.windows_events.is_empty() {
        out.extend(render_windows_events_md(result));
    }
    if let Some(dump) = &result.crash_dump {
        out.extend(render_crash_dump_md(dump));
    }
    if !result.test_suites.is_empty() {
        out.extend(render_test_suites_md(result));
    }
    if !result.event_groups.is_empty() {
        out.extend(render_event_digest_md(result));
    }
    if !result.sidecar.is_empty() {
        out.extend(render_sidecar_md(result));
    }
    out.push(crate::i18n::tr(crate::i18n::global(), "## Fault groups", "## 故障组 (Fault groups)").to_string());
    out.push(String::new());
    if !result.fault_groups.is_empty() {
        out.push("| Dumps | Share | Kind | Faulting RIP | Method (TDB or top frame) | Avg lines | First seen | Last seen |".to_string());
        out.push("|---:|---:|---|---|---|---:|---|---|".to_string());
        for g in &result.fault_groups {
            let share = if total > 0 {
                format!("{:.1}%", g.count as f64 / total as f64 * 100.0)
            } else {
                "—".to_string()
            };
            out.push(format!(
                "| {} | {share} | {} | {} | {} | {} | {} | {} |",
                fmt_commas(g.count),
                kind_label(&g.kind),
                md_code(&format_hex(&g.rip)),
                md_code(&g.method),
                fmt_g(g.avg_block_lines),
                g.first_seen.clone().unwrap_or_else(|| "unknown".to_string()),
                g.last_seen.clone().unwrap_or_else(|| "unknown".to_string())
            ));
        }
        out.push(String::new());
        out.push(BLOCK_SIZE_DEFINITION.to_string());
        out.push(String::new());
    } else {
        out.push("No Call stack dumps were found.".to_string());
        out.push(String::new());
    }
    if !result.global_exceptions.is_empty() {
        out.push(crate::i18n::tr(crate::i18n::global(), "## Global unhandled exceptions", "## 全局未处理异常").to_string());
        out.push(String::new());
        out.push("| Timestamp | Exception code | RIP | Method (TDB or top frame) |".to_string());
        out.push("|---|---|---|---|".to_string());
        for e in &result.global_exceptions {
            out.push(format!(
                "| {} | {} | {} | {} |",
                e.timestamp.clone().unwrap_or_else(|| "unknown".to_string()),
                md_code(&format_hex(&e.code)),
                md_code(&format_hex(&e.rip)),
                md_code(&e.method)
            ));
        }
        out.push(String::new());
    }
    if !result.global_exceptions.is_empty() || !result.suppressed_repeats.is_empty() || !result.managed_exception_types.is_empty() {
        out.push(crate::i18n::tr(crate::i18n::global(), "## Managed exceptions and suppression", "## 托管异常与抑制").to_string());
        out.push(String::new());
        if !result.managed_exception_types.is_empty() {
            out.push("Managed exceptions by type:".to_string());
            out.push(String::new());
            let mut types: Vec<(&String, &usize)> = result.managed_exception_types.iter().collect();
            types.sort_by(|a, b| (-(*a.1 as i64), a.0).cmp(&(-(*b.1 as i64), b.0)));
            for (name, count) in types {
                out.push(format!("- {}: {}", md_code(name), fmt_commas(*count)));
            }
            out.push(String::new());
        }
        if !result.global_exceptions.is_empty() {
            out.push(format!(
                "- Global unhandled exceptions: {}",
                result
                    .global_exceptions
                    .iter()
                    .map(|e| format!(
                        "{} at {} ({})",
                        md_code(&format_hex(&e.code)),
                        md_code(&format_hex(&e.rip)),
                        e.timestamp.clone().unwrap_or_else(|| "unknown".to_string())
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            out.push(String::new());
        }
        if !result.suppressed_repeats.is_empty() {
            let with_caller = result
                .suppressed_repeats
                .iter()
                .any(|s| !s.caller.is_empty() || s.last_repeat > 0);
            if with_caller {
                out.push("Suppressed duplicate dumps by RIP + caller:".to_string());
                out.push(String::new());
                out.push("| Suppressed occurrences | Last repeat | Faulting RIP | Caller | First seen | Last seen |".to_string());
                out.push("|---:|---:|---|---|---|---|".to_string());
                for s in &result.suppressed_repeats {
                    out.push(format!(
                        "| {} | {} | {} | {} | {} | {} |",
                        fmt_commas(s.count),
                        if s.last_repeat > 0 { s.last_repeat.to_string() } else { "—".to_string() },
                        md_code(&format_hex(&s.rip)),
                        if s.caller.is_empty() { "—".to_string() } else { md_code(&format_hex(&s.caller)) },
                        s.first_seen.clone().unwrap_or_else(|| "unknown".to_string()),
                        s.last_seen.clone().unwrap_or_else(|| "unknown".to_string())
                    ));
                }
                out.push(String::new());
            } else {
                out.push("Suppressed duplicate dumps by RIP:".to_string());
                out.push(String::new());
                out.push("| Suppressed lines | Faulting RIP | First seen | Last seen |".to_string());
                out.push("|---:|---|---|---|".to_string());
                for s in &result.suppressed_repeats {
                    out.push(format!(
                        "| {} | {} | {} | {} |",
                        fmt_commas(s.count),
                        md_code(&format_hex(&s.rip)),
                        s.first_seen.clone().unwrap_or_else(|| "unknown".to_string()),
                        s.last_seen.clone().unwrap_or_else(|| "unknown".to_string())
                    ));
                }
                out.push(String::new());
            }
        }
    }
    if !result.invoke_error_methods.is_empty() {
        out.push(crate::i18n::tr(crate::i18n::global(), "## Invoke error methods", "## Invoke 错误方法").to_string());
        out.push(String::new());
        out.push("| Invoke errors | Method |".to_string());
        out.push("|---:|---|".to_string());
        let mut methods: Vec<(&String, &usize)> = result.invoke_error_methods.iter().collect();
        methods.sort_by(|a, b| (-(*a.1 as i64), a.0).cmp(&(-(*b.1 as i64), b.0)));
        for (name, count) in methods.iter().take(25) {
            out.push(format!("| {} | {} |", fmt_commas(**count), md_code(name)));
        }
        if methods.len() > 25 {
            out.push(format!("| … | {} more method(s) |", methods.len() - 25));
        }
        out.push(String::new());
    }
    if !result.scripts.is_empty() {
        out.push(crate::i18n::tr(crate::i18n::global(), "## Scripts observed", "## 观察到的脚本").to_string());
        out.push(String::new());
        out.push("| Loads | First seen | Last seen | Path |".to_string());
        out.push("|---:|---|---|---|".to_string());
        for s in &result.scripts {
            out.push(format!(
                "| {} | {} | {} | {} |",
                s.loads,
                s.first_seen.clone().unwrap_or_else(|| "unknown".to_string()),
                s.last_seen.clone().unwrap_or_else(|| "unknown".to_string()),
                md_cell(&md_code(&s.path))
            ));
        }
        out.push(String::new());
    }
    if !result.fault_groups.is_empty() {
        out.push(crate::i18n::tr(crate::i18n::global(), "## Fault details", "## 故障详情").to_string());
        out.push(String::new());
        for (i, g) in result.fault_groups.iter().enumerate() {
            out.extend(render_group_details(g, i + 1));
        }
    }
    format!("{}\n", out.join("\n").trim_end())
}

fn opt_str(v: &Option<String>) -> &str {
    v.as_deref().unwrap_or("")
}

pub fn render_comparison_markdown(cmp: &ComparisonResult) -> String {
    let (b, a) = (&cmp.before, &cmp.after);
    let stamp = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let mut out: Vec<String> = Vec::new();
    out.push(crate::i18n::tr(crate::i18n::global(), "# REFramework Log Comparison", "# REFramework 日志对比").to_string());
    out.push(String::new());
    out.push(if crate::i18n::global().is_zh() { format!("由 re-log-triage {VERSION} 生成于 {stamp}") } else { format!("Generated by re-log-triage {VERSION} at {stamp}") });
    out.push(String::new());
    out.push(crate::i18n::tr(crate::i18n::global(), "## Files", "## 文件").to_string());
    out.push(String::new());
    out.push(format!(
        "- Before: {} — {} lines, {} → {}",
        md_code(&b.meta.source_name),
        fmt_commas(b.meta.total_lines),
        b.meta.first_timestamp.clone().unwrap_or_else(|| "?".to_string()),
        b.meta.last_timestamp.clone().unwrap_or_else(|| "?".to_string())
    ));
    out.push(format!(
        "- After: {} — {} lines, {} → {}",
        md_code(&a.meta.source_name),
        fmt_commas(a.meta.total_lines),
        a.meta.first_timestamp.clone().unwrap_or_else(|| "?".to_string()),
        a.meta.last_timestamp.clone().unwrap_or_else(|| "?".to_string())
    ));
    for (label, res) in [("Before", b), ("After", a)] {
        if res.environment.has_data() {
            let env = &res.environment;
            let bits: Vec<String> = [env_ref_text(env), env_game_text(env)]
                .into_iter()
                .filter(|x| !x.is_empty())
                .collect();
            out.push(format!("- {label} environment: {}", bits.join("; ")));
        }
    }
    out.push(String::new());
    out.push(crate::i18n::tr(crate::i18n::global(), "## Metrics", "## 指标").to_string());
    out.push(String::new());
    out.push("| Metric | Before | After | Delta | Change |".to_string());
    out.push("|---|---:|---:|---:|---:|".to_string());
    for row in &cmp.metrics {
        let mut bv = match row.before {
            None => "—".to_string(),
            Some(v) => {
                if v.fract() == 0.0 {
                    format!("{:.0}", v).parse::<i64>().map(|i| fmt_i64(i)).unwrap_or_else(|_| format!("{v:.0}"))
                } else {
                    fmt_g(v)
                }
            }
        };
        let mut av = match row.after {
            None => "—".to_string(),
            Some(v) => {
                if v.fract() == 0.0 {
                    format!("{:.0}", v).parse::<i64>().map(|i| fmt_i64(i)).unwrap_or_else(|_| format!("{v:.0}"))
                } else {
                    fmt_g(v)
                }
            }
        };
        if !row.unit.is_empty() && (row.before.is_some() || row.after.is_some()) {
            bv.push_str(&format!(" {}", row.unit));
            av.push_str(&format!(" {}", row.unit));
        }
        let unit_delta = if row.unit.is_empty() { String::new() } else { format!(" {}", row.unit) };
        out.push(format!(
            "| {} | {bv} | {av} | {} | {} |",
            row.label,
            fmt_delta(row.delta, &unit_delta),
            fmt_pct(row.delta_pct)
        ));
    }
    out.push(String::new());
    if !cmp.config_changes.is_empty() {
        out.push(crate::i18n::tr(crate::i18n::global(), "## Config changes (re2_fw_config.txt)", "## Config 变化（re2_fw_config.txt）").to_string());
        out.push(String::new());
        out.push("| Key | Before | After |".to_string());
        out.push("|---|---|---|".to_string());
        for c in &cmp.config_changes {
            let b = c.before.clone().unwrap_or_else(|| "—".to_string());
            let a = c.after.clone().unwrap_or_else(|| "—".to_string());
            out.push(format!("| {} | {} | {} |", md_code(&c.key), md_cell(&b), md_cell(&a)));
        }
        out.push(String::new());
    }
    if !cmp.sidecar_deltas.is_empty() {
        out.push(crate::i18n::tr(crate::i18n::global(), "## Sidecar metrics: before vs after", "## Sidecar metrics：前后对比").to_string());
        out.push(String::new());
        out.push("| Metric | Before | After | Delta | Change |".to_string());
        out.push("|---|---:|---:|---:|---:|".to_string());
        for row in &cmp.sidecar_deltas {
            let bv = match row.before {
                None => "—".to_string(),
                Some(v) => fmt_scalar_f(v),
            };
            let av = match row.after {
                None => "—".to_string(),
                Some(v) => fmt_scalar_f(v),
            };
            out.push(format!(
                "| {} | {bv} | {av} | {} | {} |",
                md_code(&row.label),
                fmt_delta(row.delta, ""),
                fmt_pct(row.delta_pct)
            ));
        }
        out.push(String::new());
    }
    if !b.test_suites.is_empty() || !a.test_suites.is_empty() {
        out.push(crate::i18n::tr(crate::i18n::global(), "## Test results: before vs after", "## 测试结果：前后对比").to_string());
        out.push(String::new());
        let mut suite_names: Vec<String> = Vec::new();
        for s in &b.test_suites {
            if !suite_names.contains(&s.suite) {
                suite_names.push(s.suite.clone());
            }
        }
        for s in &a.test_suites {
            if !suite_names.contains(&s.suite) {
                suite_names.push(s.suite.clone());
            }
        }
        out.push("| Suite | Before | After |".to_string());
        out.push("|---|---|---|".to_string());
        for name in &suite_names {
            let bs = b.test_suites.iter().find(|s| &s.suite == name);
            let as_ = a.test_suites.iter().find(|s| &s.suite == name);
            out.push(format!(
                "| {} | {} | {} |",
                md_code(name),
                bs.map(suite_counts).unwrap_or_else(|| "—".to_string()),
                as_.map(suite_counts).unwrap_or_else(|| "—".to_string())
            ));
        }
        out.push(String::new());
        if !cmp.test_changes.is_empty() {
            out.push(crate::i18n::tr(crate::i18n::global(), "### Test changes", "### 测试变化").to_string());
            out.push(String::new());
            for change in TEST_CHANGE_ORDER {
                let items: Vec<&TestCaseDelta> = cmp.test_changes.iter().filter(|c| c.change == *change).collect();
                if items.is_empty() {
                    continue;
                }
                out.push(format!("**{} ({}):**", change_label(change), fmt_commas(items.len())));
                out.push(String::new());
                for c in items {
                    let mut line = format!("- {}: {}", md_code(&c.suite), md_code(&c.name));
                    if c.change == "still_failing" || c.change == "skipped" {
                        line.push_str(&format!(
                            " ({} → {})",
                            c.before.clone().unwrap_or_else(|| "None".to_string()),
                            c.after.clone().unwrap_or_else(|| "None".to_string())
                        ));
                        if !c.after_detail.is_empty() {
                            line.push_str(&format!(" — {}", clip_detail(&c.after_detail, 400)));
                        }
                    }
                    out.push(line);
                }
                out.push(String::new());
            }
        } else {
            out.push("No per-test status changes.".to_string());
            out.push(String::new());
        }
    }
    out.push(crate::i18n::tr(crate::i18n::global(), "## Fault groups: before vs after", "## 故障组：前后对比").to_string());
    out.push(String::new());
    if !cmp.groups.is_empty() {
        out.push("| Kind | Faulting RIP | Method (TDB or top frame) | Before | After | Delta |".to_string());
        out.push("|---|---|---|---:|---:|---:|".to_string());
        for g in &cmp.groups {
            out.push(format!(
                "| {} | {} | {} | {} | {} | {} |",
                kind_label(&g.kind),
                md_code(&format_hex(&g.rip)),
                md_code(&g.method),
                fmt_i64(g.before),
                fmt_i64(g.after),
                fmt_delta(Some(g.delta as f64), "")
            ));
        }
        out.push(String::new());
    } else {
        out.push("No fault groups in either log.".to_string());
        out.push(String::new());
    }
    if !cmp.new_groups.is_empty() || !cmp.removed_groups.is_empty() {
        out.push(crate::i18n::tr(crate::i18n::global(), "### New or disappeared groups", "### 新增或消失的 groups").to_string());
        out.push(String::new());
        for g in &cmp.new_groups {
            out.push(format!(
                "- New after: {} ({}, {}) × {}",
                md_code(&g.method),
                kind_label(&g.kind),
                md_code(&format_hex(&g.rip)),
                fmt_i64(g.after)
            ));
        }
        for g in &cmp.removed_groups {
            out.push(format!(
                "- Only before: {} ({}, {}) × {}",
                md_code(&g.method),
                kind_label(&g.kind),
                md_code(&format_hex(&g.rip)),
                fmt_i64(g.before)
            ));
        }
        out.push(String::new());
    }
    if !b.warnings.is_empty() || !a.warnings.is_empty() {
        out.push(crate::i18n::tr(crate::i18n::global(), "## Signals", "## 信号").to_string());
        out.push(String::new());
        for (label, res) in [("Before", b), ("After", a)] {
            for w in &res.warnings {
                out.push(format!("- {label}: {w}"));
            }
        }
        out.push(String::new());
    }
    let _ = opt_str;
    format!("{}\n", out.join("\n").trim_end())
}
