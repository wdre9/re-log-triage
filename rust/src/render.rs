//! Plain-text summary rendering (port of render_analysis_summary).
use crate::i18n::tr;
use crate::models::*;
use crate::parser::{fmt_commas, format_hex, kind_label};

pub const BLOCK_SIZE_DEFINITION: &str = "Block size definition: physical lines from the Call stack: line up to, but not including, the terminating Exception thrown in REMethodDefinition::invoke line or the Attempting to write dump line. Interleaved info/scan lines and blank lines are included. For other blocks, counting stops at the next Call stack: line or end of file.";

fn round_py(v: f64) -> i64 {
    // Python round() is banker's rounding; timestamps rarely hit exact .5.
    v.round() as i64
}

fn summary_duration(seconds: Option<f64>) -> String {
    let Some(seconds) = seconds else {
        return "unknown".to_string();
    };
    if seconds < 60.0 {
        return format!("{seconds:.1}s");
    }
    let total = round_py(seconds);
    let minutes = total / 60;
    let sec = total % 60;
    if minutes < 60 {
        return format!("{minutes}m {sec}s");
    }
    let hours = minutes / 60;
    let minutes = minutes % 60;
    format!("{hours}h {minutes}m {sec}s")
}

pub fn clip_detail(value: &str, limit: usize) -> String {
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= limit {
        return collapsed;
    }
    let prefix: String = collapsed.chars().take(limit.saturating_sub(3)).collect();
    format!("{}...", prefix.trim_end())
}

pub fn fmt_g(value: f64) -> String {
    if value == 0.0 {
        return "0".to_string();
    }
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf".to_string() } else { "-inf".to_string() };
    }
    let exp = value.abs().log10().floor() as i32;
    if exp < -4 || exp >= 6 {
        let raw = format!("{:.*e}", 5, value);
        let (mant, exp_part) = raw.split_once('e').unwrap_or((&raw, "0"));
        let mant = mant.trim_end_matches('0').trim_end_matches('.').to_string();
        let e: i32 = exp_part.parse().unwrap_or(0);
        let sign = if e < 0 { '-' } else { '+' };
        return format!("{mant}e{sign}{:02}", e.abs());
    }
    let decimals = (5 - exp).max(0) as usize;
    let mut s = format!("{value:.decimals$}");
    if s.contains('.') {
        while s.ends_with('0') {
            s.pop();
        }
        if s.ends_with('.') {
            s.pop();
        }
    }
    s
}

pub fn fmt_int_f64(v: f64) -> String {
    let rounded = round_py(v);
    let negative = rounded < 0;
    let digits = fmt_commas(rounded.unsigned_abs() as usize);
    if negative {
        format!("-{digits}")
    } else {
        digits
    }
}

pub fn fmt_scalar(value: &serde_json::Value) -> String {
    use serde_json::Value;
    match value {
        Value::Bool(true) => "true".to_string(),
        Value::Bool(false) => "false".to_string(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                let negative = i < 0;
                let digits = fmt_commas(i.unsigned_abs() as usize);
                if negative { format!("-{digits}") } else { digits }
            } else if let Some(u) = n.as_u64() {
                fmt_commas(u as usize)
            } else if let Some(f) = n.as_f64() {
                if f.fract() == 0.0 && f.abs() < 1e15 {
                    fmt_int_f64(f)
                } else {
                    fmt_g(f)
                }
            } else {
                n.to_string()
            }
        }
        Value::String(s) => clip_detail(s, 160),
        other => clip_detail(&other.to_string(), 160),
    }
}

pub fn suite_counts(suite: &TestSuiteResult) -> String {
    let mut text = format!(
        "{} passed, {} failed, {} skipped, {} pending",
        suite.passed, suite.failed, suite.skipped, suite.pending
    );
    if suite.pending_resolved > 0 {
        text.push_str(&format!(", {} pending resolved", suite.pending_resolved));
    }
    text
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

fn dump_category(category: &str) -> &str {
    dump_category_label(category)
}

fn summary_event_groups(result: &AnalysisResult) -> Vec<String> {
    let actionable: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| !g.is_noise).collect();
    let noise: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| g.is_noise).collect();
    let mut lines = vec![
        String::new(),
        format!(
            "Error/warning digest: {} actionable group(s), {} line(s); {} known-noise group(s), {} line(s)",
            fmt_commas(actionable.len()),
            fmt_commas(actionable.iter().map(|g| g.count).sum::<usize>()),
            fmt_commas(noise.len()),
            fmt_commas(noise.iter().map(|g| g.count).sum::<usize>())
        ),
    ];
    if !actionable.is_empty() {
        lines.push("  Top actionable groups:".to_string());
        for g in actionable.iter().take(8) {
            lines.push(format!(
                "    {}x [{}] {}: {} (last {})",
                g.count,
                g.level,
                g.component,
                clip_detail(&g.signature, 120),
                g.last_seen.clone().unwrap_or_else(|| "unknown".to_string())
            ));
        }
        if actionable.len() > 8 {
            lines.push(format!(
                "    ... {} more in the full report",
                fmt_commas(actionable.len() - 8)
            ));
        }
    }
    if !noise.is_empty() {
        let mut summary = noise
            .iter()
            .take(4)
            .map(|g| format!("{}: {} x{}", g.component, clip_detail(&g.signature, 70), g.count))
            .collect::<Vec<_>>()
            .join("; ");
        if noise.len() > 4 {
            summary.push_str(&format!("; ... {} more", noise.len() - 4));
        }
        lines.push(format!("  Known noise: {summary}"));
    }
    lines
}

fn summary_crash_dump(dump: &CrashDumpInfo) -> Vec<String> {
    let mut lines = vec![String::new(), "Crash dump:".to_string()];
    lines.push(format!(
        "  File: {} ({} bytes, SHA-256 {})",
        dump.source_name,
        fmt_commas(dump.size_bytes as usize),
        dump.sha256
    ));
    let mut bits: Vec<String> = Vec::new();
    if !dump.processor_arch.is_empty() {
        bits.push(dump.processor_arch.clone());
    }
    if !dump.os_version.is_empty() {
        bits.push(format!("Windows {}", dump.os_version));
    }
    bits.push(format!("{} module(s)", fmt_commas(dump.module_count)));
    lines.push(format!("  Dump: {}", bits.join(", ")));
    if !dump.exception_address.is_empty() {
        let mut exc = format!("  Exception: 0x{}", dump.exception_code);
        if !dump.exception_kind.is_empty() {
            exc.push_str(&format!(" — {}", dump.exception_kind));
        }
        exc.push_str(&format!(" at 0x{}", dump.exception_address));
        if let Some(tid) = dump.exception_thread_id {
            exc.push_str(&format!(" (thread {tid})"));
        }
        if !dump.exception_access_address.is_empty() {
            exc.push_str(&format!(", data address {}", dump.exception_access_address));
        }
        lines.push(exc);
        if !dump.exception_parameters.is_empty() {
            let params = dump
                .exception_parameters
                .iter()
                .enumerate()
                .map(|(i, v)| format!("param {} {v}", i + 1))
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!("  Exception parameters: {params}"));
        }
        if !dump.faulting_module.is_empty() {
            lines.push(format!(
                "  Faulting module: {} + {} ({})",
                dump.faulting_module,
                dump.faulting_module_offset,
                dump_category(&dump.faulting_category)
            ));
            lines.push(format!("  Faulting module path: {}", dump.faulting_module_path));
        } else if dump.faulting_category == "unmapped" {
            lines.push("  Faulting module: address is not inside any loaded module".to_string());
        }
    } else {
        lines.push("  Exception: the dump has no exception stream".to_string());
    }
    if !dump.log_note.is_empty() {
        lines.push(format!("  Log cross-check: {}", dump.log_note));
    }
    if !dump.registers.is_empty() {
        let key_regs = ["rip", "rsp", "rbp", "rax", "rcx", "rdx", "rsi", "rdi"];
        let shown: Vec<String> = key_regs
            .iter()
            .filter_map(|name| dump.registers.get(*name).map(|v| format!("{} {v}", name.to_uppercase())))
            .collect();
        let more = dump.registers.len().saturating_sub(shown.len());
        let mut line = format!("  Registers: {}", shown.join(" "));
        if more > 0 {
            line.push_str(&format!(" (+{more} in the full report)"));
        }
        lines.push(line);
        if !dump.context_note.is_empty() {
            lines.push(format!("  Context note: {}", dump.context_note));
        }
    }
    if !dump.plugins.is_empty() {
        lines.push(format!("  Plugins loaded at crash: {}", dump.plugins.join(", ")));
    }
    if let Some(sw) = &dump.stackwalk {
        let mut bits = vec![format!("{} frame(s)", sw.frames.len())];
        if !sw.crash_type.is_empty() {
            bits.push(sw.crash_type.clone());
        }
        if !sw.crash_address.is_empty() {
            bits.push(format!("at {}", sw.crash_address));
        }
        lines.push(format!(
            "  Stackwalk: {} ({}/{} module(s) with symbols)",
            bits.join(", "),
            sw.loaded_symbols,
            sw.module_count
        ));
        for frame in sw.frames.iter().take(8) {
            let raw_label = if !frame.function.is_empty() {
                frame.function.clone()
            } else {
                format!(
                    "{} + {}",
                    if frame.module.is_empty() { "?" } else { &frame.module },
                    if frame.module_offset.is_empty() { "?" } else { &frame.module_offset }
                )
            };
            let label = raw_label.replace('`', "'").replace('*', "");
            let mod_part = if !frame.function.is_empty() && !frame.module.is_empty() {
                format!(" [{} + {}]", frame.module, frame.module_offset)
            } else {
                String::new()
            };
            let trust = if frame.trust.is_empty() { "?" } else { &frame.trust };
            lines.push(format!("    frame {}: {label}{mod_part} ({trust})", frame.index));
        }
        if sw.frames.len() > 8 {
            lines.push(format!(
                "    ... {} more frame(s) in the full report",
                sw.frames.len() - 8
            ));
        }
    }
    if !dump.stack_candidates.is_empty() {
        lines.push(format!(
            "  Stack scan: {} candidate(s) from stack memory ({})",
            dump.stack_candidates.len(),
            dump.stack_scan_note
        ));
        for c in dump.stack_candidates.iter().take(6) {
            lines.push(format!(
                "    {} from RSP: {} + {} ({})",
                c.stack_offset,
                c.module,
                c.module_offset,
                dump_category(&c.category)
            ));
        }
        if dump.stack_candidates.len() > 6 {
            lines.push(format!(
                "    ... {} more candidate(s) in the full report",
                dump.stack_candidates.len() - 6
            ));
        }
    }
    if !dump.non_system_modules.is_empty() {
        let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
        for m in &dump.non_system_modules {
            match grouped.iter_mut().find(|(cat, _)| *cat == m.category) {
                Some((_, names)) => names.push(m.name.clone()),
                None => grouped.push((m.category.clone(), vec![m.name.clone()])),
            }
        }
        let parts: Vec<String> = grouped
            .iter()
            .map(|(category, names)| {
                let mut text = format!(
                    "{} {}: {}",
                    dump_category(category),
                    names.len(),
                    names.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
                );
                if names.len() > 8 {
                    text.push_str(" ...");
                }
                text
            })
            .collect();
        lines.push(format!("  Non-system modules: {}", parts.join("; ")));
    }
    lines
}

pub fn env_ref_text(env: &EnvironmentInfo) -> String {
    let mut parts = vec![format!(
        "commit {}",
        if env.commit.is_empty() { "unknown" } else { &env.commit }
    )];
    if !env.tag.is_empty() {
        parts.push(format!("tag {}", env.tag));
    }
    if !env.branch.is_empty() {
        parts.push(format!("branch {}", env.branch));
    }
    let built = [env.build_date.as_str(), env.build_time.as_str()]
        .iter()
        .filter(|s| !s.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    if !built.is_empty() {
        parts.push(format!("built {built}"));
    }
    if !env.commits_past_tag.is_empty() {
        parts.push(format!("{} commits past tag", env.commits_past_tag));
    }
    parts.join(", ")
}

pub fn env_game_text(env: &EnvironmentInfo) -> String {
    let mut parts = Vec::new();
    if !env.game.is_empty() {
        parts.push(format!("game {}", env.game));
    }
    if !env.tdb_version.is_empty() {
        parts.push(format!("TDB {}", env.tdb_version));
    }
    if !env.os_version.is_empty() {
        parts.push(format!("OS Windows {}", env.os_version));
    }
    parts.join(", ")
}

fn ordered_counts(map: &std::collections::BTreeMap<String, usize>) -> Vec<(String, usize)> {
    let mut v: Vec<(String, usize)> = map.iter().map(|(k, c)| (k.clone(), *c)).collect();
    v.sort_by(|a, b| (-(a.1 as i64), &a.0).cmp(&(-(b.1 as i64), &b.0)));
    v
}

pub fn render_analysis_summary(result: &AnalysisResult) -> String {
    render_analysis_summary_lang(result, crate::i18n::Lang::En)
}

pub fn render_analysis_summary_lang(result: &AnalysisResult, lang: crate::i18n::Lang) -> String {
    let zh = lang.is_zh();
    let m = &result.meta;
    let total = result.call_stack_total;
    let mut lines: Vec<String> = Vec::new();
    lines.push(tr(lang, "REFramework log triage summary", "REFramework 日志诊断摘要"));
    lines.push(String::new());
    lines.push(format!("{}{}{}", tr(lang, "File", "文件"), if zh { "：" } else { ": " }, m.source_name));
    lines.push(format!("SHA-256: {}", m.sha256));
    if zh {
        lines.push(format!(
            "行数：共 {} 行，非空 {} 行，空行 {} 行",
            fmt_commas(m.total_lines),
            fmt_commas(m.non_empty_lines),
            fmt_commas(m.total_lines.saturating_sub(m.non_empty_lines))
        ));
    } else {
        lines.push(format!(
            "Lines: {} total, {} non-empty, {} blank",
            fmt_commas(m.total_lines),
            fmt_commas(m.non_empty_lines),
            fmt_commas(m.total_lines.saturating_sub(m.non_empty_lines))
        ));
    }
    if m.first_timestamp.is_some() || m.last_timestamp.is_some() {
        if zh {
            lines.push(format!(
                "会话：{} 至 {}（{}）",
                m.first_timestamp.clone().unwrap_or_else(|| "unknown".to_string()),
                m.last_timestamp.clone().unwrap_or_else(|| "unknown".to_string()),
                summary_duration(m.duration_seconds)
            ));
        } else {
            lines.push(format!(
                "Session: {} to {} ({})",
                m.first_timestamp.clone().unwrap_or_else(|| "unknown".to_string()),
                m.last_timestamp.clone().unwrap_or_else(|| "unknown".to_string()),
                summary_duration(m.duration_seconds)
            ));
        }
    }
    let env = &result.environment;
    if env.has_data() {
        let mut env_bits = env_ref_text(env);
        let game_bits = env_game_text(env);
        if !game_bits.is_empty() {
            env_bits.push_str("; ");
            env_bits.push_str(&game_bits);
        }
        lines.push(format!("{}: {env_bits}", tr(lang, "Environment", "环境")));
        if !env.game_path.is_empty() {
            lines.push(format!("  {}: {}", tr(lang, "Game path", "游戏路径"), env.game_path));
        }
        let loaded: Vec<&PluginInfo> = env.plugins.iter().filter(|p| p.status == "loaded").collect();
        let skipped: Vec<&PluginInfo> = env.plugins.iter().filter(|p| p.status == "skipped").collect();
        let other = env
            .plugins
            .iter()
            .filter(|p| p.status != "loaded" && p.status != "skipped")
            .count();
        if !env.plugins.is_empty() {
            let mut plugin_line = format!("Plugins: {} loaded", loaded.len());
            if !loaded.is_empty() {
                let names = loaded.iter().take(10).map(|p| p.name.clone()).collect::<Vec<_>>().join(", ");
                let mut names = names;
                if loaded.len() > 10 {
                    names.push_str(&format!(", ... {} more", loaded.len() - 10));
                }
                plugin_line.push_str(&format!(" ({names})"));
            }
            plugin_line.push_str(&format!(", {} skipped", skipped.len()));
            if other > 0 {
                plugin_line.push_str(&format!(", {other} referenced"));
            }
            lines.push(plugin_line);
            for p in skipped.iter().take(10) {
                let detail = if p.detail.is_empty() { "no reason logged" } else { &p.detail };
                lines.push(format!("  skipped {}: {detail}", p.name));
            }
        } else {
            lines.push("Plugins: none recorded".to_string());
        }
    }
    lines.push(format!(
        "Call stack dumps: {} total ({} invoke/translator, {} global crash, {} other)",
        fmt_commas(total),
        fmt_commas(result.kind_counts.get("invoke").copied().unwrap_or(0)),
        fmt_commas(result.kind_counts.get("global_crash").copied().unwrap_or(0)),
        fmt_commas(result.kind_counts.get("other").copied().unwrap_or(0))
    ));
    if let Some(avg) = result.avg_invoke_block_lines {
        let median = result.median_invoke_block_lines.unwrap_or(0.0);
        lines.push(format!(
            "Invoke dump block size: {} lines average, {} median",
            fmt_g(avg),
            fmt_g(median)
        ));
    }
    let mut exc = format!("managed exceptions: {}", fmt_commas(result.managed_exceptions));
    if !result.managed_exception_types.is_empty() {
        let top = ordered_counts(&result.managed_exception_types);
        let shown = top
            .iter()
            .take(5)
            .map(|(name, count)| format!("{name} {}", fmt_commas(*count)))
            .collect::<Vec<_>>()
            .join(", ");
        exc.push_str(&format!(" ({shown})"));
    }
    lines.push(format!(
        "Invoke errors: {}; suppressed repeat lines: {}; {exc}",
        fmt_commas(result.invoke_errors),
        fmt_commas(result.suppressed_total)
    ));
    lines.push(format!(
        "Unique fault groups: {}",
        fmt_commas(result.fault_groups.len())
    ));
    if result.vtable_restores > 0 {
        lines.push(format!("VTable hook restores: {}", fmt_commas(result.vtable_restores)));
    }
    if !result.skipped_fonts.is_empty() {
        lines.push(format!(
            "Fonts skipped: {} (first: {})",
            fmt_commas(result.skipped_fonts.len()),
            clip_detail(&result.skipped_fonts[0], 200)
        ));
    }
    if result.job_restores > 0 {
        lines.push(format!("Job func restores (Restored descriptor): {}", fmt_commas(result.job_restores)));
    }
    if result.job_restore_skips > 0 {
        lines.push(format!("Job func restores skipped (noop_job): {}", fmt_commas(result.job_restore_skips)));
    }
    if result.nt_protect_failures > 0 {
        lines.push(format!("NtProtectVirtualMemory failures: {}", fmt_commas(result.nt_protect_failures)));
    }
    let detailed_suppressed: Vec<&SuppressedRepeat> = result
        .suppressed_repeats
        .iter()
        .filter(|s| !s.caller.is_empty() || s.last_repeat > 0)
        .collect();
    if !detailed_suppressed.is_empty() {
        lines.push(format!(
            "{}: {} (RIP + caller)",
            tr(lang, "Suppressed fault sites", "被抑制的重复故障位置"),
            fmt_commas(detailed_suppressed.len())
        ));
        for s in detailed_suppressed.iter().take(10) {
            let caller = if s.caller.is_empty() {
                tr(lang, "caller unknown", "调用者未知").to_string()
            } else {
                format!("{} {}", tr(lang, "caller", "调用者"), format_hex(&s.caller))
            };
            let repeat = if s.last_repeat > 0 {
                format!("repeat {}", s.last_repeat)
            } else {
                format!("x{}", s.count)
            };
            lines.push(format!(
                "  RIP {} ({caller}): {} suppressed, {repeat}",
                format_hex(&s.rip),
                fmt_commas(s.count)
            ));
        }
        if detailed_suppressed.len() > 10 {
            lines.push(format!(
                "  ... {} more in the full report",
                fmt_commas(detailed_suppressed.len() - 10)
            ));
        }
    }
    if !result.test_suites.is_empty() {
        let (passed, failed, skipped, pending, _) = test_totals(&result.test_suites);
        lines.push(format!(
            "Test suites: {} suite(s), {} passed, {} failed, {} skipped, {} pending unresolved",
            result.test_suites.len(),
            fmt_commas(passed),
            fmt_commas(failed),
            fmt_commas(skipped),
            fmt_commas(pending)
        ));
        for s in &result.test_suites {
            lines.push(format!("  {}: {}", s.suite, suite_counts(s)));
        }
        for (label, status) in [
            ("Failed tests", "FAIL"),
            ("Unresolved pending tests", "PENDING"),
            ("Skipped tests", "SKIP"),
        ] {
            let items = test_status_items(result, status);
            if items.is_empty() {
                continue;
            }
            lines.push(format!("  {label} ({}):", fmt_commas(items.len())));
            for (suite_name, case) in items.iter().take(20) {
                let detail = if case.detail.is_empty() {
                    String::new()
                } else {
                    format!(" -- {}", clip_detail(&case.detail, 400))
                };
                lines.push(format!("    {suite_name}: {}{detail}", case.name));
            }
            if items.len() > 20 {
                lines.push(format!("    ... {} more in the full report", fmt_commas(items.len() - 20)));
            }
        }
        if result.test_results_source == "results-json" {
            lines.push(format!(
                "  {}",
                tr(lang, "Test results source: results JSON (the contract; log lines are informational).", "测试结果来源：results JSON（合同；日志行仅供参考）。")
            ));
        }
    }
    for anomaly in &result.test_anomalies {
        let label = match anomaly.kind.as_str() {
            "helper-missing" => tr(lang, "Test setup problem (helper missing)", "测试环境问题（helper 未注册）"),
            "run-incomplete" => tr(lang, "Test run incomplete", "测试运行不完整"),
            "run-crashed" => tr(lang, "Test run crashed (runner summary)", "测试运行崩溃（runner 汇总）"),
            "expected-skip" => tr(lang, "Expected skips (TDB)", "预期跳过（TDB）"),
            "skip-unexplained" => tr(lang, "Skips without a reason", "没有写原因的跳过"),
            "summary-mismatch" => tr(lang, "summary.json disagrees with parsed results", "summary.json 与解析结果不一致"),
            _ => tr(lang, "Test anomaly", "测试异常"),
        };
        let scope = if anomaly.suite.is_empty() {
            String::new()
        } else {
            format!("{} ", anomaly.suite)
        };
        lines.push(format!(
            "{label}: {scope}x{} -- {}",
            anomaly.count,
            clip_detail(&anomaly.detail, 300)
        ));
    }
    if let Some(dump) = &result.crash_dump {
        lines.extend(summary_crash_dump(dump));
    }
    if !result.windows_events.is_empty() {
        lines.push(String::new());
        lines.push(format!("{}: {} matched", tr(lang, "Windows events", "Windows 事件"), result.windows_events.len()));
        for event in &result.windows_events {
            lines.push(format!("  {}", crate::win_events::describe_event(event).replace('`', "'")));
            if !event.stack.is_empty() {
                for frame in event.stack.iter().take(8) {
                    lines.push(format!("    at {}", frame.replace('*', "").replace('`', "'")));
                }
                if event.stack.len() > 8 {
                    lines.push(format!("    ... {} more frame(s) in the full report", event.stack.len() - 8));
                }
            }
        }
    }
    if !result.event_groups.is_empty() {
        lines.extend(summary_event_groups(result));
    }
    if !result.sidecar.is_empty() {
        lines.push(String::new());
        lines.push("Sidecar metrics:".to_string());
        for sm in &result.sidecar {
            lines.push(format!("  {}:", sm.source));
            let items: Vec<(&String, &serde_json::Value)> = sm.values.iter().collect();
            for (key, value) in items.iter().take(30) {
                lines.push(format!("    {key}: {}", fmt_scalar(value)));
            }
            if items.len() > 30 {
                lines.push(format!("    ... {} more in the full report", fmt_commas(items.len() - 30)));
            }
            if sm.truncated || sm.skipped > 0 {
                let py_bool = if sm.truncated { "True" } else { "False" };
                lines.push(format!("    (truncated={py_bool}, skipped={})", sm.skipped));
            }
        }
    }
    if !result.fault_groups.is_empty() {
        lines.push(String::new());
        lines.push("Fault groups:".to_string());
        for g in result.fault_groups.iter().take(12) {
            let noun = if g.count == 1 { "dump" } else { "dumps" };
            lines.push(format!(
                "  {} {noun}: {}, RIP {}, method {}",
                fmt_commas(g.count),
                kind_label(&g.kind),
                format_hex(&g.rip),
                g.method
            ));
        }
        if result.fault_groups.len() > 12 {
            lines.push(format!(
                "  ... {} more group(s) in the full report",
                result.fault_groups.len() - 12
            ));
        }
    }
    if !result.global_exceptions.is_empty() {
        lines.push(String::new());
        lines.push("Global unhandled exceptions:".to_string());
        for e in result.global_exceptions.iter().take(5) {
            lines.push(format!(
                "  {}: {} at RIP {}, method {}",
                e.timestamp.clone().unwrap_or_else(|| "unknown".to_string()),
                format_hex(&e.code),
                format_hex(&e.rip),
                e.method
            ));
        }
    }
    if !result.warnings.is_empty() {
        lines.push(String::new());
        lines.push(format!("{}:", tr(lang, "Signals", "信号")));
        for warning in &result.warnings {
            lines.push(format!("  {warning}"));
        }
    }
    lines.push(String::new());
    lines.push(BLOCK_SIZE_DEFINITION.to_string());
    let text = lines.join("\n");
    format!("{}\n", text.trim_end().replace('`', "'"))
}

pub const TEST_CHANGE_LABELS: [(&str, &str); 9] = [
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

fn fmt_signed_int(v: i64, unit: &str) -> String {
    if v == 0 {
        return format!("0{unit}");
    }
    let sign = if v > 0 { "+" } else { "-" };
    format!("{sign}{}{unit}", fmt_commas(v.unsigned_abs() as usize))
}

pub fn fmt_delta_opt(value: Option<f64>, unit: &str) -> String {
    let Some(v) = value else {
        return "—".to_string();
    };
    if v == 0.0 {
        return "0".to_string();
    }
    if v.fract() == 0.0 {
        fmt_signed_int(v as i64, unit)
    } else {
        let sign = if v > 0.0 { "+" } else { "" };
        format!("{sign}{}{unit}", fmt_g(v))
    }
}

pub fn fmt_pct_opt(value: Option<f64>) -> String {
    let Some(v) = value else {
        return "—".to_string();
    };
    let sign = if v > 0.0 { "+" } else { "" };
    format!("{sign}{v:.1}%")
}

fn fmt_metric_value(value: Option<f64>, unit: &str) -> String {
    let Some(v) = value else {
        return "n/a".to_string();
    };
    let mut text = if v.fract() == 0.0 {
        let i = round_py(v);
        if i < 0 {
            format!("-{}", fmt_commas(i.unsigned_abs() as usize))
        } else {
            fmt_commas(i as usize)
        }
    } else {
        fmt_g(v)
    };
    if !unit.is_empty() {
        text.push(' ');
        text.push_str(unit);
    }
    text
}

fn fmt_scalar_float(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        fmt_int_f64(v)
    } else {
        fmt_g(v)
    }
}

fn delta_part(delta: Option<f64>, delta_pct: Option<f64>, unit_suffix: &str) -> String {
    let Some(d) = delta else {
        return String::new();
    };
    let mut change = format!(" ({}{}", fmt_delta_opt(Some(d), unit_suffix), if delta_pct.is_some() { ", " } else { "" });
    if let Some(p) = delta_pct {
        change.push_str(&fmt_pct_opt(Some(p)));
    }
    change.push(')');
    change
}

pub fn render_comparison_summary(cmp: &ComparisonResult) -> String {
    render_comparison_summary_lang(cmp, crate::i18n::Lang::En)
}

pub fn render_comparison_summary_lang(cmp: &ComparisonResult, lang: crate::i18n::Lang) -> String {
    let zh = lang.is_zh();
    let (b, a) = (&cmp.before, &cmp.after);
    let mut lines: Vec<String> = Vec::new();
    lines.push(tr(lang, "REFramework log comparison summary", "REFramework 日志对比摘要"));
    lines.push(String::new());
    if zh {
        lines.push(format!(
            "之前：{}（共 {} 行，非空 {} 行）",
            b.meta.source_name,
            fmt_commas(b.meta.total_lines),
            fmt_commas(b.meta.non_empty_lines)
        ));
        lines.push(format!(
            "之后：{}（共 {} 行，非空 {} 行）",
            a.meta.source_name,
            fmt_commas(a.meta.total_lines),
            fmt_commas(a.meta.non_empty_lines)
        ));
    } else {
        lines.push(format!(
            "Before: {} ({} total lines, {} non-empty)",
            b.meta.source_name,
            fmt_commas(b.meta.total_lines),
            fmt_commas(b.meta.non_empty_lines)
        ));
        lines.push(format!(
            "After: {} ({} total lines, {} non-empty)",
            a.meta.source_name,
            fmt_commas(a.meta.total_lines),
            fmt_commas(a.meta.non_empty_lines)
        ));
    }
    lines.push(String::new());
    lines.push(format!("{}:", tr(lang, "Metrics", "指标")));
    for row in &cmp.metrics {
        let bv = fmt_metric_value(row.before, &row.unit);
        let av = fmt_metric_value(row.after, &row.unit);
        let unit_suffix = if row.unit.is_empty() { String::new() } else { format!(" {}", row.unit) };
        let change = delta_part(row.delta, row.delta_pct, &unit_suffix);
        lines.push(format!("  {}: {bv} to {av}{change}", row.label));
    }
    if !cmp.config_changes.is_empty() {
        lines.push(String::new());
        lines.push(format!("{}:", tr(lang, "Config changes (re2_fw_config.txt)", "Config 变化（re2_fw_config.txt）")));
        for c in &cmp.config_changes {
            let b = c.before.clone().unwrap_or_else(|| tr(lang, "(not set)", "（未设置）"));
            let a = c.after.clone().unwrap_or_else(|| tr(lang, "(not set)", "（未设置）"));
            lines.push(format!("  {}: {b} -> {a}", c.key));
        }
    }
    if !cmp.sidecar_deltas.is_empty() {
        lines.push(String::new());
        lines.push(format!("{}:", tr(lang, "Sidecar metrics", "Sidecar 指标")));
        for row in &cmp.sidecar_deltas {
            let bv = row.before.map(fmt_scalar_float).unwrap_or_else(|| "n/a".to_string());
            let av = row.after.map(fmt_scalar_float).unwrap_or_else(|| "n/a".to_string());
            let change = delta_part(row.delta, row.delta_pct, "");
            lines.push(format!("  {}: {bv} to {av}{change}", row.label));
        }
    }
    if !b.test_suites.is_empty() || !a.test_suites.is_empty() {
        lines.push(String::new());
        lines.push("Test suites:".to_string());
        let mut names: Vec<String> = b.test_suites.iter().map(|s| s.suite.clone()).collect();
        for s in &a.test_suites {
            if !names.contains(&s.suite) {
                names.push(s.suite.clone());
            }
        }
        for name in names {
            let bs = b.test_suites.iter().find(|s| s.suite == name);
            let as_ = a.test_suites.iter().find(|s| s.suite == name);
            let btxt = bs.map(suite_counts).unwrap_or_else(|| "not present".to_string());
            let atxt = as_.map(suite_counts).unwrap_or_else(|| "not present".to_string());
            lines.push(format!("  {name}: {btxt} -> {atxt}"));
        }
        if !cmp.test_changes.is_empty() {
                lines.push(format!("{}:", tr(lang, "Test changes", "测试变化")));
            for (change, label) in TEST_CHANGE_LABELS {
                for c in cmp.test_changes.iter().filter(|c| c.change == change) {
                    let mut line = format!("  {label}: {}: {}", c.suite, c.name);
                    if c.change == "still_failing" {
                        line.push_str(&format!(
                            " ({} -> {})",
                            c.before.clone().unwrap_or_default(),
                            c.after.clone().unwrap_or_default()
                        ));
                    } else if c.change == "skipped" {
                        line.push_str(&format!(
                            " ({} -> {})",
                            c.before.clone().unwrap_or_default(),
                            c.after.clone().unwrap_or_default()
                        ));
                        if !c.after_detail.is_empty() {
                            line.push_str(&format!(" -- {}", clip_detail(&c.after_detail, 120)));
                        }
                    }
                    lines.push(line);
                }
            }
        } else {
            lines.push("Test changes: none".to_string());
        }
    }
    if !cmp.groups.is_empty() {
        lines.push(String::new());
        lines.push("Fault group changes:".to_string());
        for g in &cmp.groups {
            let b = if g.before < 0 { format!("-{}", fmt_commas(g.before.unsigned_abs() as usize)) } else { fmt_commas(g.before as usize) };
            let a = if g.after < 0 { format!("-{}", fmt_commas(g.after.unsigned_abs() as usize)) } else { fmt_commas(g.after as usize) };
            lines.push(format!(
                "  {b} to {a} ({}): {}, {}, RIP {}",
                fmt_signed_int(g.delta, ""),
                g.method,
                kind_label(&g.kind),
                format_hex(&g.rip)
            ));
        }
    }
    if !cmp.new_groups.is_empty() {
        lines.push(String::new());
        lines.push("New groups after the change:".to_string());
        for g in &cmp.new_groups {
            let noun = if g.after == 1 { "dump" } else { "dumps" };
            lines.push(format!(
                "  {} {noun}: {}, RIP {}",
                fmt_commas(g.after as usize),
                g.method,
                format_hex(&g.rip)
            ));
        }
    }
    if !cmp.removed_groups.is_empty() {
        lines.push(String::new());
        lines.push("Groups only present before the change:".to_string());
        for g in &cmp.removed_groups {
            let noun = if g.before == 1 { "dump" } else { "dumps" };
            lines.push(format!(
                "  {} {noun}: {}, RIP {}",
                fmt_commas(g.before as usize),
                g.method,
                format_hex(&g.rip)
            ));
        }
    }
    if !b.warnings.is_empty() || !a.warnings.is_empty() {
        lines.push(String::new());
        lines.push(format!("{}:", tr(lang, "Signals", "信号")));
        for (label, res) in [("Before", b), ("After", a)] {
            for warning in &res.warnings {
                lines.push(format!("  {label}: {warning}"));
            }
        }
    }
    lines.push(String::new());
    lines.push(BLOCK_SIZE_DEFINITION.to_string());
    let text = lines.join("\n");
    format!("{}\n", text.trim_end().replace('`', "'"))
}
