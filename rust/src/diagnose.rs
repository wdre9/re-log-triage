//! Evidence-driven diagnosis: turn an analysis (or comparison) into ranked findings
//! with confidence levels, evidence links and concrete next steps.
use crate::models::*;
use crate::parser::{fmt_commas, format_hex, kind_label};
use crate::render::clip_detail;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub category: String,
    pub confidence: String,
    pub severity: String,
    pub summary: String,
    pub evidence: Vec<String>,
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosisReport {
    pub mode: String,
    pub source: String,
    pub verdict: String,
    pub confidence: String,
    pub healthy: bool,
    pub top_finding_id: String,
    pub findings: Vec<Finding>,
    pub missing_evidence: Vec<String>,
    pub next_steps: Vec<String>,
}

fn finding(
    id: &str,
    title: impl Into<String>,
    category: &str,
    confidence: &str,
    severity: &str,
    summary: impl Into<String>,
    evidence: Vec<String>,
    actions: Vec<String>,
) -> Finding {
    Finding {
        id: id.to_string(),
        title: title.into(),
        category: category.to_string(),
        confidence: confidence.to_string(),
        severity: severity.to_string(),
        summary: summary.into(),
        evidence,
        actions,
    }
}

fn confidence_rank(c: &str) -> u8 {
    match c {
        "confirmed" => 4,
        "likely" => 3,
        "possible" => 2,
        "unknown" => 1,
        _ => 0,
    }
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn ordered_counts(map: &BTreeMap<String, usize>) -> Vec<(String, usize)> {
    let mut v: Vec<(String, usize)> = map.iter().map(|(k, c)| (k.clone(), *c)).collect();
    v.sort_by(|a, b| (-(a.1 as i64), &a.0).cmp(&(-(b.1 as i64), &b.0)));
    v
}

fn dedupe(items: Vec<String>, limit: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
        if out.len() >= limit {
            break;
        }
    }
    out
}

fn finalize(
    mode: &str,
    label: &str,
    mut findings: Vec<Finding>,
    missing: Vec<String>,
) -> DiagnosisReport {
    findings.sort_by(|a, b| {
        (confidence_rank(&b.confidence), severity_rank(&b.severity))
            .cmp(&(confidence_rank(&a.confidence), severity_rank(&a.severity)))
    });
    if !findings.iter().any(|f| confidence_rank(&f.confidence) > 0) {
        let evidence = findings.iter().flat_map(|f| f.evidence.clone()).collect::<Vec<_>>();
        findings.insert(
            0,
            finding(
                "healthy",
                "No problem detected in this log",
                "health",
                "info",
                "info",
                "No crash, failing test, pending test or plugin loading problem was found.",
                evidence,
                Vec::new(),
            ),
        );
    }
    let top = findings
        .iter()
        .find(|f| confidence_rank(&f.confidence) > 0)
        .cloned();
    let (verdict, confidence, top_id, healthy) = match top {
        Some(f) => (f.title.clone(), f.confidence.clone(), f.id.clone(), false),
        None => ("No problem detected".to_string(), "info".to_string(), "healthy".to_string(), true),
    };
    let mut actions: Vec<String> = Vec::new();
    for f in &findings {
        if confidence_rank(&f.confidence) > 0 {
            actions.extend(f.actions.clone());
        }
    }
    let next_steps = dedupe(actions, 5);
    DiagnosisReport {
        mode: mode.to_string(),
        source: label.to_string(),
        verdict,
        confidence,
        healthy,
        top_finding_id: top_id,
        findings,
        missing_evidence: dedupe(missing, 6),
        next_steps,
    }
}

fn single_findings(result: &AnalysisResult) -> (Vec<Finding>, Vec<String>) {
    let mut f: Vec<Finding> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let mut has_major = false;
    let tests_all_green = !result.test_suites.is_empty()
        && result
            .test_suites
            .iter()
            .all(|s| s.failed == 0 && s.pending == 0 && s.counts_match_done != Some(false));

    // ---- Crash dump attribution ----
    if let Some(dump) = &result.crash_dump {
        if dump.exception_address.is_empty() {
            f.push(finding(
                "dump-no-exception",
                "Crash dump has no exception stream",
                "crash",
                "possible",
                "medium",
                "The dump could not be tied to a specific exception record.",
                vec![format!("File: {} ({} bytes)", dump.source_name, fmt_commas(dump.size_bytes as usize))],
                vec!["Collect a fresh dump written by REFramework's crash handler.".to_string()],
            ));
            has_major = true;
        } else {
            let exc = format!(
                "0x{} {} at 0x{} (thread {})",
                dump.exception_code,
                dump.exception_kind,
                dump.exception_address,
                dump.exception_thread_id.map(|t| t.to_string()).unwrap_or_else(|| "?".to_string())
            );
            let fault = format!(
                "Faulting module: {} + {} ({})",
                if dump.faulting_module.is_empty() { "(unmapped)" } else { &dump.faulting_module },
                dump.faulting_module_offset,
                dump_category_label(&dump.faulting_category)
            );
            let cross = format!("Log cross-check: {}", dump.log_match);
            let mut evidence = vec![exc, fault, cross];
            if !dump.stack_candidates.is_empty() {
                let mut seen: Vec<String> = Vec::new();
                for c in &dump.stack_candidates {
                    if c.category != "system" && c.category != "game_exe" {
                        let item = format!("{} + {}", c.module, c.module_offset);
                        if !seen.contains(&item) {
                            seen.push(item);
                        }
                    }
                    if seen.len() >= 3 {
                        break;
                    }
                }
                let mut line = format!("Stack scan: {} candidate(s) from stack memory (heuristics, not a call stack)", dump.stack_candidates.len());
                if !seen.is_empty() {
                    line.push_str(&format!("; nearest non-system: {}", seen.join(", ")));
                }
                evidence.push(line);
            }
            let matched = dump.log_match == "match";
            match dump.faulting_category.as_str() {
                "plugin" => {
                    has_major = true;
                    let module = dump.faulting_module.clone();
                    f.push(finding(
                        "crash-in-plugin",
                        format!("Crash inside REFramework plugin {module}"),
                        "crash",
                        "confirmed",
                        "high",
                        format!(
                            "The crash dump exception happened inside REFramework plugin {module} at +{}. Disable or update that plugin first.",
                            dump.faulting_module_offset
                        ),
                        evidence,
                        vec![
                            format!("Disable or update {module} and re-run the same scenario to confirm."),
                            format!("Report the crash to the {module} author with this dump and a log recorded at info level."),
                            "If the plugin ships a PDB/symbol server, symbolicate the crash (minidump-stackwalk) to get the exact function.".to_string(),
                            "If it only crashes with a specific mod combination, bisect the other plugins.".to_string(),
                        ],
                    ));
                    if !dump.plugins.is_empty() {
                        f.last_mut().unwrap().evidence.push(format!("Plugins loaded at crash: {}", dump.plugins.join(", ")));
                    }
                }
                "reframework" => {
                    has_major = true;
                    f.push(finding(
                        "crash-in-reframework-core",
                        "Crash inside REFramework core (dinput8.dll)",
                        "crash",
                        if matched { "confirmed" } else { "likely" },
                        "high",
                        format!(
                            "The exception is inside REFramework's own dinput8.dll at +{}{}.",
                            dump.faulting_module_offset,
                            if matched { "; it matches the last exception block in the log" } else { "" }
                        ),
                        evidence,
                        vec![
                            "Update REFramework to the latest build matching this game version, then reproduce.".to_string(),
                            "Try a clean run without other plugins to see whether a plugin triggers the core crash.".to_string(),
                            "Collect the Windows Application event log (.NET Runtime 1026 / Application Error 1000) from the crash time.".to_string(),
                            "If reproducible on the latest build, attach this dump, log and Windows events to a REFramework issue.".to_string(),
                        ],
                    ));
                }
                "game_exe" => {
                    has_major = true;
                    f.push(finding(
                        "crash-in-game-exe",
                        format!("Crash inside the game executable ({})", dump.faulting_module),
                        "crash",
                        "likely",
                        "high",
                        format!("The exception happened in {} at +{}.", dump.faulting_module, dump.faulting_module_offset),
                        evidence,
                        vec![
                            "Verify game files / check game updates.".to_string(),
                            "Try without mods/plugins to see whether a mod triggers it.".to_string(),
                            "Check GPU driver/overlay software if the crash is in rendering paths.".to_string(),
                        ],
                    ));
                }
                "game_dir" => {
                    has_major = true;
                    f.push(finding(
                        "crash-in-game-folder-module",
                        format!("Crash inside game-folder DLL {}", dump.faulting_module),
                        "crash",
                        "likely",
                        "high",
                        format!("The exception happened inside {} (DLL in the game folder) at +{}.", dump.faulting_module, dump.faulting_module_offset),
                        evidence,
                        vec![
                            format!("Identify which mod provides {} and update or disable it.", dump.faulting_module),
                            "Re-run with only that mod to confirm the attribution.".to_string(),
                        ],
                    ));
                }
                "other" => {
                    has_major = true;
                    f.push(finding(
                        "crash-in-third-party-module",
                        format!("Crash inside third-party module {}", dump.faulting_module),
                        "crash",
                        "likely",
                        "high",
                        format!("The exception happened inside {} at +{}, outside the game folder and REFramework.", dump.faulting_module, dump.faulting_module_offset),
                        evidence,
                        vec![
                            format!("Check which overlay/injected DLL provides {} and update, reconfigure or disable it.", dump.faulting_module),
                            "Disable overlays (Steam/Discord/RTSS/GPU overlays) and re-test.".to_string(),
                        ],
                    ));
                }
                "system" => {
                    has_major = true;
                    f.push(finding(
                        "crash-in-system-module",
                        format!("Crash inside Windows module {}", dump.faulting_module),
                        "crash",
                        "possible",
                        "medium",
                        format!("The exception happened inside {} at +{}, which is usually triggered by a caller passing bad data.", dump.faulting_module, dump.faulting_module_offset),
                        evidence,
                        vec![
                            "Update GPU driver, Windows and VC++/.NET runtimes.".to_string(),
                            "Disable overlays and third-party injection tools, then re-test.".to_string(),
                            "Enable REFramework info logs to see which mod was active right before the crash.".to_string(),
                        ],
                    ));
                }
                "unmapped" => {
                    has_major = true;
                    f.push(finding(
                        "crash-unmapped-address",
                        "Crash at an address outside any loaded module",
                        "crash",
                        "possible",
                        "high",
                        "The exception address is not inside any loaded module, which usually means a dangling/corrupted pointer.",
                        evidence,
                        vec![
                            "Disable recently added plugins and re-test.".to_string(),
                            "Close memory-editing/overlay tools and disable overclocking/XMP while testing.".to_string(),
                            "If a plugin is implicated, ask its author to check object lifetime/finalizers.".to_string(),
                        ],
                    ));
                }
                _ => {}
            }
        }
        if dump.log_match == "mismatch" {
            f.push(finding(
                "dump-log-mismatch",
                "Crash dump does not match this log",
                "crash",
                "likely",
                "medium",
                "The dump's exception (code/RIP) or module base disagrees with the last 'Exception occurred:' block in the log; the dump is probably from another run.",
                vec![format!("Log cross-check: {}", dump.log_note)],
                vec!["Collect the dump and the log from the same run and re-run the diagnosis.".to_string()],
            ));
            missing.push("Crash dump collected together with this log from the same run".to_string());
        } else if dump.log_match == "no-log-exception" {
            f.push(finding(
                "dump-without-log-exception",
                "Dump has no matching 'Exception occurred:' block in the log",
                "crash",
                "info",
                "low",
                "The log does not contain an exception block to cross-check the dump against (the log may stop before the crash or not be from the same run).",
                vec![dump.log_note.clone()],
                Vec::new(),
            ));
            missing.push("Log from the same run that includes the 'Exception occurred:' block".to_string());
        }
        if !dump.context_note.is_empty() {
            f.push(finding(
                "context-rip-note",
                "Saved registers point at exception dispatching, not the faulting instruction",
                "crash",
                "info",
                "low",
                dump.context_note.clone(),
                vec![format!(
                    "Exception address 0x{} vs saved context RIP {}",
                    dump.exception_address,
                    dump.registers.get("rip").cloned().unwrap_or_default()
                )],
                vec!["Use the exception address and faulting module offset as the fault location, not the context RIP.".to_string()],
            ));
        }
    }

    // ---- Log-side crash signals ----
    if !result.global_exceptions.is_empty() {
        has_major = true;
        let last = result.global_exceptions.last().unwrap();
        let mut evidence = Vec::new();
        for e in result.global_exceptions.iter().take(4) {
            evidence.push(format!(
                "{}: {} at RIP {}, method {}",
                e.timestamp.clone().unwrap_or_else(|| "unknown".to_string()),
                format_hex(&e.code),
                format_hex(&e.rip),
                e.method
            ));
        }
        if !last.module_path.is_empty() {
            evidence.push(format!("Module line: 0x{} {}", last.module_base, last.module_path));
        }
        f.push(finding(
            "global-exception",
            format!("Global unhandled exception: {}", last.method),
            "crash",
            "confirmed",
            "high",
            format!(
                "{} unhandled exception block(s) were logged; the last one is {} at RIP {}.",
                result.global_exceptions.len(),
                format_hex(&last.code),
                format_hex(&last.rip)
            ),
            evidence,
            vec![
                "Open the 'Exception occurred:' block in the log and check the faulting module/method above it.".to_string(),
                "Attach the crash dump and Windows Application events from the same run for confirmation.".to_string(),
                "If the method belongs to a mod/plugin, disable or update that mod first.".to_string(),
            ],
        ));
        if result.crash_dump.is_none() {
            missing.push("Crash dump (reframework_crash.dmp) from this run".to_string());
        }
    }
    if result.invoke_errors > 0 {
        has_major = true;
        let tests_present = !result.test_suites.is_empty();
        let top_methods = ordered_counts(&result.invoke_error_methods);
        let top = top_methods.first().map(|(m, c)| format!("{m} ({c}x)")).unwrap_or_default();
        let mut evidence = vec![format!(
            "Invoke errors: {}; Call stack dumps: {} ({} invoke, {} global crash)",
            result.invoke_errors,
            result.call_stack_total,
            result.kind_counts.get("invoke").copied().unwrap_or(0),
            result.kind_counts.get("global_crash").copied().unwrap_or(0)
        )];
        for (method, count) in top_methods.iter().take(3) {
            evidence.push(format!("{count}x {method}"));
        }
        if result.managed_exceptions > 0 {
            let types = ordered_counts(&result.managed_exception_types);
            let shown = types
                .iter()
                .take(3)
                .map(|(n, c)| format!("{n} {c}x"))
                .collect::<Vec<_>>()
                .join(", ");
            evidence.push(format!("Managed exceptions: {} ({shown})", result.managed_exceptions));
        }
        let filtered = result.invoke_errors > 0 && result.vmcontext_caught == 0;
        if filtered {
            evidence.push("No 'VMContext: Caught exception' info lines were logged (info logging probably filtered).".to_string());
        }
        let mut actions = vec![
            format!("Find the mod/script that owns the throwing method ({}).", top_methods.first().map(|(m, _)| m.clone()).unwrap_or_default()),
            "Enable info/debug logging and reproduce to see the VMContext exception chain.".to_string(),
        ];
        if result.managed_exceptions > 0 {
            if let Some((etype, _)) = ordered_counts(&result.managed_exception_types).first() {
                actions.insert(1, format!("Check managed exception type {etype}: usually a managed (.NET/CSharp) mod or plugin bug or version mismatch."));
            }
        }
        if tests_present {
            actions.push("Some dumps in a test run are triggered on purpose; check whether a test caused them.".to_string());
        }
        if tests_all_green {
            f.push(finding(
                "invoke-errors-test",
                format!("{} invoke dump(s) in a passing rftest run (top: {})", result.invoke_errors, top),
                "crash",
                "info",
                "low",
                format!(
                    "The translator logged {} exception(s), but every rftest suite passed; dumps in a test run may be triggered on purpose by one of the tests.",
                    result.invoke_errors
                ),
                evidence,
                vec!["No action needed unless a test starts failing; if so, attach the dump and an info-level log for that test.".to_string()],
            ));
        } else {
            f.push(finding(
                "invoke-errors",
                format!("{} invoke error(s) in the log (top: {})", result.invoke_errors, top),
                "crash",
                if tests_present { "possible" } else { "likely" },
                "medium",
                format!(
                    "The translator caught {} exception(s){}.",
                    result.invoke_errors,
                    if filtered { "; info-level messages are missing, so only the invoke error lines remain" } else { "" }
                ),
                evidence,
                actions,
            ));
        }
    }

    // ---- Tests ----
    let (mut passed_t, failed_t, skipped_t, pending_t, _) = test_totals(&result.test_suites);
    let _ = (&mut passed_t, &skipped_t);
    if failed_t > 0 || pending_t > 0 || !result.test_suites.is_empty() {
        let mut failed_names = Vec::new();
        let mut pending_names = Vec::new();
        for suite in &result.test_suites {
            for case in &suite.tests {
                if case.status == "FAIL" {
                    failed_names.push(format!("{}: {}", suite.suite, case.name));
                } else if case.status == "PENDING" {
                    pending_names.push(format!("{}: {}", suite.suite, case.name));
                }
            }
        }
        if failed_t > 0 {
            has_major = true;
            let mut evidence = vec![format!(
                "Test totals: {} passed, {} failed, {} skipped, {} pending unresolved across {} suite(s)",
                passed_t, failed_t, skipped_t, pending_t, result.test_suites.len()
            )];
            for item in failed_names.iter().take(5) {
                evidence.push(format!("FAIL {item}"));
            }
            f.push(finding(
                "tests-failed",
                format!("{} failing test(s): {}", failed_t, failed_names.iter().take(3).cloned().collect::<Vec<_>>().join(", ")),
                "tests",
                "confirmed",
                "high",
                format!("{failed_t} test(s) ended in FAIL."),
                evidence,
                vec![
                    "Re-run the failing test(s) in isolation to confirm they reproduce.".to_string(),
                    "Compare with the previous/baseline run to see whether a change introduced the failures.".to_string(),
                    "Capture an info-level log and crash dump for the failing run.".to_string(),
                ],
            ));
        }
        if pending_t > 0 {
            has_major = true;
            let abrupt = result
                .warnings
                .iter()
                .any(|w| w.contains("no clean shutdown line"));
            let mut evidence = Vec::new();
            for item in pending_names.iter().take(5) {
                evidence.push(format!("PENDING {item}"));
            }
            if abrupt {
                for w in &result.warnings {
                    if w.contains("no clean shutdown line") {
                        evidence.push(w.clone());
                    }
                }
                if let Some(ts) = &result.meta.last_timestamp {
                    evidence.push(format!("Last log timestamp: {ts}"));
                }
                missing.push("Windows Application event log (.NET Runtime 1026 / Application Error 1000) around the end of this session".to_string());
                missing.push("Crash dump from the failing run, if one was written".to_string());
                f.push(finding(
                    "tests-pending-abrupt",
                    format!("{pending_t} unresolved pending test(s) with no clean shutdown: possible abrupt termination"),
                    "tests",
                    "likely",
                    "high",
                    "Tests stayed pending and the log has no clean shutdown line. The process was probably terminated abruptly (for example a silent CoreCLR failfast in a finalizer).",
                    evidence,
                    vec![
                        "Check the Windows Application event log for .NET Runtime Event 1026 (managed stack) and Application Error 1000 (faulting module) at the end of this session.".to_string(),
                        "If Event 1026 shows GC.RunFinalizers / Internal_Finalize, treat it as a managed finalizer crash and look for the mod owning the managed object.".to_string(),
                        "Re-run the test suite and note the last test printed before it stops.".to_string(),
                    ],
                ));
            } else {
                f.push(finding(
                    "tests-pending",
                    format!("{pending_t} unresolved pending test(s)"),
                    "tests",
                    "possible",
                    "medium",
                    "Some tests logged a pending placeholder and never recorded a final result.",
                    evidence,
                    vec!["Check whether the test eventually finished and whether the log is complete.".to_string()],
                ));
            }
        }
        for suite in &result.test_suites {
            if suite.counts_match_done == Some(false) {
                let mut evidence = vec![format!(
                    "Last DONE: pass={} fail={} skip={} ({} snapshot(s))",
                    suite.done_pass.unwrap_or(0),
                    suite.done_fail.unwrap_or(0),
                    suite.done_skip.unwrap_or(0),
                    suite.done_snapshots
                )];
                evidence.push(format!(
                    "Parsed lines: {} passed, {} failed, {} pending, {} skipped",
                    suite.passed, suite.failed, suite.pending, suite.skipped
                ));
                f.push(finding(
                    "suite-counts-mismatch",
                    format!("Suite {} DONE counts disagree with parsed test lines", suite.suite),
                    "tests",
                    "likely",
                    "medium",
                    "The log may be truncated, or a test was renamed between writes.",
                    evidence,
                    vec!["Check the end of the log for truncation and look for renamed tests in the suite.".to_string()],
                ));
            }
        }
    }

    // ---- Plugin loading conflicts ----
    let skipped: Vec<&PluginInfo> = result.environment.plugins.iter().filter(|p| p.status == "skipped").collect();
    if !skipped.is_empty() {
        has_major = true;
        let mut evidence = vec![format!("Plugins: {} skipped", skipped.len())];
        for p in skipped.iter().take(5) {
            let detail = if p.detail.is_empty() { "no reason logged" } else { &p.detail };
            let mut line = format!("skipped {}: {detail}", p.name);
            if !p.required_version.is_empty() {
                line.push_str(&format!(" (requires version {})", p.required_version));
            }
            evidence.push(line);
        }
        let names = skipped.iter().take(3).map(|p| p.name.clone()).collect::<Vec<_>>().join(", ");
        f.push(finding(
            "plugins-skipped",
            format!("{} plugin(s) were skipped while loading: {names}", skipped.len()),
            "plugins",
            "likely",
            "medium",
            "REFramework skipped loading at least one plugin, so its features are missing.",
            evidence,
            vec![
                "Fix the failure reason shown for each skipped plugin (for 'Access is denied' check file permissions, antivirus quarantine or read-only folders).".to_string(),
                "Check that the plugin version requirement is satisfied by the installed REFramework version.".to_string(),
            ],
        ));
    }

    // ---- Log quality / missing evidence ----
    let info_filtered = result.warnings.iter().any(|w| {
        w.contains("info messages were probably filtered") || w.contains("[info] lines stop at")
    });
    if info_filtered {
        let evidence: Vec<String> = result
            .warnings
            .iter()
            .filter(|w| w.contains("info messages were probably filtered") || w.contains("[info] lines stop at"))
            .cloned()
            .collect();
        f.push(finding(
            "log-level-filters-info",
            "Log level hides info-level diagnostics",
            "log-quality",
            "info",
            "low",
            "Info-level messages are missing or stop early, so exception chains and VMContext details are incomplete.",
            evidence,
            vec!["Set the REFramework log level to info (or debug) and reproduce the problem.".to_string()],
        ));
        missing.push("Log recorded with info/debug logging enabled".to_string());
    }
    if result.warnings.iter().any(|w| w.contains("No [REFramework] log lines were found")) {
        f.push(finding(
            "not-a-reframework-log",
            "No REFramework log lines were found",
            "log-quality",
            "unknown",
            "medium",
            "This file does not look like a REFramework log, or it is empty.",
            Vec::new(),
            vec![
                "Check that REFramework is installed and that the correct re2_framework_log.txt was selected.".to_string(),
            ],
        ));
        has_major = true;
    }
    if result.crash_dump.is_none() && result.global_exceptions.is_empty() && result.invoke_errors == 0 && !has_major {
        // nothing crash-like; no missing dump needed
    }

    // ---- Error digest (only when nothing stronger was found) ----
    let has_major_for_digest = has_major
        || f.iter().any(|x| confidence_rank(&x.confidence) >= 2);
    if !has_major_for_digest {
        let actionable: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| !g.is_noise).collect();
        if !actionable.is_empty() {
            let mut evidence = vec![format!(
                "Error/warning digest: {} actionable group(s), {} line(s)",
                actionable.len(),
                actionable.iter().map(|g| g.count).sum::<usize>()
            )];
            for g in actionable.iter().take(3) {
                evidence.push(format!("{}x [{}] {}: {}", g.count, g.level, g.component, clip_detail(&g.signature, 100)));
            }
            let top = actionable[0];
            if tests_all_green {
                f.push(finding(
                    "error-digest-info",
                    format!("{} error/warning group(s) in a passing rftest run (top: {}: {})", actionable.len(), top.component, clip_detail(&top.signature, 60)),
                    "errors",
                    "info",
                    "low",
                    "The log contains error/warning groups, but every rftest suite passed; these are likely expected diagnostics from the test run.",
                    evidence,
                    vec!["No action needed unless a test starts failing; then compare these groups against a passing baseline.".to_string()],
                ));
            } else {
                f.push(finding(
                    "error-digest",
                    format!("{} actionable error/warning group(s) in the log (top: {}: {})", actionable.len(), top.component, clip_detail(&top.signature, 60)),
                    "errors",
                    "possible",
                    "medium",
                    "No crash or failing test was found, but the log contains repeated errors/warnings.",
                    evidence,
                    vec![
                        format!("Inspect the top group from component '{}' and the mod/plugin that logs it.", top.component),
                        "Compare this log with a working baseline run to see which groups are new.".to_string(),
                        "Enable debug logging if the message signature is not specific enough.".to_string(),
                    ],
                ));
            }
        }
    }

    (f, missing)
}

pub fn diagnose_single(result: &AnalysisResult) -> DiagnosisReport {
    let (findings, missing) = single_findings(result);
    let mode = if result.meta.total_lines == 0 && result.crash_dump.is_some() { "dump-only" } else { "single" };
    finalize(mode, &result.meta.source_name, findings, missing)
}

pub fn diagnose_compare(cmp: &ComparisonResult) -> DiagnosisReport {
    let (after_findings, mut missing) = single_findings(&cmp.after);
    let mut extra: Vec<Finding> = Vec::new();
    let bad: Vec<&TestCaseDelta> = cmp
        .test_changes
        .iter()
        .filter(|c| c.change == "regressed" || c.change == "new_failure")
        .collect();
    if !bad.is_empty() {
        let mut evidence = Vec::new();
        for c in bad.iter().take(5) {
            evidence.push(format!(
                "{}: {} [{} -> {}]",
                c.suite,
                c.name,
                c.before.clone().unwrap_or_else(|| "absent".to_string()),
                c.after.clone().unwrap_or_else(|| "absent".to_string())
            ));
        }
        extra.push(finding(
            "test-regression",
            format!(
                "{} test(s) regressed or newly fail: {}",
                bad.len(),
                bad.iter().take(3).map(|c| format!("{}: {}", c.suite, c.name)).collect::<Vec<_>>().join(", ")
            ),
            "tests",
            "confirmed",
            "high",
            "Tests that passed (or were absent) in the previous log now fail or stay pending in the newer log.",
            evidence,
            vec![
                "Open the failing test(s) and reproduce them in isolation.".to_string(),
                "Check what changed between the two runs: REFramework commit, config, plugins and new crash dumps.".to_string(),
                "If the test triggers a crash, collect the dump and Windows Application events from the newer run.".to_string(),
            ],
        ));
    }
    if !cmp.new_groups.is_empty() {
        let mut evidence = Vec::new();
        for g in cmp.new_groups.iter().take(4) {
            evidence.push(format!("{} dump(s): {}, {}, RIP {}", g.after, g.method, kind_label(&g.kind), format_hex(&g.rip)));
        }
        extra.push(finding(
            "new-fault-groups",
            format!("{} new fault group(s) appeared after the change", cmp.new_groups.len()),
            "crash",
            "confirmed",
            "high",
            "Fault groups that were absent in the previous log appear in the newer log.",
            evidence,
            vec![
                "Attribute the new fault group to what changed between the runs (enabled mod, config, commit).".to_string(),
                "Correlate its RIP/method with the failing tests and any new crash dump.".to_string(),
            ],
        ));
        if cmp.after.crash_dump.is_none() {
            missing.push("Crash dump from the newer run".to_string());
        }
    }
    let improved: Vec<&TestCaseDelta> = cmp
        .test_changes
        .iter()
        .filter(|c| c.change == "fixed" || c.change == "resolved")
        .collect();
    if !improved.is_empty() {
        extra.push(finding(
            "test-improvements",
            format!("{} test(s) fixed or resolved", improved.len()),
            "tests",
            "info",
            "low",
            "Some tests that previously failed or were pending now pass.",
            improved
                .iter()
                .take(4)
                .map(|c| format!("{}: {} ({} -> {})", c.suite, c.name, c.before.clone().unwrap_or_default(), c.after.clone().unwrap_or_default()))
                .collect(),
            Vec::new(),
        ));
    }
    let mut findings = extra;
    findings.extend(after_findings);
    let label = format!("{} -> {}", cmp.before.meta.source_name, cmp.after.meta.source_name);
    finalize("compare", &label, findings, missing)
}

// ---------------- Rendering ----------------

pub fn render_diagnosis_text(report: &DiagnosisReport) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("re-log-triage diagnosis".to_string());
    lines.push(String::new());
    lines.push(format!("Mode: {}", report.mode));
    lines.push(format!("Scope: {}", report.source));
    lines.push(format!("Verdict: {}", report.verdict));
    lines.push(format!("Confidence: {}", report.confidence));
    lines.push(format!("Status: {}", if report.healthy { "no problem detected" } else { "action needed" }));
    if !report.healthy && !report.findings.is_empty() {
        lines.push(String::new());
        lines.push(format!("Findings ({}) in priority order:", report.findings.len()));
        for (i, f) in report.findings.iter().enumerate() {
            lines.push(format!("  {}. [{}/{}] {}: {}", i + 1, f.confidence, f.severity, f.category, f.title));
            lines.push(format!("     {}", f.summary));
            if !f.evidence.is_empty() {
                lines.push("     Evidence:".to_string());
                for e in &f.evidence {
                    lines.push(format!("       - {e}"));
                }
            }
            if !f.actions.is_empty() {
                lines.push("     What to do:".to_string());
                for a in &f.actions {
                    lines.push(format!("       - {a}"));
                }
            }
        }
    }
    if !report.missing_evidence.is_empty() {
        lines.push(String::new());
        lines.push("Missing evidence that would confirm or rule out the findings:".to_string());
        for m in &report.missing_evidence {
            lines.push(format!("  - {m}"));
        }
    }
    if !report.next_steps.is_empty() {
        lines.push(String::new());
        lines.push("Next steps:".to_string());
        for (i, step) in report.next_steps.iter().enumerate() {
            lines.push(format!("  {}. {step}", i + 1));
        }
    }
    format!("{}\n", lines.join("\n").replace('`', "'"))
}

fn esc(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn render_diagnosis_html(report: &DiagnosisReport) -> String {
    let (badge_class, badge_text) = match report.confidence.as_str() {
        "confirmed" => ("confirmed", "CONFIRMED"),
        "likely" => ("likely", "LIKELY"),
        "possible" => ("possible", "POSSIBLE"),
        _ if report.healthy => ("ok", "NO PROBLEM"),
        _ => ("unknown", "UNKNOWN"),
    };
    let mut cards = String::new();
    for f in &report.findings {
        if report.healthy && f.id == "healthy" {
            continue;
        }
        let conf = match f.confidence.as_str() {
            "confirmed" => "confirmed",
            "likely" => "likely",
            "possible" => "possible",
            "info" => "info",
            _ => "unknown",
        };
        cards.push_str(&format!(
            "<article class=\"card\"><div class=\"row\"><span class=\"badge {conf}\">{}</span><span class=\"sev\">severity: {}</span><span class=\"cat\">{}</span></div><h3>{}</h3><p>{}</p>",
            esc(&f.confidence),
            esc(&f.severity),
            esc(&f.category),
            esc(&f.title),
            esc(&f.summary)
        ));
        if !f.evidence.is_empty() {
            cards.push_str("<h4>Evidence</h4><ul>");
            for e in &f.evidence {
                cards.push_str(&format!("<li>{}</li>", esc(e)));
            }
            cards.push_str("</ul>");
        }
        if !f.actions.is_empty() {
            cards.push_str("<h4>What to do</h4><ol>");
            for a in &f.actions {
                cards.push_str(&format!("<li>{}</li>", esc(a)));
            }
            cards.push_str("</ol>");
        }
        cards.push_str("</article>");
    }
    if report.healthy {
        cards.push_str(&format!(
            "<article class=\"card\"><h3>No problem detected</h3><p>{}</p></article>",
            esc(&report.findings.first().map(|f| f.summary.clone()).unwrap_or_default())
        ));
    }
    let mut missing = String::new();
    if !report.missing_evidence.is_empty() {
        missing.push_str("<section class=\"panel\"><h2>Missing evidence</h2><ul>");
        for m in &report.missing_evidence {
            missing.push_str(&format!("<li>{}</li>", esc(m)));
        }
        missing.push_str("</ul></section>");
    }
    let mut steps = String::new();
    if !report.next_steps.is_empty() {
        steps.push_str("<section class=\"panel\"><h2>Next steps</h2><ol>");
        for s in &report.next_steps {
            steps.push_str(&format!("<li>{}</li>", esc(s)));
        }
        steps.push_str("</ol></section>");
    }
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>re-log-triage diagnosis</title><style>\
body{{margin:0;font:15px/1.5 -apple-system,\"Segoe UI\",Roboto,Arial,sans-serif;background:#f4f6f9;color:#1b2430}}\
main{{max-width:920px;margin:0 auto;padding:24px}}\
.verdict{{background:#fff;border:1px solid #d9dee7;border-left:6px solid #1f5fbf;border-radius:10px;padding:18px 20px;margin-bottom:16px}}\
.verdict h1{{margin:0 0 6px;font-size:20px}}\
.verdict p{{margin:2px 0;color:#4a5565}}\
.badge{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:.03em}}\
.badge.confirmed{{background:#fde7e7;color:#a41f1f}}.badge.likely{{background:#ffefd6;color:#8a4b00}}\
.badge.possible{{background:#e8f0fe;color:#1f4f9c}}.badge.info{{background:#eef1f5;color:#4a5565}}.badge.unknown{{background:#f0e8f7;color:#5b2a86}}\
.badge.ok{{background:#e3f5e8;color:#1f6b3a}}\
.card{{background:#fff;border:1px solid #d9dee7;border-radius:10px;padding:16px 18px;margin:12px 0}}\
.card h3{{margin:8px 0 4px;font-size:17px}}.card h4{{margin:12px 0 4px;font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:#5b6675}}\
.card ul,.card ol,.panel ul,.panel ol{{margin:4px 0 4px 20px;padding:0}}.card li,.panel li{{margin:3px 0}}\
.row{{display:flex;gap:10px;align-items:center;flex-wrap:wrap}}.sev,.cat{{font-size:12px;color:#5b6675}}\
.panel{{background:#fff;border:1px solid #d9dee7;border-radius:10px;padding:14px 18px;margin:12px 0}}.panel h2{{font-size:16px;margin:0 0 6px}}\
footer{{color:#6b7787;font-size:12px;text-align:center;margin:18px 0}}</style></head><body><main>\
<div class=\"verdict\"><span class=\"badge {badge_class}\">{badge_text}</span><h1>{}</h1><p>Mode: {} &middot; Scope: {}</p><p>Confidence: {}</p></div>\
{}{}{}\
<footer>re-log-triage-rs diagnosis &middot; offline, evidence-based, no data leaves this machine</footer>\
</main></body></html>\n",
        esc(&report.verdict),
        esc(&report.mode),
        esc(&report.source),
        esc(&report.confidence),
        cards,
        missing,
        steps
    )
}
