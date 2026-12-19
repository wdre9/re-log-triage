//! Pass/fail gate for CI use (port of check.py).
use crate::models::{test_totals, AnalysisResult, ComparisonResult};
use serde::{Deserialize, Serialize};

pub const SINGLE_CHECKS: [&str; 8] = [
    "test-failed", "test-pending", "suite-mismatch", "dump-mismatch", "plugin-fault", "any-dump",
    "test-infra", "run-incomplete",
];
pub const COMPARE_CHECKS: [&str; 13] = [
    "regression", "new-fault-groups", "test-weakened", "skip-growth", "test-count-drop",
    "test-failed", "test-pending", "suite-mismatch", "dump-mismatch", "plugin-fault", "any-dump",
    "test-infra", "run-incomplete",
];
pub const DEFAULT_SINGLE: [&str; 4] = ["test-failed", "test-pending", "suite-mismatch", "dump-mismatch"];
pub const DEFAULT_COMPARE: [&str; 2] = ["regression", "dump-mismatch"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckCondition {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub label: String,
    pub mode: String,
    pub passed: bool,
    pub failed_count: usize,
    pub conditions: Vec<CheckCondition>,
}

fn examples(items: &[String], limit: usize) -> String {
    let shown = items.iter().take(limit).cloned().collect::<Vec<_>>().join("; ");
    if items.len() > limit {
        format!("{shown}; (+{} more)", items.len() - limit)
    } else {
        shown
    }
}

fn failing_cases(result: &AnalysisResult, status: &str) -> Vec<String> {
    let mut out = Vec::new();
    for suite in &result.test_suites {
        for case in &suite.tests {
            if case.status != status {
                continue;
            }
            let detail = if case.detail.is_empty() {
                String::new()
            } else {
                format!(" -- {}", case.detail)
            };
            out.push(format!("{}: {}{detail}", suite.suite, case.name));
        }
    }
    out
}

fn single_condition(name: &str, result: &AnalysisResult) -> Result<CheckCondition, String> {
    let cond = |passed: bool, detail: String| CheckCondition {
        name: name.to_string(),
        passed,
        detail,
    };
    match name {
        "test-failed" => {
            let cases = failing_cases(result, "FAIL");
            if cases.is_empty() {
                Ok(cond(true, "0 failed tests".to_string()))
            } else {
                Ok(cond(false, format!("{} failed test(s): {}", cases.len(), examples(&cases, 3))))
            }
        }
        "test-pending" => {
            let cases = failing_cases(result, "PENDING");
            if cases.is_empty() {
                Ok(cond(true, "0 unresolved pending tests".to_string()))
            } else {
                Ok(cond(false, format!("{} unresolved pending test(s): {}", cases.len(), examples(&cases, 3))))
            }
        }
        "suite-mismatch" => {
            if result.test_suites.is_empty() {
                return Ok(cond(true, "no test suites".to_string()));
            }
            let mismatched: Vec<String> = result
                .test_suites
                .iter()
                .filter(|s| s.counts_match_done == Some(false))
                .map(|s| s.suite.clone())
                .collect();
            if !mismatched.is_empty() {
                Ok(cond(false, format!("suite DONE counts disagree with parsed results: {}", mismatched.join(", "))))
            } else {
                Ok(cond(true, format!("{} suite(s) match their last DONE snapshot", result.test_suites.len())))
            }
        }
        "dump-mismatch" => {
            match &result.crash_dump {
                None => Ok(cond(true, "no crash dump attached".to_string())),
                Some(dump) if dump.log_match == "mismatch" => Ok(cond(
                    false,
                    format!("crash dump does not match the log: {}", dump.log_note),
                )),
                Some(dump) => Ok(cond(true, format!("crash dump cross-check: {}", dump.log_match))),
            }
        }
        "plugin-fault" => {
            if let Some(dump) = &result.crash_dump {
                if dump.faulting_category == "plugin" && !dump.faulting_module.is_empty() {
                    return Ok(cond(
                        false,
                        format!("crash inside REFramework plugin {} (+{})", dump.faulting_module, dump.faulting_module_offset),
                    ));
                }
            }
            Ok(cond(true, "no crash dump fault inside an REFramework plugin".to_string()))
        }
        "any-dump" => {
            if result.call_stack_total > 0 {
                Ok(cond(false, format!("{} Call stack dump(s) in the log", result.call_stack_total)))
            } else {
                Ok(cond(true, "no Call stack dumps in the log".to_string()))
            }
        }
        "test-infra" => {
            let helper: Vec<&crate::models::TestAnomaly> = result
                .test_anomalies
                .iter()
                .filter(|a| a.kind == "helper-missing")
                .collect();
            let mismatch: Vec<&crate::models::TestAnomaly> = result
                .test_anomalies
                .iter()
                .filter(|a| a.kind == "summary-mismatch")
                .collect();
            if helper.is_empty() && mismatch.is_empty() {
                Ok(cond(
                    true,
                    "no missing/stale tests/plugin helper (rftest_plugin.dll) and summary.json agrees with the parsed results".to_string(),
                ))
            } else {
                let mut parts: Vec<String> = Vec::new();
                if !helper.is_empty() {
                    let total: usize = helper.iter().map(|a| a.count).sum();
                    let items: Vec<String> = helper.iter().map(|a| format!("{} x{}", a.suite, a.count)).collect();
                    parts.push(format!(
                        "{total} failing test(s) look like a missing/stale tests/plugin helper (rftest_* not registered; rebuild tests/plugin and rerun with the plugin suite): {}",
                        examples(&items, 3)
                    ));
                }
                if !mismatch.is_empty() {
                    let items: Vec<String> = mismatch.iter().map(|a| a.detail.clone()).collect();
                    parts.push(format!(
                        "runner summary.json disagrees with the parsed results: {}",
                        examples(&items, 2)
                    ));
                }
                Ok(cond(false, parts.join(" | ")))
            }
        }
        "run-incomplete" => {
            let incomplete: Vec<&crate::models::TestAnomaly> = result
                .test_anomalies
                .iter()
                .filter(|a| a.kind == "run-incomplete" || a.kind == "run-crashed")
                .collect();
            if incomplete.is_empty() {
                Ok(cond(true, "the run finished cleanly (no cut-off tests, no crash in summary.json)".to_string()))
            } else {
                let cut_off: usize = incomplete.iter().filter(|a| a.kind == "run-incomplete").map(|a| a.count).sum();
                let crashed = incomplete.iter().any(|a| a.kind == "run-crashed");
                let items: Vec<String> = incomplete
                    .iter()
                    .map(|a| {
                        if a.kind == "run-crashed" {
                            "runner summary reports a crash".to_string()
                        } else {
                            format!("{} x{}", a.suite, a.count)
                        }
                    })
                    .collect();
                let mut parts = Vec::new();
                if cut_off > 0 {
                    parts.push(format!("{cut_off} test(s) cut off before TerminateScene"));
                }
                if crashed {
                    parts.push("runner summary reports a crash".to_string());
                }
                Ok(cond(
                    false,
                    format!("run did not finish cleanly ({}): {}", parts.join("; "), examples(&items, 3)),
                ))
            }
        }
        other => Err(format!("unknown check: {other}")),
    }
}

fn build_result(label: String, mode: &str, conditions: Vec<CheckCondition>) -> CheckResult {
    let failed_count = conditions.iter().filter(|c| !c.passed).count();
    CheckResult {
        label,
        mode: mode.to_string(),
        passed: failed_count == 0,
        failed_count,
        conditions,
    }
}

pub fn evaluate_single(result: &AnalysisResult, checks: &[String]) -> Result<CheckResult, String> {
    let conditions = checks
        .iter()
        .map(|name| single_condition(name, result))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(build_result(result.meta.source_name.clone(), "single", conditions))
}

fn compare_condition(name: &str, cmp: &ComparisonResult) -> Result<CheckCondition, String> {
    let cond = |passed: bool, detail: String| CheckCondition {
        name: name.to_string(),
        passed,
        detail,
    };
    match name {
        "regression" => {
            let bad: Vec<&crate::models::TestCaseDelta> = cmp
                .test_changes
                .iter()
                .filter(|c| c.change == "regressed" || c.change == "new_failure")
                .collect();
            if !bad.is_empty() {
                let items: Vec<String> = bad
                    .iter()
                    .map(|c| {
                        format!(
                            "{}: {} [{} -> {}]",
                            c.suite,
                            c.name,
                            c.before.clone().unwrap_or_else(|| "absent".to_string()),
                            c.after.clone().unwrap_or_else(|| "absent".to_string())
                        )
                    })
                    .collect();
                Ok(cond(false, format!("{} regressed/new failing test(s): {}", bad.len(), examples(&items, 3))))
            } else {
                let fixed = cmp
                    .test_changes
                    .iter()
                    .filter(|c| c.change == "fixed" || c.change == "resolved")
                    .count();
                Ok(cond(true, format!("0 regressed or new failing tests (fixed/resolved: {fixed})")))
            }
        }
        "new-fault-groups" => {
            if !cmp.new_groups.is_empty() {
                let items: Vec<String> = cmp
                    .new_groups
                    .iter()
                    .map(|g| format!("{} {} {} x{}", g.kind, g.rip, g.method, g.after).trim().to_string())
                    .collect();
                Ok(cond(false, format!("{} new fault group(s): {}", cmp.new_groups.len(), examples(&items, 3))))
            } else {
                Ok(cond(true, "no new fault groups".to_string()))
            }
        }
        "test-weakened" => {
            // tests/TESTING.md: a red test must be fixed in the code; turning a test into a SKIP deletes coverage.
            let bad: Vec<&crate::models::TestCaseDelta> = cmp
                .test_changes
                .iter()
                .filter(|c| {
                    c.after.as_deref() == Some("SKIP")
                        && matches!(c.before.as_deref(), Some("PASS") | Some("FAIL") | Some("PENDING"))
                })
                .collect();
            if bad.is_empty() {
                Ok(cond(true, "no test was turned into a SKIP".to_string()))
            } else {
                let items: Vec<String> = bad
                    .iter()
                    .map(|c| {
                        format!(
                            "{}: {} [{} -> SKIP]",
                            c.suite,
                            c.name,
                            c.before.clone().unwrap_or_else(|| "absent".to_string())
                        )
                    })
                    .collect();
                Ok(cond(
                    false,
                    format!("{} test(s) were turned into a SKIP (weakened): {}", bad.len(), examples(&items, 3)),
                ))
            }
        }
        "skip-growth" => {
            let before_skipped: usize = cmp.before.test_suites.iter().map(|s| s.skipped).sum();
            let after_skipped: usize = cmp.after.test_suites.iter().map(|s| s.skipped).sum();
            if after_skipped > before_skipped {
                let mut items: Vec<String> = Vec::new();
                for suite in &cmp.after.test_suites {
                    for case in &suite.tests {
                        if case.status != "SKIP" {
                            continue;
                        }
                        let was_skip = cmp
                            .before
                            .test_suites
                            .iter()
                            .flat_map(|s| s.tests.iter())
                            .any(|b| b.suite == case.suite && b.name == case.name && b.status == "SKIP");
                        if !was_skip {
                            items.push(format!("{}: {} -- {}", case.suite, case.name, case.detail));
                        }
                    }
                }
                Ok(cond(
                    false,
                    format!(
                        "skipped tests grew from {before_skipped} to {after_skipped}: {}",
                        examples(&items, 3)
                    ),
                ))
            } else {
                Ok(cond(true, format!("skipped tests: {before_skipped} -> {after_skipped}")))
            }
        }
        "test-count-drop" => {
            let count = |r: &AnalysisResult| -> usize { r.test_suites.iter().map(|s| s.tests.len()).sum() };
            let before_count = count(&cmp.before);
            let after_count = count(&cmp.after);
            if before_count > after_count {
                let removed: Vec<String> = cmp
                    .test_changes
                    .iter()
                    .filter(|c| c.after.is_none())
                    .map(|c| format!("{}: {}", c.suite, c.name))
                    .collect();
                Ok(cond(
                    false,
                    format!(
                        "test count dropped from {before_count} to {after_count} ({} removed): {}",
                        removed.len(),
                        examples(&removed, 3)
                    ),
                ))
            } else {
                Ok(cond(true, format!("test count: {before_count} -> {after_count}")))
            }
        }
        other => single_condition(other, &cmp.after),
    }
}

pub fn evaluate_compare(cmp: &ComparisonResult, checks: &[String]) -> Result<CheckResult, String> {
    let conditions = checks
        .iter()
        .map(|name| compare_condition(name, cmp))
        .collect::<Result<Vec<_>, _>>()?;
    let label = format!(
        "{} -> {}",
        cmp.before.meta.source_name, cmp.after.meta.source_name
    );
    Ok(build_result(label, "compare", conditions))
}

pub fn parse_checks(text: &str, mode: &str) -> Result<Vec<String>, String> {
    let allowed: &[&str] = if mode == "single" { &SINGLE_CHECKS } else { &COMPARE_CHECKS };
    let names: Vec<String> = text
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if names.is_empty() {
        return Err("no check names given".to_string());
    }
    let unknown: Vec<String> = names
        .iter()
        .filter(|n| !allowed.contains(&n.as_str()))
        .cloned()
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "unknown check(s) for {mode} mode: {}; allowed: {}",
            unknown.join(", "),
            allowed.join(", ")
        ));
    }
    Ok(names)
}

pub fn render_check_text(result: &CheckResult) -> String {
    let zh = crate::i18n::global().is_zh();
    let mut lines = if zh {
        vec![format!("检查：{}（{}）", result.label, result.mode)]
    } else {
        vec![format!("Check: {} ({})", result.label, result.mode)]
    };
    for c in &result.conditions {
        let status = if c.passed { "PASS" } else { "FAIL" };
        lines.push(format!("  {status} {}: {}", c.name, c.detail));
    }
    let total = result.conditions.len();
    if result.passed {
        if zh {
            lines.push(format!("结果：PASS（{total} 项检查通过）"));
        } else {
            lines.push(format!("RESULT: PASS ({total} condition(s) passed)"));
        }
    } else if zh {
        lines.push(format!("结果：FAIL（{} / {total} 项检查失败）", result.failed_count));
    } else {
        lines.push(format!(
            "RESULT: FAIL ({} of {total} condition(s) failed)",
            result.failed_count
        ));
    }
    format!("{}\n", lines.join("\n").replace('`', "'"))
}

pub fn totals_line(result: &AnalysisResult) -> String {
    let _ = test_totals(&result.test_suites);
    String::new()
}
