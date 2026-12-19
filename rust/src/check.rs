//! Pass/fail gate for CI use (port of check.py).
use crate::models::{test_totals, AnalysisResult, ComparisonResult};
use serde::{Deserialize, Serialize};

pub const SINGLE_CHECKS: [&str; 6] = [
    "test-failed", "test-pending", "suite-mismatch", "dump-mismatch", "plugin-fault", "any-dump",
];
pub const COMPARE_CHECKS: [&str; 8] = [
    "regression", "new-fault-groups", "test-failed", "test-pending", "suite-mismatch",
    "dump-mismatch", "plugin-fault", "any-dump",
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
