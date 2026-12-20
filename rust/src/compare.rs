//! Before/after comparison of two log analyses (port of compare.py).
use crate::models::*;
use serde_json::Value;
use std::collections::HashMap;

pub fn classify_change(before: Option<&str>, after: Option<&str>) -> Option<&'static str> {
    if before == after {
        return None;
    }
    let before = match before {
        None => {
            return Some(if matches!(after, Some("FAIL") | Some("PENDING")) {
                "new_failure"
            } else {
                "added"
            })
        }
        Some(b) => b,
    };
    let Some(after) = after else {
        return Some("removed");
    };
    let change = match after {
        "PASS" => match before {
            "FAIL" => "fixed",
            "PENDING" => "resolved",
            _ => "changed",
        },
        "FAIL" => match before {
            "FAIL" | "PENDING" => "still_failing",
            "PASS" => "regressed",
            _ => "new_failure",
        },
        "PENDING" => match before {
            "FAIL" => "still_failing",
            "PASS" => "regressed",
            _ => "new_failure",
        },
        "SKIP" => {
            if matches!(before, "FAIL" | "PENDING") {
                "skipped"
            } else {
                "changed"
            }
        }
        _ => "changed",
    };
    Some(change)
}

fn pct(before: f64, after: f64) -> Option<f64> {
    if before == 0.0 {
        return None;
    }
    Some(((after - before) / before * 100.0 * 10.0).round() / 10.0)
}

pub fn metric_row(key: &str, label: &str, before: Option<f64>, after: Option<f64>, unit: &str) -> MetricRow {
    let delta = match (before, after) {
        (Some(b), Some(a)) => Some(((a - b) * 1000.0).round() / 1000.0),
        _ => None,
    };
    let delta_pct = match (before, after) {
        (Some(b), Some(a)) => pct(b, a),
        _ => None,
    };
    MetricRow {
        key: key.to_string(),
        label: label.to_string(),
        before,
        after,
        delta,
        delta_pct,
        unit: unit.to_string(),
    }
}

fn numeric(value: &Value) -> Option<f64> {
    match value {
        Value::Bool(_) => None,
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        _ => None,
    }
}

fn sidecar_numbers(result: &AnalysisResult) -> Vec<(String, f64)> {
    let mut rows: Vec<(String, String, f64)> = Vec::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for metrics in &result.sidecar {
        for (key, value) in metrics.values.iter() {
            let Some(number) = numeric(value) else {
                continue;
            };
            rows.push((metrics.source.clone(), key.clone(), number));
            *counts.entry(key.clone()).or_insert(0) += 1;
        }
    }
    let mut numbers: Vec<(String, f64)> = Vec::new();
    for (source, key, number) in rows {
        let out_key = if counts.get(&key).copied().unwrap_or(0) > 1 {
            format!("{source}: {key}")
        } else {
            key
        };
        if let Some(existing) = numbers.iter_mut().find(|(k, _)| *k == out_key) {
            existing.1 = number;
        } else {
            numbers.push((out_key, number));
        }
    }
    numbers
}

pub fn compare_analyses(before: &AnalysisResult, after: &AnalysisResult) -> ComparisonResult {
    let bi = before.kind_counts.get("invoke").copied().unwrap_or(0);
    let ai = after.kind_counts.get("invoke").copied().unwrap_or(0);
    let bg = before.kind_counts.get("global_crash").copied().unwrap_or(0);
    let ag = after.kind_counts.get("global_crash").copied().unwrap_or(0);
    let mut metrics = vec![
        metric_row("total_lines", "Total lines", Some(before.meta.total_lines as f64), Some(after.meta.total_lines as f64), ""),
        metric_row("non_empty_lines", "Non-empty lines", Some(before.meta.non_empty_lines as f64), Some(after.meta.non_empty_lines as f64), ""),
        metric_row("call_stack_total", "Call stack dumps", Some(before.call_stack_total as f64), Some(after.call_stack_total as f64), ""),
        metric_row("invoke_dumps", "Invoke dump blocks", Some(bi as f64), Some(ai as f64), ""),
        metric_row("global_crashes", "Global crash blocks", Some(bg as f64), Some(ag as f64), ""),
        metric_row("invoke_errors", "Invoke errors", Some(before.invoke_errors as f64), Some(after.invoke_errors as f64), ""),
        metric_row("suppressed_total", "Suppressed repeat lines", Some(before.suppressed_total as f64), Some(after.suppressed_total as f64), ""),
        metric_row("unique_groups", "Unique fault groups", Some(before.fault_groups.len() as f64), Some(after.fault_groups.len() as f64), ""),
        metric_row("managed_exceptions", "Managed exceptions", Some(before.managed_exceptions as f64), Some(after.managed_exceptions as f64), ""),
        metric_row("duration_seconds", "Session duration", before.meta.duration_seconds, after.meta.duration_seconds, "s"),
    ];
    // An old log dumps every repeated fault (dumps + 0 suppressed); a PR #1921 log dumps the first one and suppresses
    // the rest (1 dump + N-1 suppressed). Both have the same number of fault occurrences; add the normalized view
    // only when suppression is in play so older comparisons keep their exact metric list.
    if before.suppressed_total > 0 || after.suppressed_total > 0 {
        let bo = (before.call_stack_total + before.suppressed_total) as f64;
        let ao = (after.call_stack_total + after.suppressed_total) as f64;
        metrics.push(metric_row("fault_occurrences", "Fault occurrences (dumps + suppressed)", Some(bo), Some(ao), ""));
    }
    // #1902 follow-up counters: only shown when one of the two logs has them, so all other comparisons keep
    // their exact metric list.
    for (key, label, b, a) in [
        ("job_restores", "Job func restores (Restored descriptor)", before.job_restores, after.job_restores),
        ("job_restore_skips", "Job func restores skipped (noop_job)", before.job_restore_skips, after.job_restore_skips),
        ("nt_protect_failures", "NtProtectVirtualMemory failures", before.nt_protect_failures, after.nt_protect_failures),
    ] {
        if b > 0 || a > 0 {
            metrics.push(metric_row(key, label, Some(b as f64), Some(a as f64), ""));
        }
    }
    // Wine/Proton +seh trace counters: only listed when at least one side has a trace attached.
    if before.wine_trace.is_some() || after.wine_trace.is_some() {
        let bw = before.wine_trace.as_ref();
        let aw = after.wine_trace.as_ref();
        for (key, label, b, a) in [
            (
                "wine_dispatches",
                "Wine +seh dispatch_exception events",
                bw.map(|w| w.total_dispatches).unwrap_or(0),
                aw.map(|w| w.total_dispatches).unwrap_or(0),
            ),
            (
                "wine_flood_dispatches",
                "Wine +seh repeated (flood) dispatches",
                bw.map(|w| w.flood_total).unwrap_or(0),
                aw.map(|w| w.flood_total).unwrap_or(0),
            ),
            (
                "wine_unwound",
                "Wine +seh unwound exceptions",
                bw.map(|w| w.unwound_total).unwrap_or(0),
                aw.map(|w| w.unwound_total).unwrap_or(0),
            ),
        ] {
            metrics.push(metric_row(key, label, Some(b as f64), Some(a as f64), ""));
        }
    }

    // Fault group deltas.
    let mut bmap: Vec<((String, String, String), i64)> = Vec::new();
    for g in &before.fault_groups {
        let key = (g.kind.clone(), g.rip.clone(), g.method.clone());
        if let Some(e) = bmap.iter_mut().find(|(k, _)| *k == key) {
            e.1 = g.count as i64;
        } else {
            bmap.push((key, g.count as i64));
        }
    }
    let mut amap: Vec<((String, String, String), i64)> = Vec::new();
    for g in &after.fault_groups {
        let key = (g.kind.clone(), g.rip.clone(), g.method.clone());
        if let Some(e) = amap.iter_mut().find(|(k, _)| *k == key) {
            e.1 = g.count as i64;
        } else {
            amap.push((key, g.count as i64));
        }
    }
    let mut keys: Vec<(String, String, String)> = Vec::new();
    for (k, _) in &bmap {
        if !keys.contains(k) {
            keys.push(k.clone());
        }
    }
    for (k, _) in &amap {
        if !keys.contains(k) {
            keys.push(k.clone());
        }
    }
    let get = |map: &Vec<((String, String, String), i64)>, key: &(String, String, String)| -> i64 {
        map.iter().find(|(k, _)| k == key).map(|(_, v)| *v).unwrap_or(0)
    };
    keys.sort_by(|a, b| {
        let sa = get(&bmap, a) + get(&amap, a);
        let sb = get(&bmap, b) + get(&amap, b);
        (-sa, a.1.clone(), a.2.clone()).cmp(&(-sb, b.1.clone(), b.2.clone()))
    });
    let groups: Vec<GroupDelta> = keys
        .iter()
        .map(|k| {
            let b = get(&bmap, k);
            let a = get(&amap, k);
            GroupDelta {
                kind: k.0.clone(),
                rip: k.1.clone(),
                method: k.2.clone(),
                before: b,
                after: a,
                delta: a - b,
            }
        })
        .collect();
    let new_groups: Vec<GroupDelta> = groups.iter().filter(|g| g.before == 0 && g.after > 0).cloned().collect();
    let removed_groups: Vec<GroupDelta> = groups.iter().filter(|g| g.before > 0 && g.after == 0).cloned().collect();

    // Test changes.
    let mut test_changes: Vec<TestCaseDelta> = Vec::new();
    if !before.test_suites.is_empty() || !after.test_suites.is_empty() {
        let (bp, bf, bs, bpen, _) = test_totals(&before.test_suites);
        let (ap, af, ass, apen, _) = test_totals(&after.test_suites);
        metrics.extend([
            metric_row("tests_passed", "Tests passed", Some(bp as f64), Some(ap as f64), ""),
            metric_row("tests_failed", "Tests failed", Some(bf as f64), Some(af as f64), ""),
            metric_row("tests_pending", "Tests pending unresolved", Some(bpen as f64), Some(apen as f64), ""),
            metric_row("tests_skipped", "Tests skipped", Some(bs as f64), Some(ass as f64), ""),
        ]);
        let mut bkeys: Vec<(String, String)> = Vec::new();
        let mut bmap_cases: HashMap<(String, String), &TestCase> = HashMap::new();
        for suite in &before.test_suites {
            for case in &suite.tests {
                bmap_cases.insert((case.suite.clone(), case.name.clone()), case);
                bkeys.push((case.suite.clone(), case.name.clone()));
            }
        }
        let mut amap_cases: HashMap<(String, String), &TestCase> = HashMap::new();
        let mut akeys: Vec<(String, String)> = Vec::new();
        for suite in &after.test_suites {
            for case in &suite.tests {
                amap_cases.insert((case.suite.clone(), case.name.clone()), case);
                akeys.push((case.suite.clone(), case.name.clone()));
            }
        }
        let mut keys = bkeys.clone();
        for k in &akeys {
            if !keys.contains(k) {
                keys.push(k.clone());
            }
        }
        for key in keys {
            let bcase = bmap_cases.get(&key).copied();
            let acase = amap_cases.get(&key).copied();
            let bstatus = bcase.map(|c| c.status.as_str());
            let astatus = acase.map(|c| c.status.as_str());
            if let Some(change) = classify_change(bstatus, astatus) {
                test_changes.push(TestCaseDelta {
                    suite: key.0.clone(),
                    name: key.1.clone(),
                    before: bstatus.map(|s| s.to_string()),
                    after: astatus.map(|s| s.to_string()),
                    change: change.to_string(),
                    before_detail: bcase.map(|c| c.detail.clone()).unwrap_or_default(),
                    after_detail: acase.map(|c| c.detail.clone()).unwrap_or_default(),
                });
            }
        }
    }

    // Sidecar deltas.
    let before_numbers = sidecar_numbers(before);
    let after_numbers = sidecar_numbers(after);
    let mut keys: Vec<String> = before_numbers.iter().map(|(k, _)| k.clone()).collect();
    for (k, _) in &after_numbers {
        if !keys.contains(k) {
            keys.push(k.clone());
        }
    }
    let mut sidecar_deltas: Vec<MetricRow> = Vec::new();
    for key in keys {
        let b = before_numbers.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        let a = after_numbers.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        sidecar_deltas.push(metric_row(&format!("sidecar:{key}"), &key, b, a, ""));
    }

    ComparisonResult {
        before: before.clone(),
        after: after.clone(),
        metrics,
        groups,
        new_groups,
        removed_groups,
        test_changes,
        sidecar_deltas,
        config_changes: Vec::new(),
    }
}

/// Parse a REFramework `re2_fw_config.txt` (line based `Key=Value`, `#`/`;` comments).
pub fn parse_fw_config_text(text: &str) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some((key, value)) = trimmed.split_once('=') {
            let key = key.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), value.trim().to_string());
            }
        }
    }
    map
}

/// Keys whose presence or value differ between two configs, sorted by key.
pub fn diff_fw_configs(before_text: &str, after_text: &str) -> Vec<ConfigChange> {
    let before = parse_fw_config_text(before_text);
    let after = parse_fw_config_text(after_text);
    let mut keys: std::collections::BTreeSet<String> = before.keys().cloned().collect();
    keys.extend(after.keys().cloned());
    let mut changes = Vec::new();
    for key in keys {
        let b = before.get(&key).cloned();
        let a = after.get(&key).cloned();
        if b != a {
            changes.push(ConfigChange { key, before: b, after: a });
        }
    }
    changes
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn parses_and_diffs_fw_config() {
        let before = "# comment\nCamera_Enabled=false\nVerboseLogging=false\nOnlyBefore=1\n";
        let after = "Camera_Enabled=true\nVerboseLogging=false\nOnlyAfter=x=y\n";
        let changes = diff_fw_configs(before, after);
        assert_eq!(changes.len(), 3);
        assert_eq!(changes[0].key, "Camera_Enabled");
        assert_eq!(changes[0].before.as_deref(), Some("false"));
        assert_eq!(changes[0].after.as_deref(), Some("true"));
        assert_eq!(changes[1].key, "OnlyAfter");
        assert_eq!(changes[1].before, None);
        assert_eq!(changes[1].after.as_deref(), Some("x=y"));
        assert_eq!(changes[2].key, "OnlyBefore");
        assert!(diff_fw_configs(before, before).is_empty());
    }
}
