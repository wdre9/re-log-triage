//! Tests for the P0/P1 upgrades: PR #1921 suppressed-line format, rftest results JSON and test-run
//! anomalies, the new check rules, the matrix evidence card and diagnose evidence basis/claim class.
use re_log_triage_rs::models::*;
use re_log_triage_rs::{check, compare, diagnose, parser};

const RIP: &str = "2028ad40000";

fn ld(ts: &str, level: &str, msg: &str) -> String {
    format!("[{ts}] [REFramework] [{level}] {msg}")
}

fn dump_block(sec: &str) -> String {
    [
        ld(&format!("2026-12-19 20:04:{sec}.000"), "info", "VMContext: Caught exception code c0000005"),
        ld(&format!("2026-12-19 20:04:{sec}.001"), "error", &format!("RIP: {RIP}")),
        ld(&format!("2026-12-19 20:04:{sec}.001"), "error", "RCX: 0"),
        ld(&format!("2026-12-19 20:04:{sec}.001"), "error", "SS: 2b"),
        ld(&format!("2026-12-19 20:04:{sec}.001"), "error", "Call stack:"),
        ld(&format!("2026-12-19 20:04:{sec}.002"), "error", " \n app.Character::get_IsDrawedWeapon [TDB: app.Character.get_IsDrawedWeapon]\n  C:\\Games\\RE4\\DD2.exe + 0x4444\n"),
        ld(&format!("2026-12-19 20:04:{sec}.010"), "error", "Exception thrown in REMethodDefinition::invoke for app.Character.get_IsDrawedWeapon"),
        ld(&format!("2026-12-19 20:04:{sec}.010"), "error", "1"),
        String::new(),
    ]
    .join("\n")
}

fn suppressed_new(sec: &str, caller: &str, repeat: usize) -> String {
    [
        ld(&format!("2026-12-19 20:04:{sec}.000"), "info", "VMContext: Caught exception code c0000005"),
        ld(
            &format!("2026-12-19 20:04:{sec}.000"),
            "error",
            &format!("VMContext: Access violation at RIP {RIP} (caller {caller}, repeat {repeat}; suppressing duplicate register/callstack dump)"),
        ),
        ld(&format!("2026-12-19 20:04:{sec}.010"), "error", "Exception thrown in REMethodDefinition::invoke for app.Character.get_IsDrawedWeapon"),
        ld(&format!("2026-12-19 20:04:{sec}.010"), "error", "1"),
        String::new(),
    ]
    .join("\n")
}

fn analyze_text(text: &str) -> AnalysisResult {
    parser::analyze_bytes(text.as_bytes(), "synthetic.log", "synthetic.log", true)
}

fn rf(ts: &str, suite: &str, kind: &str, rest: &str) -> String {
    ld(ts, "info", &format!("[rftest] {suite}: {kind} {rest}"))
}

fn analyze_rf(lines: &[String]) -> AnalysisResult {
    analyze_text(&lines.join("\n"))
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("rlt_p0p1_{}_{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn suppressed_new_format_groups_by_rip_and_caller() {
    let text = [
        dump_block("01"),
        suppressed_new("02", "7ff717616dee", 2),
        suppressed_new("03", "7ff717616dee", 3),
        suppressed_new("04", "7ff717616dff", 2),
    ]
    .join("\n");
    let r = analyze_text(&text);
    assert_eq!(r.call_stack_total, 1);
    assert_eq!(r.invoke_errors, 4);
    assert_eq!(r.suppressed_total, 3, "2 repeats for caller A + 1 for caller B");
    assert_eq!(r.suppressed_repeats.len(), 2, "same RIP with two callers is two sites");
    let a = &r.suppressed_repeats[0];
    assert_eq!(a.rip, RIP);
    assert_eq!(a.caller, "7ff717616dee");
    assert_eq!(a.count, 2);
    assert_eq!(a.last_repeat, 3);
    let b = &r.suppressed_repeats[1];
    assert_eq!(b.caller, "7ff717616dff");
    assert_eq!(b.count, 1);
    assert_eq!(b.last_repeat, 2);
    // No "invoke error without dump" warning: 1 dump + 3 suppressed = 4 invoke errors.
    assert!(!r.warnings.iter().any(|w| w.contains("suppression line(s) were found")));
    let md = re_log_triage_rs::render_md::render_analysis_markdown(&r);
    assert!(md.contains("Suppressed duplicate dumps by RIP + caller:"));
    assert!(md.contains("7ff717616dee"));
    let summary = re_log_triage_rs::render::render_analysis_summary(&r);
    assert!(summary.contains("Suppressed fault sites"));
    assert!(summary.contains("repeat 3"));
}

#[test]
fn old_suppressed_format_stays_unchanged() {
    let r = analyze_text(&std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/suppressed.log"),
    ).unwrap());
    assert_eq!(r.suppressed_total, 2);
    assert_eq!(r.suppressed_repeats.len(), 1);
    assert!(r.suppressed_repeats[0].caller.is_empty());
    assert_eq!(r.suppressed_repeats[0].last_repeat, 0);
    let md = re_log_triage_rs::render_md::render_analysis_markdown(&r);
    assert!(md.contains("Suppressed duplicate dumps by RIP:"));
    assert!(!md.contains("RIP + caller"));
}

#[test]
fn compare_normalizes_dump_plus_suppressed_to_occurrences() {
    // Old build: 3 full dumps for 3 retries. New build: 1 dump + 2 suppressed repeats for the same 3 retries.
    let old = analyze_text(&[dump_block("01"), dump_block("02"), dump_block("03")].join("\n"));
    let new = analyze_text(&[dump_block("01"), suppressed_new("02", "7ff717616dee", 2), suppressed_new("03", "7ff717616dee", 3)].join("\n"));
    assert_eq!(old.call_stack_total, 3);
    assert_eq!(old.suppressed_total, 0);
    assert_eq!(new.call_stack_total, 1);
    assert_eq!(new.suppressed_total, 2);
    let cmp = compare::compare_analyses(&old, &new);
    let occ = cmp.metrics.iter().find(|m| m.key == "fault_occurrences").expect("normalized metric present");
    assert_eq!(occ.before, Some(3.0));
    assert_eq!(occ.after, Some(3.0));
    assert_eq!(occ.delta, Some(0.0));
    // Without suppression the metric is not added (keeps older reports' metric list unchanged).
    let before = analyze_rf(&[rf("2026-12-19 20:00:00.000", "s", "PASS", "A -- ok"), rf("2026-12-19 20:00:00.100", "s", "DONE", "pass=1 fail=0 skip=0")]);
    let after = analyze_rf(&[rf("2026-12-19 20:00:00.000", "s", "PASS", "A -- ok"), rf("2026-12-19 20:00:00.100", "s", "PASS", "B -- ok"), rf("2026-12-19 20:00:00.200", "s", "DONE", "pass=2 fail=0 skip=0")]);
    let plain = compare::compare_analyses(&before, &after);
    assert!(plain.metrics.iter().all(|m| m.key != "fault_occurrences"));
}

#[test]
fn rftest_anomalies_classify_setup_and_run_issues() {
    let lines = vec![
        rf("2026-12-19 20:00:00.000", "regression", "FAIL", "peek test -- rftest_peek (registered by tests/plugin's rftest_plugin.dll): expected a truthy value, got nil"),
        rf("2026-12-19 20:00:00.100", "regression", "FAIL", "freecam test -- the FreeCam movement test ran its sequence (rftest_post_key is missing): expected a truthy value, got false"),
        rf("2026-12-19 20:00:00.200", "regression", "DONE", "pass=0 fail=2 skip=0"),
        rf("2026-12-19 20:00:00.300", "plugin_regression", "FAIL", "teardown test -- at shutdown: not run (the game exited without running its TerminateScene entry, REFramework did not call on_pre_application_entry(TerminateScene), or the game ended before the result was written)"),
        rf("2026-12-19 20:00:00.400", "plugin_regression", "SKIP", "job validation: a job -- REFramework validates job functions from TDB 82 on (immediate_patch_re9); this game is TDB 71"),
        rf("2026-12-19 20:00:00.500", "plugin_regression", "DONE", "pass=0 fail=1 skip=1"),
    ];
    let r = analyze_rf(&lines);
    let kinds: Vec<(&str, &str, usize)> = r.test_anomalies.iter().map(|a| (a.kind.as_str(), a.suite.as_str(), a.count)).collect();
    assert!(kinds.contains(&("helper-missing", "regression", 2)), "{kinds:?}");
    assert!(kinds.contains(&("run-incomplete", "plugin_regression", 1)), "{kinds:?}");
    assert!(kinds.contains(&("expected-skip", "plugin_regression", 1)), "{kinds:?}");
    assert!(r.warnings.iter().any(|w| w.contains("test-run setup problem")));
    assert!(r.warnings.iter().any(|w| w.contains("TerminateScene") && w.contains("incomplete")));

    // Diagnose attributes this to the environment/test harness, not to failing code.
    let report = diagnose::diagnose_single(&r, &diagnose::DiagOptions::default());
    let helper = report.findings.iter().find(|f| f.id == "test-helper-missing").expect("helper-missing finding");
    assert_eq!(helper.claim_class, "bug");
    assert_eq!(helper.basis, "observed");
    let incomplete = report.findings.iter().find(|f| f.id == "run-incomplete").expect("run-incomplete finding");
    assert_eq!(incomplete.claim_class, "bug");
    // The two regression failures were all helper-missing: no separate generic "tests-failed" finding for them.
    assert!(!report.findings.iter().any(|f| f.id == "tests-failed"));
    assert_eq!(report.contact.target, "environment");

    // A pure helper-missing run tops out at test-helper-missing.
    let only_helper = analyze_rf(&lines[0..3]);
    let report = diagnose::diagnose_single(&only_helper, &diagnose::DiagOptions::default());
    assert_eq!(report.top_finding_id, "test-helper-missing");
    assert_eq!(report.contact.target, "environment");
}

#[test]
fn rftest_results_json_is_read_as_the_contract() {
    let dir = temp_dir("results_json");
    let log_dir = dir.join("run");
    let results = log_dir.join("reframework").join("data").join("rftest").join("results");
    std::fs::create_dir_all(&results).unwrap();
    let log_path = log_dir.join("re2_framework_log.txt");
    let log = [
        ld("2026-12-19 20:00:00.000", "info", "[rftest] regression: PASS A -- ok"),
        ld("2026-12-19 20:00:00.100", "info", "[rftest] regression: DONE pass=1 fail=0 skip=0 (results written)"),
    ]
    .join("\n");
    std::fs::write(&log_path, log).unwrap();
    let suite_json = r#"{
      "suite": "regression",
      "game": "RE4",
      "pass": 1,
      "fail": 1,
      "skip": 0,
      "tests": [
        {"name": "A", "status": "PASS", "detail": "ok"},
        {"name": "peek test", "status": "FAIL", "detail": "rftest_peek (registered by tests/plugin's rftest_plugin.dll): expected a truthy value, got nil"}
      ]
    }"#;
    std::fs::write(results.join("regression.json"), suite_json).unwrap();
    // Not a suite JSON: must be ignored without an error.
    std::fs::write(results.join("summary.json"), r#"{"rows": []}"#).unwrap();

    let r = parser::analyze_file(&log_path, true, None, &[]).unwrap();
    assert_eq!(r.test_results_source, "results-json");
    assert_eq!(r.test_suites.len(), 1);
    assert_eq!((r.test_suites[0].passed, r.test_suites[0].failed, r.test_suites[0].tests.len()), (1, 1, 2));
    assert!(r.warnings.iter().any(|w| w.contains("using the results JSON")));
    assert!(r.test_anomalies.iter().any(|a| a.kind == "helper-missing" && a.count == 1));
    let md = re_log_triage_rs::render_md::render_analysis_markdown(&r);
    assert!(md.contains("read from `reframework/data/rftest/results/*.json`"));
    assert!(md.contains("Test run issues:"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_new_test_rules() {
    assert!(check::parse_checks("test-infra,run-incomplete", "single").is_ok());
    assert!(check::parse_checks("test-weakened,skip-growth,test-count-drop", "compare").is_ok());
    assert!(check::parse_checks("test-weakened", "single").is_err());

    let helper_log = analyze_rf(&[
        rf("2026-12-19 20:00:00.000", "regression", "FAIL", "peek -- rftest_peek (registered by tests/plugin's rftest_plugin.dll): expected a truthy value, got nil"),
        rf("2026-12-19 20:00:00.100", "regression", "DONE", "pass=0 fail=1 skip=0"),
    ]);
    let infra = check::evaluate_single(&helper_log, &["test-infra".to_string()]).unwrap();
    assert!(!infra.passed);
    assert!(infra.conditions[0].detail.contains("missing/stale tests/plugin helper"));
    let incomplete_log = analyze_rf(&[
        rf("2026-12-19 20:00:00.000", "plugin", "FAIL", "teardown -- at shutdown: not run (the game exited without running its TerminateScene entry)"),
        rf("2026-12-19 20:00:00.100", "plugin", "DONE", "pass=0 fail=1 skip=0"),
    ]);
    let inc = check::evaluate_single(&incomplete_log, &["run-incomplete".to_string()]).unwrap();
    assert!(!inc.passed);

    // before: A PASS, B FAIL, C PASS. after: A SKIP, B PASS, C removed.
    let before = analyze_rf(&[
        rf("2026-12-19 20:00:00.000", "s", "PASS", "A -- ok"),
        rf("2026-12-19 20:00:00.100", "s", "FAIL", "B -- bad"),
        rf("2026-12-19 20:00:00.200", "s", "PASS", "C -- ok"),
        rf("2026-12-19 20:00:00.300", "s", "DONE", "pass=2 fail=1 skip=0"),
    ]);
    let after = analyze_rf(&[
        rf("2026-12-19 20:01:00.000", "s", "SKIP", "A -- skipped for this test"),
        rf("2026-12-19 20:01:00.100", "s", "PASS", "B -- ok"),
        rf("2026-12-19 20:01:00.200", "s", "DONE", "pass=1 fail=0 skip=1"),
    ]);
    let cmp = compare::compare_analyses(&before, &after);
    let weakened = check::evaluate_compare(&cmp, &["test-weakened".to_string()]).unwrap();
    assert!(!weakened.passed);
    assert!(weakened.conditions[0].detail.contains("s: A [PASS -> SKIP]"));
    let skip_growth = check::evaluate_compare(&cmp, &["skip-growth".to_string()]).unwrap();
    assert!(!skip_growth.passed);
    assert!(skip_growth.conditions[0].detail.contains("from 0 to 1"));
    let count_drop = check::evaluate_compare(&cmp, &["test-count-drop".to_string()]).unwrap();
    assert!(!count_drop.passed);
    assert!(count_drop.conditions[0].detail.contains("from 3 to 2"));
    assert!(count_drop.conditions[0].detail.contains("s: C"));
}

#[test]
fn matrix_evidence_card_red_to_green_and_outcomes() {
    use re_log_triage_rs::matrix::{build_matrix, render_matrix_markdown, render_matrix_summary, MatrixOptions};
    let fixture = |n: &str| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures").join(n).to_string_lossy().into_owned();
    let paths = vec![fixture("rftest_before.log"), fixture("rftest_after.log")];
    let labels = vec!["before".to_string(), "after".to_string()];
    let opts = MatrixOptions { labels: &labels, sanitize: true, auto_dump: false, auto_bundle: false, events: None, event_window: 5.0 };
    let m = build_matrix(&paths, &opts).unwrap();
    let ev = m.evidence.as_ref().expect("evidence card for 2 runs with tests");
    assert_eq!(ev.baseline, "before");
    let outcome = |name: &str| ev.tests.iter().find(|t| t.name == name).map(|t| t.outcome.as_str()).unwrap_or("");
    assert_eq!(outcome("Test A"), "red-to-green");
    assert_eq!(outcome("Test B"), "still-failing");
    assert_eq!(outcome("Test C"), "pass-pass");
    assert_eq!(outcome("Test D"), "added-pass");
    assert_eq!(outcome("Test E"), "removed");
    let a = ev.tests.iter().find(|t| t.name == "Test A").unwrap();
    assert_eq!(a.baseline.as_deref(), Some("FAIL"));
    assert!(a.baseline_detail.contains("expected 0, got 32"));
    assert_eq!(a.statuses, vec!["FAIL".to_string(), "PASS".to_string()]);
    let md = render_matrix_markdown(&m, "test");
    assert!(md.contains("## Evidence (first run = baseline: before)"));
    assert!(md.contains("1 red-to-green"));
    assert!(md.contains("Red -> green"));
    assert!(md.contains("Coverage:"));
    let summary = render_matrix_summary(&m);
    assert!(summary.contains("Evidence (first run = baseline: before):"));
    assert!(summary.contains("[red-to-green] csharp: Test A"));
}

#[test]
fn matrix_evidence_flags_flaky_same_build_and_coverage() {
    use re_log_triage_rs::matrix::{build_matrix, MatrixOptions};
    let dir = temp_dir("flaky");
    let header = [
        ld("2026-12-18 10:00:00.001", "info", "Commit hash: deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
        ld("2026-12-18 10:00:00.001", "info", "Tag: v9"),
        ld("2026-12-18 10:00:00.001", "info", "Build date: 18.12.2026"),
        ld("2026-12-18 10:00:00.001", "info", "Build time: 09:30"),
        ld("2026-12-18 10:00:00.001", "info", "Game name: re4"),
        ld("2026-12-18 10:00:01.000", "info", "[VM::update_pointers] TDB Version: 71"),
    ];
    let run1 = dir.join("run1.log");
    let run2 = dir.join("run2.log");
    let mut a = header.to_vec();
    a.extend([
        rf("2026-12-18 10:00:02.000", "regression", "PASS", "Flaky test -- ok"),
        rf("2026-12-18 10:00:02.100", "regression", "PASS", "Stable test -- ok"),
        rf("2026-12-18 10:00:02.200", "regression", "DONE", "pass=2 fail=0 skip=0"),
    ]);
    let mut b = header.to_vec();
    b.extend([
        rf("2026-12-18 10:00:03.000", "regression", "FAIL", "Flaky test -- boom"),
        rf("2026-12-18 10:00:03.100", "regression", "PASS", "Stable test -- ok"),
        rf("2026-12-18 10:00:03.200", "regression", "DONE", "pass=1 fail=1 skip=0"),
    ]);
    std::fs::write(&run1, a.join("\n")).unwrap();
    std::fs::write(&run2, b.join("\n")).unwrap();
    let paths = vec![run1.to_string_lossy().into_owned(), run2.to_string_lossy().into_owned()];
    let labels = vec!["run1".to_string(), "run2".to_string()];
    let opts = MatrixOptions { labels: &labels, sanitize: true, auto_dump: false, auto_bundle: false, events: None, event_window: 5.0 };
    let m = build_matrix(&paths, &opts).unwrap();
    let ev = m.evidence.as_ref().unwrap();
    assert_eq!(ev.coverage.len(), 1);
    assert_eq!(ev.flaky.len(), 1);
    assert!(ev.flaky[0].contains("regression: Flaky test"));
    assert!(ev.flaky[0].contains("PASS -> FAIL"));
    assert!(ev.notes.iter().any(|n| n.contains("TDB coverage: only 71")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn results_json_pending_placeholders_stay_pending() {
    let dir = temp_dir("json_pending");
    let log_dir = dir.join("run");
    let results = log_dir.join("reframework").join("data").join("rftest").join("results");
    std::fs::create_dir_all(&results).unwrap();
    let log_path = log_dir.join("re2_framework_log.txt");
    std::fs::write(
        &log_path,
        [
            rf("2026-12-19 20:00:00.000", "csharp", "PASS", "Done test -- ok"),
            rf("2026-12-19 20:00:00.100", "csharp", "DONE", "pass=1 fail=0 skip=0 (results written)"),
        ]
        .join("\n"),
    )
    .unwrap();
    // The runner writes unresolved pending placeholders as FAIL with a `pending: ...` detail.
    std::fs::write(
        results.join("csharp.json"),
        r#"{"suite":"csharp","game":"re4","pass":1,"fail":1,"skip":0,"tests":[
            {"name":"Done test","status":"PASS","detail":"ok"},
            {"name":"Callback fires","status":"FAIL","detail":"pending: no UpdateBehavior callback yet"}]}"#,
    )
    .unwrap();
    let r = parser::analyze_file(&log_path, true, None, &[]).unwrap();
    assert_eq!(r.test_results_source, "results-json");
    let s = &r.test_suites[0];
    assert_eq!((s.passed, s.failed, s.pending), (1, 0, 1));
    assert_eq!(s.tests.iter().find(|c| c.name == "Callback fires").unwrap().status, "PENDING");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unexplained_skip_and_run_crash_anomalies() {
    // A SKIP without a reason is an anomaly; a SKIP naming what is missing is not.
    let r = analyze_rf(&[
        rf("2026-12-19 20:00:00.000", "s", "SKIP", "silent skip -- n/a"),
        rf("2026-12-19 20:00:00.100", "s", "SKIP", "named skip -- no System.String[,] instance known in this game"),
        rf("2026-12-19 20:00:00.200", "s", "DONE", "pass=0 fail=0 skip=2"),
    ]);
    let unexplained: Vec<&TestAnomaly> = r.test_anomalies.iter().filter(|a| a.kind == "skip-unexplained").collect();
    assert_eq!(unexplained.len(), 1);
    assert_eq!(unexplained[0].count, 1);
    assert!(unexplained[0].detail.contains("silent skip"));

    // The runner's summary.json crash field is a run-level anomaly even when every test passed.
    let dir = temp_dir("run_crash");
    let log = dir.join("re2_framework_log.txt");
    std::fs::write(
        &log,
        [
            ld("2026-12-19 20:00:00.000", "info", "Game name: re4"),
            ld("2026-12-19 20:00:01.000", "info", "[VM::update_pointers] TDB Version: 71"),
            rf("2026-12-19 20:00:02.000", "regression", "PASS", "A -- ok"),
            rf("2026-12-19 20:00:02.100", "regression", "DONE", "pass=1 fail=0 skip=0"),
        ]
        .join("\n"),
    )
    .unwrap();
    std::fs::write(
        dir.join("summary.json"),
        r#"{"game":"re4","scenario":"Normal","crash":"crashed: reframework_crash.dmp (3.3 MB, written 19:49:14)","failed":[],"skipped":[]}"#,
    )
    .unwrap();
    let r = parser::analyze_file(&log, true, None, &[]).unwrap();
    assert!(r.test_anomalies.iter().any(|a| a.kind == "run-crashed"));
    assert!(r.warnings.iter().any(|w| w.contains("reports a crash")));
    let gate = check::evaluate_single(&r, &["run-incomplete".to_string()]).unwrap();
    assert!(!gate.passed);
    assert!(gate.conditions[0].detail.contains("runner summary reports a crash"));
    let report = diagnose::diagnose_single(&r, &diagnose::DiagOptions::default());
    let run_incomplete = report.findings.iter().find(|f| f.id == "run-incomplete").expect("run-incomplete finding");
    assert!(run_incomplete.title.contains("runner summary reports a crash"));
    assert_eq!(report.contact.target, "environment");
    let _ = std::fs::remove_dir_all(&dir);
}

fn pr_logs(dir: &std::path::Path, prefix: &str, a_status: &str, a_detail: &str) -> std::path::PathBuf {
    let path = dir.join(format!("{prefix}.log"));
    let mut lines = vec![
        ld("2026-12-19 20:00:00.000", "info", "Game name: re4"),
        ld("2026-12-19 20:00:01.000", "info", "[VM::update_pointers] TDB Version: 71"),
        rf("2026-12-19 20:00:02.000", "regression", a_status, &format!("A -- {a_detail}")),
        rf("2026-12-19 20:00:02.100", "regression", "PASS", "B -- ok"),
    ];
    let (p, f, s) = match a_status {
        "PASS" => (2, 0, 0),
        "FAIL" => (1, 1, 0),
        "SKIP" => (1, 0, 1),
        _ => (0, 0, 0),
    };
    lines.push(rf("2026-12-19 20:00:02.200", "regression", "DONE", &format!("pass={p} fail={f} skip={s}")));
    std::fs::write(&path, lines.join("\n")).unwrap();
    path
}

#[test]
fn pr_card_ready_and_not_ready() {
    use re_log_triage_rs::pr_card::{build_pr_card, render_pr_card_markdown, render_pr_card_status, PR_CHECKS};
    let dir = temp_dir("pr_card");
    let base = pr_logs(&dir, "base", "FAIL", "expected 1, got 2");
    let good = pr_logs(&dir, "good", "PASS", "fixed: got 1");
    let weak = pr_logs(&dir, "weak", "SKIP", "skipped for this test");
    let paths_good = vec![base.to_string_lossy().into_owned(), good.to_string_lossy().into_owned()];
    let labels = vec!["master".to_string(), "pr".to_string()];
    let checks: Vec<String> = PR_CHECKS.iter().map(|s| s.to_string()).collect();
    let card = build_pr_card(&paths_good, &labels, true, false, false, &checks).unwrap();
    assert_eq!(card.verdict, "ready");
    assert!(card.checks_passed);
    assert_eq!(card.checks.conditions.len(), 6);
    let ev = card.matrix.evidence.as_ref().unwrap();
    let a = ev.tests.iter().find(|t| t.name == "A").unwrap();
    assert_eq!(a.outcome, "red-to-green");
    assert_eq!(ev.coverage.len(), 1);
    assert_eq!((ev.coverage[0].game.as_str(), ev.coverage[0].tdb.as_str()), ("re4", "71"));
    let md = render_pr_card_markdown(&card, "0.20.0");
    assert!(md.contains("**Verdict: READY** — all 6 check(s) passed."));
    assert!(md.contains("## Check gate (baseline -> latest candidate)"));
    assert!(md.contains("**Red -> green:**"));
    assert!(md.contains("## Paste-ready PR comment"));
    assert!(md.contains("Checks: 6/6 passed"));
    assert!(md.contains("Red -> green: regression: A."));
    assert!(md.contains("Tests: 1 passed / 1 failed / 0 skipped -> 2 passed / 0 failed / 0 skipped."));
    assert!(render_pr_card_status(&card).contains("PR card: READY"));

    // Turning the failing test into a SKIP is rejected by test-weakened (and skip-growth).
    let paths_weak = vec![base.to_string_lossy().into_owned(), weak.to_string_lossy().into_owned()];
    let card = build_pr_card(&paths_weak, &labels, true, false, false, &checks).unwrap();
    assert_eq!(card.verdict, "not-ready");
    assert!(!card.checks_passed);
    let failed: Vec<&str> = card.checks.conditions.iter().filter(|c| !c.passed).map(|c| c.name.as_str()).collect();
    assert!(failed.contains(&"test-weakened"), "{failed:?}");
    assert!(failed.contains(&"skip-growth"), "{failed:?}");
    let md = render_pr_card_markdown(&card, "0.20.0");
    assert!(md.contains("**Verdict: NOT READY**"));
    assert!(md.contains("Checks: FAILED"));
    assert!(render_pr_card_status(&card).contains("PR card: NOT READY"));
    let _ = std::fs::remove_dir_all(&dir);
}

fn has_cjk(text: &str) -> bool {
    text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
}

#[test]
fn vtable_restore_and_font_skip_lines_are_parsed_and_diagnosed() {
    let text = [
        ld("2026-12-19 20:00:00.000", "info", "Game name: re4"),
        ld("2026-12-19 20:00:01.000", "info", "[VM::update_pointers] TDB Version: 71"),
        ld("2026-12-19 20:00:02.000", "info", "[REVTableHook] Restoring method 6 (currently 7ff700001000) to original 7ff600001000"),
        ld("2026-12-19 20:00:03.000", "error", "[REFrameworkConfig] Skipping font C:\\Games\\RE4\\reframework\\fonts\\broken.ttf: Access is denied."),
        rf("2026-12-19 20:00:04.000", "s", "PASS", "A -- ok"),
        rf("2026-12-19 20:00:04.100", "s", "DONE", "pass=1 fail=0 skip=0"),
    ]
    .join("\n");
    let r = analyze_text(&text);
    assert_eq!(r.vtable_restores, 1);
    assert_eq!(r.skipped_fonts.len(), 1);
    assert!(r.skipped_fonts[0].contains("broken.ttf"));
    assert!(r.skipped_fonts[0].contains("Access is denied"));
    let summary = re_log_triage_rs::render::render_analysis_summary(&r);
    assert!(summary.contains("VTable hook restores: 1"), "{summary}");
    assert!(summary.contains("Fonts skipped: 1"), "{summary}");
    let report = diagnose::diagnose_single(&r, &diagnose::DiagOptions::default());
    let font = report.findings.iter().find(|f| f.id == "font-skipped").expect("font-skipped finding");
    assert_eq!(font.confidence, "info");
    assert_eq!(font.basis, "observed");
    assert_eq!(font.claim_class, "info");
    assert!(report.healthy, "a skipped font is informational; a run that otherwise passes stays healthy");
    // Control: the old misleading phrase is not counted as a restore, and no font skips -> no such finding.
    let plain = analyze_text(&[
        ld("2026-12-19 20:00:00.000", "info", "Game name: re4"),
        ld("2026-12-19 20:00:02.000", "info", "[REVTableHook] Hooking method 6 (currently 7ff700001000) to 7ff600001000"),
    ].join("\n"));
    assert_eq!(plain.vtable_restores, 0);
    assert!(plain.skipped_fonts.is_empty());
    let report = diagnose::diagnose_single(&plain, &diagnose::DiagOptions::default());
    assert!(!report.findings.iter().any(|f| f.id == "font-skipped"));
}

#[test]
fn run_summary_counts_are_cross_checked_with_pending_tolerance() {
    let dir = temp_dir("summary_mismatch");
    let log = dir.join("re2_framework_log.txt");
    std::fs::write(
        &log,
        [
            rf("2026-12-19 20:00:00.000", "s", "PASS", "A -- ok"),
            rf("2026-12-19 20:00:00.100", "s", "DONE", "pass=1 fail=0 skip=0"),
        ]
        .join("\n"),
    )
    .unwrap();
    // Matching summary.
    std::fs::write(
        dir.join("summary.json"),
        r#"{"crash":null,"suites":[{"Suite":"s","Pass":1,"Fail":0,"Skip":0}]}"#,
    )
    .unwrap();
    let r = parser::analyze_file(&log, true, None, &[]).unwrap();
    assert!(!r.test_anomalies.iter().any(|a| a.kind == "summary-mismatch"));
    let gate = check::evaluate_single(&r, &["test-infra".to_string()]).unwrap();
    assert!(gate.passed, "{:?}", gate.conditions);
    // Disagreeing summary -> anomaly + warning + failing test-infra.
    std::fs::write(
        dir.join("summary.json"),
        r#"{"crash":null,"suites":[{"Suite":"s","Pass":2,"Fail":0,"Skip":0}]}"#,
    )
    .unwrap();
    let r = parser::analyze_file(&log, true, None, &[]).unwrap();
    let mm = r.test_anomalies.iter().find(|a| a.kind == "summary-mismatch").expect("summary-mismatch anomaly");
    assert!(mm.detail.contains("summary.json pass/fail/skip=2/0/0"));
    assert!(r.warnings.iter().any(|w| w.contains("summary.json disagrees")));
    let gate = check::evaluate_single(&r, &["test-infra".to_string()]).unwrap();
    assert!(!gate.passed);
    assert!(gate.conditions[0].detail.contains("summary.json disagrees"));
    // Pending placeholders are written as FAIL by the runner: summary Fail=1 matches parsed failed=0 + pending=1.
    std::fs::write(
        &log,
        [
            rf("2026-12-19 20:00:00.000", "s", "FAIL", "X -- pending: waiting for other tests"),
            rf("2026-12-19 20:00:00.100", "s", "DONE", "pass=0 fail=1 skip=0"),
        ]
        .join("\n"),
    )
    .unwrap();
    std::fs::write(
        dir.join("summary.json"),
        r#"{"crash":null,"suites":[{"Suite":"s","Pass":0,"Fail":1,"Skip":0}]}"#,
    )
    .unwrap();
    let r = parser::analyze_file(&log, true, None, &[]).unwrap();
    assert!(!r.test_anomalies.iter().any(|a| a.kind == "summary-mismatch"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn job_restore_and_ntprotect_counters_in_summary_and_compare() {
    use re_log_triage_rs::render;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/job_restores.log");
    let r = parser::analyze_file(&path, true, None, &[]).unwrap();
    assert_eq!(r.job_restores, 2, "two Restored descriptor ... in job func validation lines");
    assert_eq!(r.job_restore_skips, 1, "one debug Skipped stale restore line");
    assert_eq!(r.nt_protect_failures, 2, "two NtProtectVirtualMemory failures");
    let summary = render::render_analysis_summary(&r);
    assert!(summary.contains("Job func restores (Restored descriptor): 2"), "{summary}");
    assert!(summary.contains("Job func restores skipped (noop_job): 1"), "{summary}");
    assert!(summary.contains("NtProtectVirtualMemory failures: 2"), "{summary}");
    let md = re_log_triage_rs::render_md::render_analysis_markdown(&r);
    assert!(md.contains("- Job func restores (Restored descriptor): 2"), "{md}");

    // Old master-style log: one restore, the same two NtProtect failures, no skipped restore lines.
    let old = analyze_text(&[
        ld("2026-11-27 14:33:41.205", "error", "[IntegrityCheckBypass]: NtProtectVirtualMemory(-1, 209305ae2, 1, 40, 41ae30) failed with c000000d"),
        ld("2026-11-27 14:33:41.206", "error", "[IntegrityCheckBypass]: NtProtectVirtualMemory(-1, 209305d44, 1, 40, 41adf0) failed with c000000d"),
        ld("2026-11-27 14:39:07.066", "info", "[IntegrityCheckBypass]: Restored descriptor 0x5F901230 func pointer to 0x144BFA220 in job func validation (was 0x145C75FED)"),
    ].join("\n"));
    assert_eq!((old.job_restores, old.job_restore_skips, old.nt_protect_failures), (1, 0, 2));
    let cmp = compare::compare_analyses(&old, &r);
    let metric = |k: &str| cmp.metrics.iter().find(|m| m.key == k).unwrap_or_else(|| panic!("metric {k} missing"));
    let jr = metric("job_restores");
    assert_eq!((jr.before, jr.after, jr.delta), (Some(1.0), Some(2.0), Some(1.0)));
    let js = metric("job_restore_skips");
    assert_eq!((js.before, js.after, js.delta), (Some(0.0), Some(1.0), Some(1.0)));
    let np = metric("nt_protect_failures");
    assert_eq!((np.before, np.after, np.delta), (Some(2.0), Some(2.0), Some(0.0)));
    // A log without these lines keeps the old metric list (no extra rows).
    let plain_a = analyze_text(&[rf("2026-12-19 20:00:00.000", "s", "PASS", "A -- ok")].join("\n"));
    let plain_b = analyze_text(&[rf("2026-12-19 20:00:00.000", "s", "PASS", "A -- ok"), rf("2026-12-19 20:00:00.100", "s", "DONE", "pass=1 fail=0 skip=0")].join("\n"));
    let c2 = compare::compare_analyses(&plain_a, &plain_b);
    assert!(c2.metrics.iter().all(|m| !matches!(m.key.as_str(), "job_restores" | "job_restore_skips" | "nt_protect_failures")));
}

#[test]
fn missing_evidence_hints_and_html_evidence_tags() {
    let log = analyze_rf(&[rf("2026-12-19 20:00:00.000", "s", "FAIL", "slow test -- pending: waiting for other tests")]);
    let report = diagnose::diagnose_single(&log, &diagnose::DiagOptions::default());
    assert!(!report.missing_evidence.is_empty(), "abrupt pending run needs events/dump evidence");
    assert!(report.missing_evidence_hints.iter().any(|h| h.contains("Windows events")), "{:?}", report.missing_evidence_hints);
    assert!(report.missing_evidence_hints.iter().any(|h| h.contains("crash dump")), "{:?}", report.missing_evidence_hints);
    let text = diagnose::render_diagnosis_text(&report);
    assert!(text.contains("How to collect"));
    let html = diagnose::render_diagnosis_html(&report);
    assert!(html.contains("How to collect"));
    assert!(html.contains("basis: "), "HTML cards must show the evidence basis");
    assert!(html.contains("class: "), "HTML cards must show the claim class");

    // Environment alert banner + evidence tags in English (no CJK) for a helper-missing run.
    let helper = analyze_rf(&[
        rf("2026-12-19 20:00:00.000", "regression", "FAIL", "peek -- rftest_peek (registered by tests/plugin's rftest_plugin.dll): expected a truthy value, got nil"),
        rf("2026-12-19 20:00:00.100", "regression", "DONE", "pass=0 fail=1 skip=0"),
    ]);
    let report = diagnose::diagnose_single(&helper, &diagnose::DiagOptions {
        lang: re_log_triage_rs::i18n::Lang::En,
        ..Default::default()
    });
    let html = diagnose::render_diagnosis_html(&report);
    assert!(html.contains("class=\"env-alert\""));
    assert!(html.contains("Test run environment issue"));
    assert!(html.contains("basis: observed"));
    assert!(html.contains("class: bug"));
    assert!(!has_cjk(&html), "English HTML must not contain CJK");
}

#[test]
fn webui_api_surfaces_suppressed_and_test_anomalies() {
    // The UI renders summary_text (render_analysis_summary_lang) and the report JSON, so the new evidence
    // reaches the page without a separate UI code path. Verify through the same API the page calls.
    let text = [
        ld("2026-12-19 20:00:00.000", "info", "Game name: re4"),
        dump_block("01"),
        suppressed_new("02", "7ff717616dee", 2),
        rf("2026-12-19 20:00:03.000", "regression", "FAIL", "peek -- rftest_peek (registered by tests/plugin's rftest_plugin.dll): expected a truthy value, got nil"),
        rf("2026-12-19 20:00:03.100", "regression", "DONE", "pass=0 fail=1 skip=0"),
    ]
    .join("\n");
    let data = re_log_triage_rs::webui::api_diagnose(&serde_json::json!({
        "persona": "player",
        "log": {"filename": "re2_framework_log.txt", "text": text}
    }))
    .expect("api_diagnose");
    let summary = data["summary_text"].as_str().unwrap();
    assert!(summary.contains("Suppressed fault sites"), "summary: {summary}");
    assert!(summary.contains("caller 0x7ff717616dee"), "summary: {summary}");
    assert!(summary.contains("repeat 2"), "summary: {summary}");
    assert!(summary.contains("Test setup problem (helper missing)"), "summary: {summary}");
    assert_eq!(data["report"]["top_finding_id"], "test-helper-missing");
    let top = &data["report"]["findings"][0];
    assert_eq!(top["basis"], "observed");
    assert_eq!(top["claim_class"], "bug");
}

#[test]
fn pr_card_cli_exit_codes_and_outputs() {
    let dir = temp_dir("pr_card_cli");
    let base = pr_logs(&dir, "base", "FAIL", "expected 1, got 2");
    let good = pr_logs(&dir, "good", "PASS", "fixed: got 1");
    let weak = pr_logs(&dir, "weak", "SKIP", "skipped for this test");
    let md_path = dir.join("card.md");
    let json_path = dir.join("card.json");
    let bin = env!("CARGO_BIN_EXE_re-log-triage");
    let out = std::process::Command::new(bin)
        .args([
            "pr-card",
            &base.to_string_lossy(),
            &good.to_string_lossy(),
            "--label",
            "master",
            "--label",
            "pr",
            "--out",
            &md_path.to_string_lossy(),
            "--json",
            &json_path.to_string_lossy(),
            "--no-sanitize",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("PR card: READY"));
    let md = std::fs::read_to_string(&md_path).unwrap();
    assert!(md.contains("# PR evidence card"));
    assert!(md.contains("## Paste-ready PR comment"));
    let json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
    assert_eq!(json["verdict"], "ready");
    assert_eq!(json["checks_passed"], true);
    assert_eq!(json["matrix"]["evidence"]["tests"].as_array().unwrap().iter().filter(|t| t["outcome"] == "red-to-green").count(), 1);

    let out = std::process::Command::new(bin)
        .args(["pr-card", &base.to_string_lossy(), &weak.to_string_lossy(), "--no-sanitize"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "failing checks must exit 1");
    assert!(String::from_utf8_lossy(&out.stdout).contains("NOT READY"));

    let out = std::process::Command::new(bin).args(["pr-card", &base.to_string_lossy()]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires a baseline and at least one candidate"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn diagnose_findings_carry_basis_and_claim_class() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/env_and_signals.log");
    let r = parser::analyze_file(&fixture, true, Some(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/sample_crash.dmp")), &[]).unwrap();
    let report = diagnose::diagnose_single(&r, &diagnose::DiagOptions::default());
    assert!(!report.findings.is_empty());
    for f in &report.findings {
        assert!(!f.basis.is_empty(), "finding {} has a basis", f.id);
        assert!(!f.claim_class.is_empty(), "finding {} has a claim class", f.id);
    }
    let top = &report.findings[0];
    assert_eq!(top.id, "crash-in-plugin");
    assert_eq!(top.basis, "observed");
    assert_eq!(top.claim_class, "bug");
    let text = diagnose::render_diagnosis_text(&report);
    assert!(text.contains("basis: observed"));
    assert!(text.contains("class: bug"));
}
