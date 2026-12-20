//! Integration tests for the Rust rewrite (fixtures shared with the Python reference).
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("fixtures").join(name)
}

fn analyze_log(name: &str) -> re_log_triage_rs::models::AnalysisResult {
    let path = fixture(name);
    let data = std::fs::read(&path).unwrap();
    re_log_triage_rs::parser::analyze_bytes(&data, name, "", true)
}

#[test]
fn sanitize_masks_user_paths() {
    assert_eq!(
        re_log_triage_rs::sanitize::sanitize_text(r"C:\Users\alice\Games\x\file.lua"),
        r"C:\Users\<USER>\Games\x\file.lua"
    );
    assert_eq!(
        re_log_triage_rs::sanitize::sanitize_text("/home/bob/logs/x.txt"),
        "/home/<USER>/logs/x.txt"
    );
    assert_eq!(
        re_log_triage_rs::sanitize::sanitize_text(r"\\server\Users\carol\share"),
        r"\\server\Users\<USER>\share"
    );
}

#[test]
fn env_fixture_core_fields() {
    let r = analyze_log("env_and_signals.log");
    assert_eq!(r.environment.commit, "abcdef1234567890abcdef1234567890abcdef12");
    assert_eq!(r.environment.tag, "v1.2.3");
    assert_eq!(r.environment.game, "re4");
    assert_eq!(r.environment.tdb_version, "71");
    assert_eq!(r.environment.os_version, "10.0.22631");
    assert_eq!(r.environment.plugins.len(), 2);
    assert_eq!(r.call_stack_total, 1);
    assert_eq!(r.kind_counts.get("global_crash"), Some(&1));
    assert_eq!(r.fault_groups[0].method, "Foo.bar");
    assert_eq!(r.fault_groups[0].rip, "7ff100001234");
    assert_eq!(r.global_exceptions.len(), 1);
    assert_eq!(r.global_exceptions[0].module_base, "7ff100000000");
    let actionable: Vec<_> = r.event_groups.iter().filter(|g| !g.is_noise).collect();
    assert_eq!(actionable.len(), 3);
    let noise: Vec<_> = r.event_groups.iter().filter(|g| g.is_noise).collect();
    assert_eq!(noise.len(), 3);
    assert_eq!(r.test_suites.len(), 1);
    assert_eq!(r.test_suites[0].passed, 1);
    assert_eq!(r.test_suites[0].counts_match_done, Some(true));
}

#[test]
fn rftest_before_after_parity_semantics() {
    let before = analyze_log("rftest_before.log");
    let after = analyze_log("rftest_after.log");
    let bt = re_log_triage_rs::models::test_totals(&before.test_suites);
    let at = re_log_triage_rs::models::test_totals(&after.test_suites);
    assert_eq!((bt.0, bt.1, bt.2, bt.3), (2, 1, 0, 1));
    assert_eq!((at.0, at.1, at.2, at.3), (3, 1, 0, 0));
    let status = |r: &re_log_triage_rs::models::AnalysisResult, name: &str| -> String {
        r.test_suites[0]
            .tests
            .iter()
            .find(|t| t.name == name)
            .map(|t| t.status.clone())
            .unwrap_or_default()
    };
    assert_eq!(status(&before, "Test A"), "FAIL");
    assert_eq!(status(&before, "Test B"), "PENDING");
    assert_eq!(status(&after, "Test A"), "PASS");
    assert_eq!(status(&after, "Test B"), "FAIL");
}

#[test]
fn sample_dump_parse_and_correlate() {
    let data = std::fs::read(fixture("sample_crash.dmp")).unwrap();
    let dump = re_log_triage_rs::minidump::parse_minidump_bytes(&data, "sample_crash.dmp", true).unwrap();
    assert_eq!(dump.exception_code, "c0000005");
    assert_eq!(dump.exception_address, "7ff100001234");
    assert_eq!(dump.exception_kind, "access violation (read, null pointer)");
    assert_eq!(dump.exception_thread_id, Some(4321));
    assert_eq!(dump.faulting_module, "my_mod.dll");
    assert_eq!(dump.faulting_module_offset, "0x1234");
    assert_eq!(dump.faulting_category, "plugin");
    assert_eq!(dump.os_version, "10.0.22631");
    assert_eq!(dump.processor_arch, "x64");
    assert_eq!(dump.module_count, 6);
    assert_eq!(dump.log_match, "not-checked");
    assert_eq!(dump.plugins, vec!["my_mod.dll".to_string()]);
    // Correlate against the fixture log.
    let path = fixture("env_and_signals.log");
    let log = std::fs::read(&path).unwrap();
    let mut result = re_log_triage_rs::parser::analyze_bytes(&log, "env_and_signals.log", "", true);
    let mut dump = dump;
    re_log_triage_rs::minidump::correlate_log_and_dump(&mut result, &mut dump);
    assert_eq!(dump.log_match, "match");
    assert_eq!(dump.module_base_check, "match");
    assert!(dump.log_note.contains("module base matches"));
    assert!(result
        .warnings
        .iter()
        .any(|w| w.contains("REFramework plugin my_mod.dll (+0x1234)")));
}

#[test]
fn sidecar_flatten_caps_match_reference() {
    let payload: serde_json::Value =
        serde_json::from_str(r#"{"calls":21,"small":[1,2],"frames":[1,2,3,4,5,6,7,8,9],"empty":[],"nested":{"mib":16},"path":"C:\\Users\\alice\\x"}"#).unwrap();
    let (values, truncated, skipped) = re_log_triage_rs::sidecar::flatten_scalars(&payload);
    assert!(!truncated);
    assert_eq!(skipped, 9); // the 9-item list is skipped as a whole
    assert_eq!(values.get("calls").and_then(|v| v.as_i64()), Some(21));
    assert_eq!(values.get("small[0]").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(values.get("small[1]").and_then(|v| v.as_i64()), Some(2));
    assert!(values.get("frames[0]").is_none());
    assert_eq!(values.get("empty").and_then(|v| v.as_str()), Some("[]"));
    assert_eq!(values.get("nested.mib").and_then(|v| v.as_i64()), Some(16));
    let keys: Vec<&String> = values.keys().collect();
    assert_eq!(keys[0], "calls"); // insertion order preserved (serde_json preserve_order)
}

#[test]
fn compare_fixture_deltas_and_changes() {
    let before = analyze_log("rftest_before.log");
    let after = analyze_log("rftest_after.log");
    let cmp = re_log_triage_rs::compare::compare_analyses(&before, &after);
    assert_eq!(cmp.test_changes.len(), 4);
    let change_of = |name: &str| -> String {
        cmp.test_changes
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.change.clone())
            .unwrap_or_default()
    };
    assert_eq!(change_of("Test A"), "fixed");
    assert_eq!(change_of("Test B"), "still_failing");
    assert_eq!(change_of("Test E"), "removed");
    assert_eq!(change_of("Test D"), "added");
    let tests_passed = cmp.metrics.iter().find(|m| m.key == "tests_passed").unwrap();
    assert_eq!(tests_passed.before, Some(2.0));
    assert_eq!(tests_passed.after, Some(3.0));
    assert_eq!(tests_passed.delta, Some(1.0));
    assert_eq!(tests_passed.delta_pct, Some(50.0));
    let summary = re_log_triage_rs::render::render_comparison_summary(&cmp);
    assert!(summary.starts_with("REFramework log comparison summary\n"));
    assert!(summary.contains("Fixed (FAIL -> PASS): csharp: Test A"));
    assert!(summary.contains("Tests passed: 2 to 3 (+1, +50.0%)"));
    for ch in ['#', '*', '`'] {
        assert!(!summary.contains(ch));
    }
}

#[test]
fn check_gate_conditions_and_compare() {
    let env = analyze_log("env_and_signals.log");
    let defaults: Vec<String> = re_log_triage_rs::check::DEFAULT_SINGLE.iter().map(|s| s.to_string()).collect();
    let pass = re_log_triage_rs::check::evaluate_single(&env, &defaults).unwrap();
    assert!(pass.passed);
    assert_eq!(pass.conditions.len(), 4);
    assert!(re_log_triage_rs::check::render_check_text(&pass).contains("RESULT: PASS (4 condition(s) passed)"));
    let before = analyze_log("rftest_before.log");
    let after = analyze_log("rftest_after.log");
    let fail = re_log_triage_rs::check::evaluate_single(&before, &defaults).unwrap();
    assert!(!fail.passed);
    assert_eq!(fail.failed_count, 2);
    let cmp = re_log_triage_rs::compare::compare_analyses(&before, &after);
    let checks = vec!["regression".to_string(), "dump-mismatch".to_string()];
    let gate = re_log_triage_rs::check::evaluate_compare(&cmp, &checks).unwrap();
    assert!(gate.passed);
    assert!(gate.conditions[0].detail.contains("fixed/resolved: 1"));
    let rev = re_log_triage_rs::compare::compare_analyses(&after, &before);
    let bad = re_log_triage_rs::check::evaluate_compare(&rev, &checks).unwrap();
    assert!(!bad.passed);
    assert!(bad.conditions[0].detail.contains("csharp: Test A [PASS -> FAIL]"));
    assert!(re_log_triage_rs::check::parse_checks("regression", "single").is_err());
    assert!(re_log_triage_rs::check::parse_checks("bogus", "compare").is_err());
}

#[test]
fn diagnose_plugin_crash_and_actions() {
    use re_log_triage_rs::diagnose::{diagnose_single, render_diagnosis_html, render_diagnosis_text, DiagOptions};
    let path = fixture("env_and_signals.log");
    let mut result = re_log_triage_rs::parser::analyze_file(&path, true, Some(&fixture("sample_crash.dmp")), &[]).unwrap();
    let report = diagnose_single(&result, &DiagOptions::default());
    assert_eq!(report.persona, "player");
    assert_eq!(report.top_finding_id, "crash-in-plugin");
    assert_eq!(report.confidence, "confirmed");
    assert!(!report.healthy);
    assert!(report.verdict.contains("my_mod.dll"));
    let top = &report.findings[0];
    assert_eq!(top.attribution.side, "mod");
    assert_eq!(top.attribution.owner, "my_mod.dll");
    assert_eq!(top.attribution.proof, "strong-suspect");
    assert!(top.evidence.iter().any(|e| e.contains("Log cross-check: match")));
    assert!(top.actions[0].contains("Disable my_mod.dll first"));
    assert!(top.actions[0].contains("do not delete"));
    assert!(top.summary.contains("not final proof"));
    assert!(report.next_steps.len() <= 5);
    // Player suspect ranking: the faulting plugin is the strong suspect.
    assert_eq!(report.suspects[0].name, "my_mod.dll");
    assert_eq!(report.suspects[0].strength, "strong");
    assert!(report.suspects.iter().any(|s| s.name == "bad.dll" && s.strength == "skipped"));
    assert!(report.retest.iter().any(|r| r.contains("Disable my_mod.dll first")));
    assert!(report.findings.iter().any(|f| f.id == "plugins-skipped"));
    let text = render_diagnosis_text(&report);
    assert!(text.starts_with("re-log-triage diagnosis\n"));
    assert!(text.contains("Persona: player"));
    assert!(text.contains("Suspects (disable one at a time"));
    assert!(text.contains("Retest checklist:"));
    for ch in ['#', '*', '`'] {
        assert!(!text.contains(ch), "diagnosis text contains {ch}");
    }
    let html = render_diagnosis_html(&report);
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("my_mod.dll"));
    assert!(html.contains("Suspects"));
    assert!(!html.contains("https://"));
    // dump mismatch downgrades the cross-check on the same log/dump pair
    result.crash_dump.as_mut().unwrap().log_match = "mismatch".to_string();
    result.crash_dump.as_mut().unwrap().log_note = "test mismatch".to_string();
    let report2 = diagnose_single(&result, &DiagOptions::default());
    assert!(report2.findings.iter().any(|f| f.id == "dump-log-mismatch"));
}

#[test]
fn diagnose_author_mode_focuses_on_own_mod() {
    use re_log_triage_rs::diagnose::{diagnose_single, DiagOptions};
    let env = analyze_log("env_and_signals.log");
    let opts = DiagOptions { persona: "author".to_string(), mod_name: "bad".to_string(), ..Default::default() };
    let report = diagnose_single(&env, &opts);
    assert_eq!(report.persona, "author");
    assert_eq!(report.top_finding_id, "author-mod-not-loaded");
    assert!(report.verdict.starts_with("Your mod bad.dll was skipped"));
    assert_eq!(report.findings[0].attribution.side, "environment");
    assert!(report.suspects.is_empty());
    let path = fixture("env_and_signals.log");
    let with_dump = re_log_triage_rs::parser::analyze_file(&path, true, Some(&fixture("sample_crash.dmp")), &[]).unwrap();
    let opts2 = DiagOptions { persona: "author".to_string(), mod_name: "my_mod".to_string(), ..Default::default() };
    let report2 = diagnose_single(&with_dump, &opts2);
    assert_eq!(report2.top_finding_id, "crash-in-plugin");
    assert!(report2.verdict.starts_with("Your mod:"));
    assert!(report2.findings[0].summary.contains("mod side"));
}

#[test]
fn diagnose_failed_tests_failfast_and_regression() {
    use re_log_triage_rs::diagnose::{diagnose_compare, diagnose_single, DiagOptions};
    let before = analyze_log("rftest_before.log");
    let r = diagnose_single(&before, &DiagOptions::default());
    assert_eq!(r.top_finding_id, "tests-failed");
    assert_eq!(r.confidence, "confirmed");
    assert!(r.findings.iter().any(|f| f.id == "tests-pending-abrupt" && f.confidence == "likely"));
    assert!(r.missing_evidence.iter().any(|m| m.contains("Windows Application event log")));
    let after = analyze_log("rftest_after.log");
    let cmp = re_log_triage_rs::compare::compare_analyses(&after, &before); // reverse: Test A regresses
    let r2 = diagnose_compare(&cmp, &DiagOptions::default());
    assert_eq!(r2.top_finding_id, "test-regression");
    assert_eq!(r2.confidence, "confirmed");
    assert!(r2.verdict.contains("Test A"));
    assert!(r2.mode == "compare");
}

#[test]
fn diagnose_windows_events_confirm_failfast_and_finalizer() {
    use re_log_triage_rs::diagnose::{diagnose_single, DiagOptions};
    let xml = std::fs::read_to_string(fixture("windows_events_1923.xml")).unwrap();
    let events = re_log_triage_rs::win_events::parse_events_xml(&xml, true).unwrap();
    assert_eq!(events.len(), 2);
    let e1026 = events.iter().find(|e| e.event_id == 1026).unwrap();
    assert_eq!(e1026.provider, ".NET Runtime");
    assert!(e1026.stack.iter().any(|f| f.contains("GC.RunFinalizers")), "{:?}", e1026.stack);
    assert!(e1026.stack.iter().any(|f| f.contains("Internal_Finalize")));
    let e1000 = events.iter().find(|e| e.event_id == 1000).unwrap();
    assert_eq!(e1000.faulting_module, "coreclr.dll");
    assert_eq!(e1000.fault_offset, "0x3596cf");
    let end = re_log_triage_rs::win_events::parse_utc_timestamp("2026-12-18T11:42:03.857Z").unwrap();
    let matched = re_log_triage_rs::win_events::select_matching_events(&events, end, "re4", 5.0, 30.0);
    assert_eq!(matched.len(), 2);
    // Attach to a synthetic pending + abrupt log and diagnose.
    let log = concat!(
        "[2026-12-18 19:42:00.000] [REFramework] [info] Game name: re4\n",
        "[2026-12-18 19:42:01.000] [REFramework] [info] [rftest] csharp: PASS finalizing a released ManagedObject does not read unmapped native memory -- ok\n",
        "[2026-12-18 19:42:02.000] [REFramework] [info] [rftest] csharp: FAIL Callback(UpdateBehavior, Pre) fires -- pending: needs frames\n",
        "[2026-12-18 19:42:03.000] [REFramework] [info] [rftest] csharp: DONE pass=1 fail=1 skip=0\n"
    );
    let mut result = re_log_triage_rs::parser::analyze_bytes(log.as_bytes(), "1923.log", "", true);
    let attached = re_log_triage_rs::win_events::attach_windows_events(&mut result, &events, 5.0, Some(end), 30.0);
    assert_eq!(attached.len(), 2);
    assert!(result.warnings.iter().any(|w| w.contains("Windows event evidence: .NET Runtime 1026")));
    let report = diagnose_single(&result, &DiagOptions::default());
    let pending = report.findings.iter().find(|f| f.id == "tests-pending-abrupt").unwrap();
    assert_eq!(pending.confidence, "confirmed");
    let fin = report.findings.iter().find(|f| f.id == "managed-finalizer-crash").unwrap();
    assert_eq!(fin.confidence, "confirmed");
    assert!(fin.evidence.iter().any(|e| e.contains("managed frame: REFrameworkNET.ManagedObject.Internal_Finalize()")));
    assert_eq!(report.confidence, "confirmed");
    assert!(!report.missing_evidence.iter().any(|m| m.contains("Windows Application event log")));
}

#[test]
fn diagnose_healthy_clean_log() {
    use re_log_triage_rs::diagnose::{diagnose_single, render_diagnosis_text, DiagOptions};
    let log = concat!(
        "[2026-01-01 10:00:00.000] [REFramework] [info] Commit hash: abc123\n",
        "[2026-01-01 10:00:01.000] [REFramework] [info] Game name: re4\n",
        "[2026-01-01 10:00:02.000] [REFramework] [info] [rftest] api: PASS ok -- fine\n",
        "[2026-01-01 10:00:03.000] [REFramework] [info] [rftest] api: DONE pass=1 fail=0 skip=0\n",
        "[2026-01-01 10:00:04.000] [REFramework] [info] The game shuts down cleanly\n"
    );
    let result = re_log_triage_rs::parser::analyze_bytes(log.as_bytes(), "clean.log", "", true);
    let report = diagnose_single(&result, &DiagOptions::default());
    assert!(report.healthy, "{:?}", report.findings);
    assert_eq!(report.top_finding_id, "healthy");
    assert!(report.next_steps.is_empty());
    let text = render_diagnosis_text(&report);
    assert!(text.contains("Status: no problem detected"));
}

#[test]
fn diagnose_retest_confirms_disabled_plugin() {
    use re_log_triage_rs::diagnose::{diagnose_compare, DiagOptions};
    let before_log = concat!(
        "[2026-01-01 10:00:00.000] [REFramework] [info] Commit hash: abc123\n",
        "[2026-01-01 10:00:01.000] [REFramework] [info] Game name: re4\n",
        "[2026-01-01 10:00:02.000] [REFramework] [info] [PluginLoader] Loaded C:\\mods\\plugins\\evil.dll\n",
        "[2026-01-01 10:00:03.000] [REFramework] [error] Exception occurred: c0000005\n",
        "[2026-01-01 10:00:04.000] [REFramework] [error] Call stack:\n",
        "[2026-01-01 10:00:04.000] [REFramework] [error]   evil!crash() [TDB: evil.crash]\n",
        "[2026-01-01 10:00:04.000] [REFramework] [error]     evil.dll + 0x1000\n",
        "[2026-01-01 10:00:05.000] [REFramework] [error] Exception thrown in REMethodDefinition::invoke for evil.crash\n"
    );
    let after_log = concat!(
        "[2026-01-01 10:05:00.000] [REFramework] [info] Commit hash: abc123\n",
        "[2026-01-01 10:05:01.000] [REFramework] [info] Game name: re4\n",
        "[2026-01-01 10:05:02.000] [REFramework] [info] The game shuts down cleanly\n"
    );
    let before = re_log_triage_rs::parser::analyze_bytes(before_log.as_bytes(), "before.log", "", true);
    let after = re_log_triage_rs::parser::analyze_bytes(after_log.as_bytes(), "after.log", "", true);
    assert_eq!(before.fault_groups.len(), 1);
    assert!(after.fault_groups.is_empty());
    let cmp = re_log_triage_rs::compare::compare_analyses(&before, &after);
    let report = diagnose_compare(&cmp, &DiagOptions::default());
    assert_eq!(report.top_finding_id, "resolution-confirmed");
    assert_eq!(report.confidence, "confirmed");
    assert!(report.verdict.contains("evil.dll"));
    let top = report.findings.iter().find(|f| f.id == "resolution-confirmed").unwrap();
    assert_eq!(top.attribution.side, "mod");
    assert_eq!(top.attribution.owner, "evil.dll");
    assert!(top.evidence.iter().any(|e| e.contains("Plugins loaded before but not in the newer log: evil.dll")));
}

#[test]
fn ui_serves_page_and_diagnoses() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let (port, token, handle) = re_log_triage_rs::webui::spawn_test_server().unwrap();
    let request = |raw: &[u8]| -> (String, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.write_all(raw).unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head.lines().next().unwrap_or("").to_string();
        (status, body.to_string())
    };
    // Without the session token the page is refused; healthz stays open.
    let (status, _) = request(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    assert!(status.contains("403"), "{status}");
    let (status, body) = request(format!("GET /?token={token} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes());
    assert!(status.contains("200"), "{status}");
    assert!(body.contains("Auto-discovery") && body.contains("Summary analysis"));
    if let Some((pos, _)) = body.char_indices().find(|(_, c)| ('\u{4e00}'..='\u{9fff}').contains(c)) {
        let snippet: String = body[pos..].chars().take(90).collect();
        panic!("default English page contained CJK near: {snippet}");
    }
    assert!(body.contains("X-RLT-Token"));
    assert!(!body.contains("https://"));
    let (status, zh_body) = request(format!("GET /?token={token}&lang=zh HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes());
    assert!(status.contains("200"), "{status}");
    assert!(zh_body.contains("一键诊断"));
    assert!(zh_body.contains("汇总分析 Summary analysis"));
    let (status, body) = request(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    assert!(status.contains("200"));
    assert!(body.contains("\"ok\":true"));

    let post_raw = |extra_headers: &str, payload: &serde_json::Value| -> (String, serde_json::Value) {
        let body = payload.to_string();
        let raw = format!("POST /api/diagnose HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        let (status, out) = request(raw.as_bytes());
        (status, serde_json::from_str(&out).unwrap_or(serde_json::Value::Null))
    };
    let auth = format!("X-RLT-Token: {token}\r\n");
    let post = |payload: &serde_json::Value| -> (String, serde_json::Value) { post_raw(&auth, payload) };
    use base64::Engine;
    let log_text = std::fs::read_to_string(fixture("env_and_signals.log")).unwrap();
    let dump_b64 = base64::engine::general_purpose::STANDARD.encode(std::fs::read(fixture("sample_crash.dmp")).unwrap());
    // Auth / host / origin checks.
    let payload = serde_json::json!({"log": {"filename": "env_and_signals.log", "text": log_text}});
    let (status, data) = post_raw("", &payload);
    assert!(status.contains("403"), "{status} {data}");
    let (status, _) = post_raw(&format!("{auth}Origin: http://evil.example\r\n"), &payload);
    assert!(status.contains("403"));
    let bad_host = format!("POST /api/diagnose HTTP/1.1\r\nHost: evil.example\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{}", payload.to_string().len(), payload);
    let (status, _) = request(bad_host.as_bytes());
    assert!(status.contains("403"));
    // Normal player request with dump.
    let (status, data) = post(&serde_json::json!({
        "persona": "player",
        "log": {"filename": "../env_and_signals.log", "text": log_text},
        "dump": {"filename": "reframework_crash.dmp", "data_base64": dump_b64}
    }));
    assert!(status.contains("200"), "{status} {data}");
    assert_eq!(data["report"]["top_finding_id"], "crash-in-plugin");
    assert_eq!(data["report"]["persona"], "player");
    assert_eq!(data["report"]["suspects"][0]["name"], "my_mod.dll");
    assert!(data["html"].as_str().unwrap().contains("my_mod.dll"));
    assert!(data["report"].get("retest").is_some());
    // Summary analysis is returned in the same response for the in-page summary area.
    let facts = data["summary"]["facts"].as_array().unwrap();
    assert!(facts.iter().any(|f| f["label"].as_str().unwrap().contains("File") && f["value"].as_str().unwrap() == "env_and_signals.log"));
    assert!(facts.iter().any(|f| f["label"].as_str().unwrap().contains("Crash dump") && f["value"].as_str().unwrap().contains("my_mod.dll + 0x1234")));
    assert!(facts.iter().any(|f| f["label"].as_str().unwrap().contains("Tests")));
    assert!(data["summary_text"].as_str().unwrap().contains("REFramework log triage summary"));
    assert!(data["summary_text"].as_str().unwrap().contains("Faulting module: my_mod.dll + 0x1234"));
    // author mode with a skipped plugin
    let (status, data) = post(&serde_json::json!({
        "persona": "author", "mod": "bad",
        "log": {"filename": "env_and_signals.log", "text": log_text}
    }));
    assert!(status.contains("200"));
    assert_eq!(data["report"]["top_finding_id"], "author-mod-not-loaded");
    // dump only
    let (status, data) = post(&serde_json::json!({
        "dump": {"filename": "reframework_crash.dmp", "data_base64": base64::engine::general_purpose::STANDARD.encode(std::fs::read(fixture("sample_crash.dmp")).unwrap())}
    }));
    assert!(status.contains("200"));
    assert_eq!(data["report"]["mode"], "dump-only");
    assert!(data["summary"]["facts"].as_array().unwrap().iter().any(|f| f["label"].as_str().unwrap().contains("Crash dump")));
    // compare mode summary text is the comparison evidence card
    let (status, data) = post(&serde_json::json!({
        "log": {"filename": "rftest_after.log", "text": std::fs::read_to_string(fixture("rftest_after.log")).unwrap()},
        "before": {"filename": "rftest_before.log", "text": std::fs::read_to_string(fixture("rftest_before.log")).unwrap()}
    }));
    assert!(status.contains("200"));
    assert!(data["summary_text"].as_str().unwrap().starts_with("REFramework log comparison summary"));
    // invalid requests
    let (status, data) = post(&serde_json::json!({"persona": "player"}));
    assert!(status.contains("400"));
    assert!(data["error"].as_str().unwrap().contains("provide a log"));
    let (status, data) = post(&serde_json::json!({"log": {"filename": "x.log", "text": "hi"}, "dump": {"filename": "x.dmp", "data_base64": "not base64!!"}}));
    assert!(status.contains("400"));
    assert!(data["error"].as_str().unwrap().contains("base64"));
    let (status, _) = request(b"GET /missing HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    assert!(status.contains("404"));
    drop(handle);
}

#[test]
fn matrix_rows_summary_and_markdown() {
    use re_log_triage_rs::matrix::{build_matrix, render_matrix_html, render_matrix_markdown, render_matrix_summary, MatrixOptions};
    let paths = vec![
        fixture("rftest_before.log").to_string_lossy().into_owned(),
        fixture("rftest_after.log").to_string_lossy().into_owned(),
    ];
    let labels = vec!["before".to_string(), "after".to_string()];
    let opts = MatrixOptions { labels: &labels, sanitize: true, auto_dump: false, auto_bundle: false, events: None, event_window: 5.0 };
    let matrix = build_matrix(&paths, &opts).unwrap();
    assert_eq!(matrix.rows.len(), 2);
    assert_eq!(matrix.rows[0].label, "before");
    assert_eq!((matrix.rows[0].tests_passed, matrix.rows[0].tests_failed, matrix.rows[0].tests_pending), (2, 1, 1));
    assert_eq!((matrix.rows[1].tests_passed, matrix.rows[1].tests_failed, matrix.rows[1].tests_pending), (3, 1, 0));
    assert!(matrix.rows[0].suites.contains("csharp 2/1/0/1"));
    let summary = render_matrix_summary(&matrix);
    assert!(summary.starts_with("REFramework run matrix\n"));
    assert!(summary.contains("Run: before (rftest_before.log)"));
    assert!(summary.contains("Tests: 2 passed, 1 failed, 0 skipped, 1 pending [csharp 2/1/0/1]"));
    let md = render_matrix_markdown(&matrix, "test");
    assert!(md.starts_with("# REFramework Run Matrix\n"));
    assert!(md.contains("### before"));
    assert!(md.contains("- Failing / pending tests"));
    let html = render_matrix_html(&matrix, "test");
    assert!(html.contains("<h2>Run matrix</h2>"));
    assert!(html.contains("Run details"));
}

#[test]
fn matrix_issue_bundle_discovery() {
    use re_log_triage_rs::matrix::{build_matrix, render_matrix_markdown, MatrixOptions};
    let base = std::env::temp_dir().join("re-log-triage-matrix-tests").join(format!("run-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::copy(fixture("rftest_after.log"), base.join("re2_framework_log.txt")).unwrap();
    std::fs::copy(fixture("rftest_before.log"), base.join("re2_framework_log.prev.txt")).unwrap();
    std::fs::write(base.join("re2_fw_config.txt"), "Camera_Enabled=false\nFreeCam_Enabled=true\nEnabled_X_Enabled=TRUE\nCamera_FOV=81.0\n").unwrap();
    std::fs::write(base.join("reframework_revision.txt"), "\nRevision: abc123\nsecond\n").unwrap();
    std::fs::write(base.join("probe.json"), r#"{"calls":21,"done":true,"text":"C:\\Users\\alice\\x"}"#).unwrap();
    let paths = vec![base.to_string_lossy().into_owned()];
    let opts = MatrixOptions { labels: &[], sanitize: true, auto_dump: true, auto_bundle: true, events: None, event_window: 5.0 };
    let matrix = build_matrix(&paths, &opts).unwrap();
    let row = &matrix.rows[0];
    assert_eq!(row.label, base.file_name().unwrap().to_string_lossy());
    assert_eq!(row.prev_log, "re2_framework_log.prev.txt");
    assert!(row.prev_summary.contains("tests "));
    assert!(row.prev_summary.contains("new failures"));
    assert_eq!(row.config_summary, "4 setting(s), 2 set to true; enabled flags: FreeCam, Enabled_X");
    assert_eq!(row.revision_summary, "Revision: abc123");
    assert_eq!(row.sidecar_source, "probe.json");
    assert_eq!(row.sidecar.get("calls").and_then(|v| v.as_str()), Some("21"));
    assert_eq!(row.sidecar.get("done").and_then(|v| v.as_str()), Some("true"));
    assert!(row.sidecar.get("text").and_then(|v| v.as_str()).unwrap().contains("<USER>"));
    let md = render_matrix_markdown(&matrix, "test");
    assert!(md.contains("- Previous log (`re2_framework_log.prev.txt`):"));
    assert!(md.contains("- Config (`re2_fw_config.txt`): 4 setting(s)"));
    assert!(md.contains("- Sidecar (`probe.json`): calls=21"));
}

#[test]
fn summary_has_no_markdown_markers() {
    let r = analyze_log("env_and_signals.log");
    let text = re_log_triage_rs::render::render_analysis_summary(&r);
    assert!(text.starts_with("REFramework log triage summary\n"));
    for ch in ['#', '*', '`'] {
        assert!(!text.contains(ch), "summary contains {ch}");
    }
    assert!(text.contains("Block size definition: physical lines from the Call stack:"));
}

#[test]
fn infrastructure_components_are_never_disable_suspects() {
    use re_log_triage_rs::diagnose::{diagnose_single, is_known_infrastructure, DiagOptions, Suspect};
    for name in ["coreclr.dll", "Ijwhost.dll", "REFramework.NET.dll", "rftest_plugin.dll", "System.Private.CoreLib.dll", r"C:\Game\reframework\plugins\hostfxr.dll"] {
        assert!(is_known_infrastructure(name), "{name} should be infrastructure");
    }
    assert!(!is_known_infrastructure("my_mod.dll"));
    assert!(!is_known_infrastructure("audit_bad_plugin.dll"));
    let data = std::fs::read(fixture("sample_crash.dmp")).unwrap();
    let mut dump = re_log_triage_rs::minidump::parse_minidump_bytes(&data, "sample_crash.dmp", true).unwrap();
    let mut result = analyze_log("env_and_signals.log");
    re_log_triage_rs::minidump::correlate_log_and_dump(&mut result, &mut dump);
    result.crash_dump = Some(dump);
    let report = diagnose_single(&result, &DiagOptions::default());
    let helper = Suspect {
        name: "coreclr.dll".to_string(),
        kind: "infrastructure".to_string(),
        strength: "infrastructure".to_string(),
        reason: String::new(),
    };
    assert!(helper.is_infrastructure());
    for s in &report.suspects {
        if is_known_infrastructure(&s.name) {
            assert_eq!(s.strength, "infrastructure");
            assert_eq!(s.kind, "infrastructure");
            assert!(s.reason.contains("do not move out"));
        }
    }
    // my_mod.dll remains the strong suspect and contact routing points to the mod author.
    assert_eq!(report.suspects[0].name, "my_mod.dll");
    assert_eq!(report.contact.target, "mod_author");
    assert!(report.next_steps.iter().all(|s| !s.contains("Disable coreclr.dll")));
    assert!(report.retest.iter().any(|s| s.contains("do not delete")));
}

#[test]
fn no_tdb_frames_are_labelled() {
    use re_log_triage_rs::diagnose::{diagnose_single, DiagOptions};
    let r = analyze_log("global_no_tdb.log");
    let m = &r.fault_groups[0].method;
    assert!(m.contains("[nearest export, no TDB]"), "method was {m}");
    let report = diagnose_single(&r, &DiagOptions::default());
    let card = re_log_triage_rs::diagnose::render_ask_card(&report);
    assert!(card.contains("Contact:"));
    assert!(card.contains("Verdict:"));
    let zh_report = diagnose_single(&r, &DiagOptions { lang: re_log_triage_rs::i18n::Lang::Zh, ..Default::default() });
    let zh_card = re_log_triage_rs::diagnose::render_ask_card(&zh_report);
    assert!(zh_card.contains("该找谁 / Contact:"));
    assert!(zh_card.contains("结论 / Verdict:"));
}

#[test]
fn similar_actions_are_merged() {
    use re_log_triage_rs::diagnose::actions_similar;
    assert!(actions_similar(
        "Disable loaded mods one at a time and compare the new log against the old one.",
        "Disable loaded mods one at a time and compare the new log against the old log."
    ));
    assert!(!actions_similar(
        "Update GPU driver and Windows.",
        "Report the crash to the mod author with this dump."
    ));
}

#[test]
fn discover_finds_extra_scan_dirs() {
    use re_log_triage_rs::discover::discover_runs;
    let base = std::env::temp_dir().join("re-log-triage-discover-tests").join(format!("scan-{}", std::process::id()));
    let game = base.join("FakeGameFolder");
    std::fs::create_dir_all(&game).unwrap();
    std::fs::copy(fixture("env_and_signals.log"), game.join("re2_framework_log.txt")).unwrap();
    std::fs::copy(fixture("env_and_signals.log"), game.join("re2_framework_log.prev.txt")).unwrap();
    std::fs::copy(fixture("sample_crash.dmp"), game.join("reframework_crash.dmp")).unwrap();
    let runs = discover_runs(&[game.to_string_lossy().into_owned()]);
    let run = runs.iter().find(|r| r.game == "FakeGameFolder").expect("fake game folder discovered");
    assert!(run.log_path.ends_with("re2_framework_log.txt"));
    assert!(run.prev_log.is_some());
    assert!(run.dump.is_some());
    assert!(!run.log_modified.is_empty());
}

// ---------------- v0.17.1: CLI errors, binary input, --lang, ask_card ----------------

fn cli_output(args: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_re-log-triage"));
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run re-log-triage binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn has_cjk(text: &str) -> bool {
    text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
}

#[test]
fn cli_directory_input_is_reported_as_directory_not_missing() {
    let dir = std::env::temp_dir().join(format!("rlt_cli_dir_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dir_s = dir.to_string_lossy().to_string();
    let (code, _out, err) = cli_output(&["analyze", &dir_s], &[]);
    assert_eq!(code, 2);
    // Folders are accepted as run bundles; an empty folder reports that it has no log/dump.
    assert!(err.contains("has no REFramework log"), "stderr was: {err}");
    assert!(!err.contains("not found"), "directory must not be reported as not found: {err}");
    let missing = dir.join("missing.log");
    let (code2, _out2, err2) = cli_output(&["analyze", &missing.to_string_lossy()], &[]);
    assert_eq!(code2, 2);
    assert!(err2.contains("not found"), "stderr was: {err2}");
    assert_ne!(err, err2);
}

#[test]
fn cli_binary_file_gets_binary_signal() {
    let path = std::env::temp_dir().join(format!("rlt_cli_binary_{}.bin", std::process::id()));
    let mut bytes = vec![0u8; 4096];
    bytes[0] = b'M';
    bytes[1] = b'Z';
    bytes[2] = 0x90;
    std::fs::write(&path, &bytes).unwrap();
    let (code, out, err) = cli_output(&["analyze", &path.to_string_lossy(), "--summary"], &[]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("File looks binary (NUL bytes in the first 64 KB)"), "stdout was: {out}");
}

#[test]
fn cli_lang_en_diagnose_has_no_chinese() {
    let env_log = fixture("env_and_signals.log").to_string_lossy().to_string();
    let dump = fixture("sample_crash.dmp").to_string_lossy().to_string();
    let (code, out, err) = cli_output(&["--lang", "en", "diagnose", &env_log, "--dump", &dump], &[]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(!has_cjk(&out), "English output contained Chinese: {out}");
    assert!(out.contains("Verdict:") && out.contains("What to do:") && out.contains("Next steps:"));
    let run_log = fixture("rftest_run.log").to_string_lossy().to_string();
    let (code2, out2, _err2) = cli_output(&["diagnose", &run_log], &[]); // default is English
    assert_eq!(code2, 0);
    assert!(!has_cjk(&out2), "default (en) output contained Chinese: {out2}");
}

#[test]
fn cli_lang_zh_uses_chinese_labels_and_keeps_english_terms() {
    let env_log = fixture("env_and_signals.log").to_string_lossy().to_string();
    let dump = fixture("sample_crash.dmp").to_string_lossy().to_string();
    let (code, out, err) = cli_output(&["diagnose", &env_log, "--dump", &dump, "--lang", "zh"], &[]);
    assert_eq!(code, 0, "stderr: {err}");
    for needle in ["结论：", "置信度：", "该找谁：", "发现（", "证据：", "建议：", "下一步：", "复测清单："] {
        assert!(out.contains(needle), "zh output missing label {needle}: {out}");
    }
    for tech in ["plugin(s)", "crash dump", "confirmed", "my_mod.dll"] {
        assert!(out.contains(tech), "zh output should keep technical term {tech}: {out}");
    }
    for banned in ["What to do:", "Next steps:", "Verdict:", "Contact:"] {
        assert!(!out.contains(banned), "zh output still has English heading {banned}: {out}");
    }
    let run_log = fixture("rftest_run.log").to_string_lossy().to_string();
    let (code2, out2, _err2) = cli_output(&["diagnose", &run_log, "--lang", "zh"], &[]);
    assert_eq!(code2, 0);
    assert!(out2.contains("pending") && out2.contains("likely") && out2.contains("结论："), "zh run output: {out2}");
}

#[test]
fn cli_lang_invalid_and_env_fallback() {
    let log = fixture("rftest_run.log").to_string_lossy().to_string();
    let (code, _out, err) = cli_output(&["--lang", "fr", "diagnose", &log], &[]);
    assert_eq!(code, 2);
    assert!(err.contains("--lang must be en or zh"), "stderr was: {err}");
    let (code2, out2, _err2) = cli_output(&["diagnose", &log], &[("RE_LOG_TRIAGE_LANG", "zh")]);
    assert_eq!(code2, 0);
    assert!(out2.contains("结论：") && out2.contains("pending"), "env fallback zh output: {out2}");
    let (code3, _out3, err3) = cli_output(&["diagnose", &log], &[("RE_LOG_TRIAGE_LANG", "de")]);
    assert_eq!(code3, 2);
    assert!(err3.contains("--lang must be en or zh"), "stderr was: {err3}");
}

#[test]
fn ask_card_is_english_in_en_and_bilingual_in_zh() {
    use re_log_triage_rs::diagnose::{diagnose_single, render_ask_card, DiagOptions};
    use re_log_triage_rs::i18n::Lang;
    let data = std::fs::read(fixture("env_and_signals.log")).unwrap();
    let dump = std::fs::read(fixture("sample_crash.dmp")).unwrap();
    let mut dump_info = re_log_triage_rs::minidump::parse_minidump_bytes(&dump, "sample_crash.dmp", true).unwrap();
    let mut result = re_log_triage_rs::parser::analyze_bytes(&data, "env_and_signals.log", "", true);
    re_log_triage_rs::minidump::correlate_log_and_dump(&mut result, &mut dump_info);
    result.crash_dump = Some(dump_info);
    let en = diagnose_single(&result, &DiagOptions { lang: Lang::En, ..Default::default() });
    let card_en = render_ask_card(&en);
    assert!(!has_cjk(&card_en), "English ask card contained Chinese: {card_en}");
    assert!(card_en.contains("Verdict:") && card_en.contains("Contact:") && card_en.contains("Key evidence:"));
    let zh = diagnose_single(&result, &DiagOptions { lang: Lang::Zh, ..Default::default() });
    let card_zh = render_ask_card(&zh);
    assert!(card_zh.contains("结论 / Verdict:") && card_zh.contains("该找谁 / Contact:") && card_zh.contains("关键证据 / Key evidence:"));
    assert!(card_zh.contains("my_mod.dll") && card_zh.contains("plugin(s)"));
    let text_zh = re_log_triage_rs::diagnose::render_diagnosis_text(&zh);
    assert!(text_zh.contains("结论：") && text_zh.contains("建议：") && !text_zh.contains("Next steps:"));
}

#[test]
fn event_1000_conflict_with_dump_downgrades_to_possible() {
    use re_log_triage_rs::diagnose::{diagnose_single, DiagOptions};
    use re_log_triage_rs::models::WindowsEvent;
    let data = std::fs::read(fixture("env_and_signals.log")).unwrap();
    let dump = std::fs::read(fixture("sample_crash.dmp")).unwrap();
    let mut dump_info = re_log_triage_rs::minidump::parse_minidump_bytes(&dump, "sample_crash.dmp", true).unwrap();
    let mut result = re_log_triage_rs::parser::analyze_bytes(&data, "env_and_signals.log", "", true);
    re_log_triage_rs::minidump::correlate_log_and_dump(&mut result, &mut dump_info);
    result.crash_dump = Some(dump_info);
    let mut ev = WindowsEvent::default();
    ev.provider = "Application Error".to_string();
    ev.event_id = 1000;
    ev.application = "TestGame.exe".to_string();
    ev.faulting_module = "coreclr.dll".to_string();
    ev.fault_offset = "0x9999".to_string();
    ev.timestamp_utc = "2026-12-18T10:00:10Z".to_string();
    result.windows_events.push(ev);
    let report = diagnose_single(&result, &DiagOptions::default());
    let finding = report.findings.iter().find(|f| f.id == "windows-crash-event").expect("windows-crash-event finding");
    assert_eq!(finding.confidence, "possible", "conflicting Event 1000 must not stay confirmed");
    assert_eq!(finding.severity, "medium");
    assert!(finding.evidence.iter().any(|e| e.contains("conflicts with the crash dump")), "evidence: {:?}", finding.evidence);
    assert!(report.missing_evidence.iter().any(|m| m.contains("agree on the faulting module/offset")));
    // Matching Event 1000 stays confirmed.
    result.windows_events[0].faulting_module = "my_mod.dll".to_string();
    result.windows_events[0].fault_offset = "0x1234".to_string();
    let report2 = diagnose_single(&result, &DiagOptions::default());
    let finding2 = report2.findings.iter().find(|f| f.id == "windows-crash-event").unwrap();
    assert_eq!(finding2.confidence, "confirmed");
}

#[test]
fn config_diff_in_compare_and_diagnose() {
    let dir = std::env::temp_dir().join(format!("rlt_cli_cfg_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let before_cfg = dir.join("before_fw_config.txt");
    let after_cfg = dir.join("after_fw_config.txt");
    std::fs::write(&before_cfg, "# config\nCamera_Enabled=false\nVerboseLogging=false\n").unwrap();
    std::fs::write(&after_cfg, "Camera_Enabled=true\nVerboseLogging=false\nNewFlag=1\n").unwrap();
    let before_log = fixture("rftest_before.log").to_string_lossy().to_string();
    let after_log = fixture("rftest_after.log").to_string_lossy().to_string();
    let jpath = dir.join("compare.json");
    let (code, out, err) = cli_output(
        &["compare", &before_log, &after_log, "--before-config", &before_cfg.to_string_lossy(), "--after-config", &after_cfg.to_string_lossy(), "--summary", "--json", &jpath.to_string_lossy()],
        &[],
    );
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Config changes") && out.contains("Camera_Enabled") && out.contains("false -> true"), "summary: {out}");
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&jpath).unwrap()).unwrap();
    let changes = j["config_changes"].as_array().unwrap();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0]["key"], "Camera_Enabled");
    // diagnose in compare mode turns the diff into a finding
    let dpath = dir.join("diagnose.json");
    let (code2, out2, err2) = cli_output(
        &["diagnose", &after_log, "--before", &before_log, "--before-config", &before_cfg.to_string_lossy(), "--config", &after_cfg.to_string_lossy(), "--json", &dpath.to_string_lossy()],
        &[],
    );
    assert_eq!(code2, 0, "stderr: {err2}");
    let dj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&dpath).unwrap()).unwrap();
    let cf = dj["findings"].as_array().unwrap().iter().find(|f| f["id"] == "config-changes").expect("config-changes finding").clone();
    assert!(cf["evidence"].as_array().unwrap().iter().any(|e| e.as_str().unwrap_or("").contains("Camera_Enabled: false -> true")));
    assert!(out2.contains("re2_fw_config.txt"));
    // without config flags the JSON keeps no config_changes key (schema/golden unchanged)
    let jpath2 = dir.join("compare2.json");
    let (code3, _out3, _err3) = cli_output(&["compare", &before_log, &after_log, "--json", &jpath2.to_string_lossy()], &[]);
    assert_eq!(code3, 0);
    let j2: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&jpath2).unwrap()).unwrap();
    assert!(j2.get("config_changes").is_none());
}

#[test]
fn webui_api_config_diff_payload() {
    let before = std::fs::read_to_string(fixture("rftest_before.log")).unwrap();
    let after = std::fs::read_to_string(fixture("rftest_after.log")).unwrap();
    let payload = serde_json::json!({
        "persona": "player",
        "log": {"filename": "rftest_after.log", "text": after},
        "before": {"filename": "rftest_before.log", "text": before},
        "before_config": {"filename": "before_fw_config.txt", "text": "Camera_Enabled=false\nVerboseLogging=false\n"},
        "config_after": {"filename": "after_fw_config.txt", "text": "Camera_Enabled=true\nVerboseLogging=false\n"}
    });
    let data = re_log_triage_rs::webui::api_diagnose(&payload).expect("api diagnose with config diff");
    let findings = data["report"]["findings"].as_array().expect("findings");
    let cc = findings.iter().find(|f| f["id"] == "config-changes").expect("config-changes finding in UI API");
    assert!(cc["evidence"].as_array().unwrap().iter().any(|e| e.as_str().unwrap_or("").contains("Camera_Enabled: false -> true")));

    let one_sided = serde_json::json!({
        "log": {"filename": "rftest_after.log", "text": std::fs::read_to_string(fixture("rftest_after.log")).unwrap()},
        "before": {"filename": "rftest_before.log", "text": std::fs::read_to_string(fixture("rftest_before.log")).unwrap()},
        "before_config": {"filename": "before_fw_config.txt", "text": "Camera_Enabled=false\n"}
    });
    let err = re_log_triage_rs::webui::api_diagnose(&one_sided).unwrap_err();
    assert!(err.contains("both before_config and config_after"), "unexpected error: {err}");

    let no_before = serde_json::json!({
        "log": {"filename": "rftest_after.log", "text": std::fs::read_to_string(fixture("rftest_after.log")).unwrap()},
        "before_config": {"filename": "before_fw_config.txt", "text": "Camera_Enabled=false\n"},
        "config_after": {"filename": "after_fw_config.txt", "text": "Camera_Enabled=true\n"}
    });
    let err2 = re_log_triage_rs::webui::api_diagnose(&no_before).unwrap_err();
    assert!(err2.contains("older log"), "unexpected error: {err2}");
}
