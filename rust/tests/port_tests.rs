//! Integration tests for the Rust rewrite (fixtures shared with the Python reference).
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("tests").join("fixtures").join(name)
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
fn summary_has_no_markdown_markers() {
    let r = analyze_log("env_and_signals.log");
    let text = re_log_triage_rs::render::render_analysis_summary(&r);
    assert!(text.starts_with("REFramework log triage summary\n"));
    for ch in ['#', '*', '`'] {
        assert!(!text.contains(ch), "summary contains {ch}");
    }
    assert!(text.contains("Block size definition: physical lines from the Call stack:"));
}
