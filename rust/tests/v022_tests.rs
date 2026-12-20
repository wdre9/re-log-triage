//! v0.22 tests: Wine/Proton +seh traces, auto-evidence bundles, timeline, new diagnosis rules,
//! parser robustness, GitHub comment posting.
use re_log_triage_rs::models::*;
use re_log_triage_rs::{bundle, compare, diagnose, parser, pr_card, win_events};
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("fixtures").join(name)
}

fn analyze(name: &str) -> AnalysisResult {
    parser::analyze_file(&fixture(name), true, None, &[]).expect("analyze fixture")
}

fn diag(r: &AnalysisResult) -> diagnose::DiagnosisReport {
    diagnose::diagnose_single(r, &diagnose::DiagOptions::default())
}

fn ids(rep: &diagnose::DiagnosisReport) -> Vec<String> {
    rep.findings.iter().map(|f| f.id.clone()).collect()
}

fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rlt_v022_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn new_rules_fire_on_fixtures_and_controls_stay_clean() {
    let gpu = analyze("gpu_device_lost.log");
    let rep = diag(&gpu);
    assert_eq!(rep.top_finding_id, "d3d-device-lost");
    assert_eq!(rep.confidence, "confirmed");
    assert_eq!(rep.contact.target, "environment");
    assert_eq!(rep.findings[0].attribution.side, "environment");

    let oom = diag(&analyze("oom.log"));
    assert_eq!(oom.top_finding_id, "out-of-memory");
    assert_eq!(oom.contact.target, "environment");

    let dup = analyze("plugin_duplicate.log");
    assert_eq!(dup.duplicate_plugins.len(), 1, "duplicate_plugins parsed");
    assert_eq!(dup.duplicate_plugins[0].name, "shared.dll");
    assert_eq!(dup.duplicate_plugins[0].paths.len(), 2);
    let dup_rep = diag(&dup);
    assert_eq!(dup_rep.top_finding_id, "plugin-duplicate");
    assert_eq!(dup_rep.contact.target, "environment");

    let third = diag(&analyze("third_party_module.log"));
    assert_eq!(third.top_finding_id, "third-party-module");
    assert_eq!(third.findings[0].attribution.side, "third-party");

    // Controls: unrelated logs must not trigger any of the new rules.
    let new_ids = [
        "d3d-device-lost",
        "gpu-driver-reset",
        "out-of-memory",
        "plugin-duplicate",
        "third-party-module",
        "wine-crash",
        "wine-exception-flood",
    ];
    for name in ["sample.log", "font_skipped.log", "job_restores.log", "env_and_signals.log"] {
        let rep = diag(&analyze(name));
        let got = ids(&rep);
        for id in new_ids {
            assert!(!got.contains(&id.to_string()), "{name} unexpectedly produced {id}");
        }
    }
}

#[test]
fn gpu_driver_reset_rule_from_windows_events() {
    let mut r = analyze("gpu_device_lost.log");
    let events = win_events::load_events_xml(&fixture("windows_events_tdr.xml"), true).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].provider, "Display");
    assert_eq!(events[0].event_id, 4101);
    assert!(win_events::is_gpu_event(&events[0]));
    // The event is at 2026-12-20T02:00:12.5Z; give an explicit UTC reference so the test is timezone-independent.
    let ref_utc = win_events::parse_utc_timestamp("2026-12-20T02:00:14Z").unwrap();
    let matched = win_events::attach_windows_events(&mut r, &events, 5.0, Some(ref_utc), 30.0);
    assert_eq!(matched.len(), 1, "Display 4101 must be selected by time window without an app name");
    let rep = diag(&r);
    let gpu = rep
        .findings
        .iter()
        .find(|f| f.id == "gpu-driver-reset")
        .expect("gpu-driver-reset finding");
    assert_eq!(gpu.confidence, "confirmed");
    assert!(gpu.evidence.iter().any(|e| e.contains("4101")));
    // Outside the window, the GPU event is ignored.
    let mut r2 = analyze("gpu_device_lost.log");
    let far = win_events::parse_utc_timestamp("2026-12-20T09:00:00Z").unwrap();
    assert!(win_events::attach_windows_events(&mut r2, &events, 5.0, Some(far), 30.0).is_empty());
    assert!(!ids(&diag(&r2)).contains(&"gpu-driver-reset".to_string()));
}

#[test]
fn wine_trace_autodetect_flood_and_crash() {
    let dir = tmp_dir("wine");
    let log = dir.join("re2_framework_log.txt");
    std::fs::write(
        &log,
        "[2026-12-20 10:00:00.000] [REFramework] [info] Game name: re4\n\
         [2026-12-20 10:00:01.000] [REFramework] [info] [ScriptState] Running script C:\\Games\\RE4\\reframework\\autorun\\test.lua\n\
         [2026-12-20 10:10:00.000] [REFramework] [info] The game shuts down cleanly\n",
    )
    .unwrap();
    let mut trace = String::new();
    for _ in 0..30 {
        trace.push_str("0024:trace:seh:dispatch_exception code=c0000005 flags=0 addr=00007FF600001010 ip=7ff600001010\n");
        trace.push_str("0024:trace:seh:dispatch_exception  rip=00007FF600001010 rcx=0000000000000001\n");
    }
    trace.push_str("0024:trace:seh:dispatch_exception code=c0000005 flags=0 addr=00000001401C85C2 ip=1401C85C2\n");
    trace.push_str("0024:trace:seh:dispatch_exception  info[0]=0000000000000000\n");
    trace.push_str("0024:trace:seh:dispatch_exception  info[1]=0000000000000042\n");
    trace.push_str("0024:trace:seh:dispatch_exception  rip=00000001401C85C2 rsp=0000000000A1E2F0 rcx=0000000000000000\n");
    trace.push_str("0024:warn:seh:virtual_unwind backtrace: 00000001401C85C2: L\"C:\\Games\\RE4\\re4.exe\" + 0x1c85c2.\n");
    trace.push_str("0024:warn:seh:virtual_unwind backtrace: 00007FFE12340000: L\"C:\\windows\\system32\\KERNEL32.dll\" + 0x1234.\n");
    std::fs::write(dir.join("wine_seh.log"), trace).unwrap();

    let r = parser::analyze_file(&log, true, None, &[]).unwrap();
    let w = r.wine_trace.as_ref().expect("wine_seh.log auto-attached");
    assert_eq!(w.total_dispatches, 31);
    assert_eq!(w.flood_groups.len(), 1);
    assert_eq!(w.flood_groups[0].count, 30);
    assert_eq!(w.flood_total, 30);
    assert_eq!(w.unwound_total, 1);
    assert_eq!(w.crash_events.len(), 1);
    assert_eq!(w.crash_events[0].backtrace[0], "re4.exe + 0x1c85c2");
    assert!(r.warnings.iter().any(|x| x.contains("repeat at the same address")));
    assert!(r.warnings.iter().any(|x| x.contains("unwound") && x.contains("re4.exe + 0x1c85c2")));

    let rep = diag(&r);
    assert_eq!(rep.top_finding_id, "wine-crash");
    assert_eq!(rep.confidence, "confirmed");
    assert_eq!(rep.contact.target, "environment");
    let flood = rep.findings.iter().find(|f| f.id == "wine-exception-flood").expect("flood finding");
    assert_eq!(flood.confidence, "info");
    assert!(flood.evidence.iter().any(|e| e.contains("x30")));

    // Comparison metrics only appear when a Wine trace is attached.
    let plain = analyze("sample.log");
    let cmp_no_wine = compare::compare_analyses(&plain, &plain);
    assert!(cmp_no_wine.metrics.iter().all(|m| !m.key.starts_with("wine_")));
    let cmp_wine = compare::compare_analyses(&r, &r);
    for key in ["wine_dispatches", "wine_flood_dispatches", "wine_unwound"] {
        assert!(cmp_wine.metrics.iter().any(|m| m.key == key), "missing metric {key}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ui_api_shows_wine_and_timeline_cards() {
    let mut trace = String::new();
    for _ in 0..25 {
        trace.push_str("0024:trace:seh:dispatch_exception code=c0000005 flags=0 addr=00007FF600001010 ip=7ff600001010\n");
    }
    trace.push_str("0024:trace:seh:dispatch_exception code=c0000005 flags=0 addr=00000001401C85C2 ip=1401C85C2\n");
    trace.push_str("0024:trace:seh:dispatch_exception  rip=00000001401C85C2 rcx=0000000000000000\n");
    trace.push_str("0024:warn:seh:virtual_unwind backtrace: 00000001401C85C2: L\"C:\\Games\\RE4\\re4.exe\" + 0x1c85c2.\n");
    let payload = serde_json::json!({
        "log": {"filename": "re2_framework_log.txt", "text": "[2026-12-20 10:00:00.000] [REFramework] [info] Game name: re4\n[2026-12-20 10:00:01.000] [REFramework] [info] [ScriptState] Running script C:\\Games\\RE4\\reframework\\autorun\\test.lua\n[2026-12-20 10:00:09.000] [REFramework] [info] The game shuts down cleanly\n"},
        "wine": {"filename": "wine_seh.log", "text": trace},
        "lang": "en"
    });
    let out = re_log_triage_rs::webui::api_diagnose(&payload).unwrap();
    assert_eq!(out["report"]["top_finding_id"], "wine-crash");
    assert!(out["report"]["timeline"].as_array().map(|a| !a.is_empty()).unwrap_or(false));
    let titles: Vec<&str> = out["summary"]["sections"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["title"].as_str())
        .collect();
    assert!(titles.iter().any(|t| t.contains("Timeline")), "timeline card missing: {titles:?}");
    assert!(titles.iter().any(|t| t.contains("Wine/Proton +seh")), "wine card missing: {titles:?}");
    let html = out["html"].as_str().unwrap();
    assert!(html.contains("Timeline (last changes before the end)"));
}

#[test]
fn timeline_in_report_text_and_html() {
    let r = analyze("sample.log");
    let rep = diag(&r);
    assert!(!rep.timeline.is_empty());
    let kinds: Vec<&str> = rep.timeline.iter().map(|e| e.kind.as_str()).collect();
    assert!(kinds.contains(&"script"));
    assert!(kinds.contains(&"exception"));
    let stamps: Vec<&str> = rep.timeline.iter().filter(|e| !e.timestamp.is_empty()).map(|e| e.timestamp.as_str()).collect();
    let mut sorted = stamps.clone();
    sorted.sort();
    assert_eq!(stamps, sorted, "timeline timestamps must be ascending");
    let text = diagnose::render_diagnosis_text(&rep);
    assert!(text.contains("Timeline (last changes before the end):"));
    assert!(text.contains("exception: c0000005 at deadbeef (Crash.method)"));
    let html = diagnose::render_diagnosis_html(&rep);
    assert!(html.contains("Timeline (last changes before the end)"));
    assert!(html.contains("exception"));
}

#[test]
fn bundle_resolves_companions_and_picks_matching_dump() {
    let dir = tmp_dir("bundle");
    std::fs::write(dir.join("re2_framework_log.txt"), std::fs::read(fixture("sample.log")).unwrap()).unwrap();
    std::fs::write(dir.join("re2_framework_log.prev.txt"), "old log\n").unwrap();
    std::fs::write(dir.join("re2_fw_config.txt"), "A=1\n").unwrap();
    std::fs::write(dir.join("re2_fw_config.prev.txt"), "A=0\n").unwrap();
    std::fs::write(dir.join("wine_seh.log"), "0024:trace:seh:dispatch_exception code=c0000005 flags=0 addr=00000001 ip=1\n").unwrap();
    std::fs::copy(fixture("sample_crash.dmp"), dir.join("reframework_crash.dmp")).unwrap();
    let b = bundle::resolve_input(&dir).unwrap();
    assert_eq!(b.log.as_deref(), Some(dir.join("re2_framework_log.txt").as_path()));
    assert!(b.prev_log.is_some());
    assert_eq!(b.dumps.len(), 1);
    assert!(b.config.is_some() && b.prev_config.is_some());
    assert!(b.wine.is_some());
    let desc = bundle::describe(&b, b.dumps.first().map(|p| p.as_path()));
    assert!(desc.iter().any(|l| l.contains("wine +seh trace")));

    // Auto-evidence on a single log sees the siblings too.
    let single = bundle::resolve_input(&dir.join("re2_framework_log.txt")).unwrap();
    assert!(single.dumps.len() == 1 && single.config.is_some() && single.wine.is_some());

    // Multiple dumps: an unparseable newer dump is skipped; the real dump is picked.
    let broken = dir.join("zzz_newer_broken.dmp");
    std::fs::write(&broken, b"not a minidump").unwrap();
    let log = analyze("sample.log");
    let dumps = vec![broken.clone(), fixture("sample_crash.dmp")];
    assert_eq!(bundle::pick_dump_for_log(&log, &dumps, true), Some(fixture("sample_crash.dmp")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn malformed_and_large_inputs_do_not_panic() {
    let long_line = format!("[2026-12-20 10:00:00.000] [REFramework] [error] {}", "A".repeat(400_000));
    let mut utf16 = vec![0xFF, 0xFE];
    for ch in "bad utf16".encode_utf16() {
        utf16.extend_from_slice(&ch.to_le_bytes());
    }
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"\x00\x01\x02garbage\x00\x00".to_vec(),
        long_line.into_bytes(),
        utf16,
        b"0024:trace:seh:virtual_unwind backtrace: garbage\n0024:trace:seh:dispatch_exception code=zzzz\n".to_vec(),
        b"MDMP\x93\xa7\x00\x00truncated".to_vec(),
    ];
    for data in &inputs {
        let r = parser::analyze_bytes(data, "x.log", "x.log", true);
        let rep = diag(&r);
        let _ = diagnose::render_diagnosis_text(&rep);
        let _ = diagnose::render_diagnosis_html(&rep);
        let _ = re_log_triage_rs::render_md::render_analysis_markdown(&r);
    }
    // Truncated / invalid dumps must return an error instead of panicking.
    assert!(re_log_triage_rs::minidump::parse_minidump_bytes(b"MDMP\x93\xa7\x00\x00truncated", "bad.dmp", true).is_err());

    let mut big = String::new();
    for i in 0..20_000 {
        big.push_str(&format!(
            "[2026-12-20 10:{:02}:{:02}.{:03}] [REFramework] [info] line {i} some log payload for parser throughput\n",
            (i / 600) % 60,
            (i / 10) % 60,
            i % 1000
        ));
    }
    let r = parser::analyze_bytes(big.as_bytes(), "big.log", "big.log", true);
    assert_eq!(r.meta.total_lines, 20_000);
    assert_eq!(r.meta.reframework_lines, 20_000);
}

#[test]
fn github_comment_parse_body_and_post_mock() {
    assert_eq!(
        pr_card::parse_issue_ref("wdre9/REFramework#1921").unwrap(),
        ("wdre9".to_string(), "REFramework".to_string(), 1921)
    );
    let (o, r, n) = pr_card::parse_issue_ref("https://github.com/wdre9/REFramework/pull/1921/").unwrap();
    assert_eq!((o.as_str(), r.as_str(), n), ("wdre9", "REFramework", 1921));
    let (_, _, n) = pr_card::parse_issue_ref("wdre9/REFramework/issues/1902").unwrap();
    assert_eq!(n, 1902);
    assert!(pr_card::parse_issue_ref("wdre9/REFramework").is_err());
    assert!(pr_card::parse_issue_ref("wdre9/REFramework#0").is_err());

    // The paste-ready comment body has no code fences and starts with the shared summary.
    let sample = fixture("sample.log").display().to_string();
    let checks: Vec<String> = pr_card::PR_CHECKS.iter().map(|s| s.to_string()).collect();
    let card = pr_card::build_pr_card(
        &[sample.clone(), sample.clone()],
        &["base".to_string(), "cand".to_string()],
        true,
        false,
        false,
        &checks,
    )
    .unwrap();
    let body = pr_card::render_pr_comment(&card, "test-version");
    assert!(body.contains("Ran the in-game suites"));
    assert!(body.contains("Checks:"));
    assert!(!body.contains("```"));

    // End-to-end POST through curl against a local mock HTTP server (skipped when curl is absent).
    if std::process::Command::new("curl").arg("--version").output().is_err() {
        eprintln!("curl not available; skipping live mock POST");
        return;
    }
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return String::new();
        };
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 4096];
        let head_end = loop {
            let n = match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return String::new(),
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let content_length = head
            .lines()
            .find_map(|l| l.to_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
            .unwrap_or(0);
        while buf.len() < head_end + content_length {
            let n = match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
        }
        let body_text = String::from_utf8_lossy(&buf[head_end..]).to_string();
        let response_body = r#"{"html_url":"https://github.com/wdre9/REFramework/issues/1921#issuecomment-1"}"#;
        let response = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            response_body.len(),
            response_body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        format!("{head}\n--BODY--\n{body_text}")
    });
    let url = pr_card::post_github_comment_at(
        &format!("http://{addr}"),
        "wdre9/REFramework",
        1921,
        &body,
        "test-token-123",
    )
    .unwrap();
    assert_eq!(url, "https://github.com/wdre9/REFramework/issues/1921#issuecomment-1");
    let seen = server.join().unwrap();
    let lower = seen.to_lowercase();
    assert!(seen.starts_with("POST /repos/wdre9/REFramework/issues/1921/comments HTTP/1.1"), "request line: {seen}");
    assert!(lower.contains("authorization: bearer test-token-123"));
    assert!(lower.contains("content-type: application/json"));
    let posted = seen.split("--BODY--").nth(1).unwrap_or("");
    assert!(posted.contains("Ran the in-game suites"), "POST body was not the rendered comment");
}
