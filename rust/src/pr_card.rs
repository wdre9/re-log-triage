//! One-command PR evidence card: compare (baseline -> latest candidate) + matrix evidence + check gate,
//! rendered as Markdown with a paste-ready PR comment, plus JSON.
use crate::check::{self, CheckResult};
use crate::compare;
use crate::matrix::{build_matrix, resolve_run_input, MatrixOptions};
use crate::models::{test_totals, AnalysisResult, ComparisonResult, MatrixResult};
use crate::parser;
use crate::render::{clip_detail, fmt_g};
use crate::{parser::fmt_commas, parser::format_hex};
use serde::{Deserialize, Serialize};

/// The gate a PR has to pass: no regressions, no weakened tests, no lost coverage, no test-run setup problems.
pub const PR_CHECKS: [&str; 6] = [
    "regression",
    "test-weakened",
    "skip-growth",
    "test-count-drop",
    "test-infra",
    "run-incomplete",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrCard {
    /// `ready` when every check passed, otherwise `not-ready`.
    pub verdict: String,
    pub checks_passed: bool,
    pub baseline: String,
    pub candidates: Vec<String>,
    /// Comparison baseline -> latest candidate.
    pub comparison: ComparisonResult,
    pub checks: CheckResult,
    /// Matrix over baseline + all candidates (the first row is the baseline for its evidence card).
    pub matrix: MatrixResult,
    pub notes: Vec<String>,
}

fn md_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn metric_value(v: Option<f64>) -> String {
    match v {
        Some(x) => fmt_g(x),
        None => "—".to_string(),
    }
}

fn metric_change(before: Option<f64>, after: Option<f64>, delta: Option<f64>, pct: Option<f64>) -> String {
    match (before, after, delta) {
        (Some(_), Some(_), Some(d)) => {
            let mut s = format!("{}{}", if d > 0.0 { "+" } else { "" }, fmt_g(d));
            if let Some(p) = pct {
                s.push_str(&format!(" ({}{:.1}%)", if p > 0.0 { "+" } else { "" }, p));
            }
            s
        }
        _ => "—".to_string(),
    }
}

fn analysis_at(path: &str, sanitize: bool, auto_dump: bool) -> Result<AnalysisResult, String> {
    let (log_path, dump_path) = resolve_run_input(path)?;
    parser::analyze_file(&log_path, sanitize, dump_path.as_deref().filter(|_| auto_dump), &[])
}

/// Builds the PR evidence card. `paths[0]` is the baseline; the remaining paths are candidates
/// (`paths[1..]`); the check gate compares the baseline with the latest candidate.
pub fn build_pr_card(
    paths: &[String],
    labels: &[String],
    sanitize: bool,
    auto_dump: bool,
    auto_bundle: bool,
    check_names: &[String],
) -> Result<PrCard, String> {
    if paths.len() < 2 {
        return Err("pr-card needs a baseline run and at least one candidate run".to_string());
    }
    for p in paths {
        let pp = std::path::Path::new(p);
        if !pp.exists() {
            return Err(format!("{p}: no such file or folder"));
        }
    }
    let opts = MatrixOptions {
        labels,
        sanitize,
        auto_dump,
        auto_bundle,
        events: None,
        event_window: 5.0,
    };
    let matrix = build_matrix(paths, &opts)?;
    let baseline_label = matrix.rows[0].label.clone();
    let candidates: Vec<String> = matrix.rows[1..].iter().map(|r| r.label.clone()).collect();

    let baseline = analysis_at(&paths[0], sanitize, auto_dump)?;
    let latest = analysis_at(&paths[paths.len() - 1], sanitize, auto_dump)?;
    let cmp = compare::compare_analyses(&baseline, &latest);
    let gate = check::evaluate_compare(&cmp, check_names)?;
    let mut notes: Vec<String> = Vec::new();
    if paths.len() > 2 {
        notes.push(format!(
            "The check gate compares the baseline with the latest candidate ({}); {} candidate run(s) are listed in the matrix.",
            candidates.last().cloned().unwrap_or_default(),
            candidates.len()
        ));
    }
    if matrix.evidence.is_none() {
        notes.push("No test results were found in these runs, so there is no test-transition evidence in the matrix part.".to_string());
    }
    Ok(PrCard {
        verdict: if gate.passed { "ready".to_string() } else { "not-ready".to_string() },
        checks_passed: gate.passed,
        baseline: baseline_label,
        candidates,
        comparison: cmp,
        checks: gate,
        matrix,
        notes,
    })
}

fn render_runs(card: &PrCard) -> Vec<String> {
    let mut out = vec!["## Runs (first = baseline)".to_string(), String::new()];
    for (i, row) in card.matrix.rows.iter().enumerate() {
        let role = if i == 0 {
            "baseline".to_string()
        } else if i == card.matrix.rows.len() - 1 {
            format!("candidate {}", i)
        } else {
            format!("candidate {}", i)
        };
        out.push(format!(
            "- **{}** (`{}`): game {}, TDB {}, {} dump(s), {} suppressed, tests {}/{}/{}  ·  REF core {}",
            row.label,
            role,
            if row.game.is_empty() { "?" } else { &row.game },
            if row.tdb_version.is_empty() { "?" } else { &row.tdb_version },
            row.dumps,
            row.suppressed,
            row.tests_passed,
            row.tests_failed,
            row.tests_skipped,
            if row.ref_commit.is_empty() { "unknown" } else { &row.ref_commit }
        ));
        if !row.test_anomalies.is_empty() {
            out.push(format!("  - test-run anomalies: {}", row.test_anomalies.join("; ")));
        }
    }
    out.push(String::new());
    out
}

fn render_metrics(card: &PrCard) -> Vec<String> {
    let mut out = vec!["## Metrics (baseline -> latest candidate)".to_string(), String::new()];
    out.push("| Metric | Baseline | Latest | Change |".to_string());
    out.push("|---|---:|---:|---:|".to_string());
    for m in &card.comparison.metrics {
        if m.before.is_none() && m.after.is_none() {
            continue;
        }
        out.push(format!(
            "| {} | {} | {} | {} |",
            md_cell(&m.label),
            metric_value(m.before),
            metric_value(m.after),
            metric_change(m.before, m.after, m.delta, m.delta_pct)
        ));
    }
    out.push(String::new());
    out
}

fn render_test_evidence(card: &PrCard) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Some(ev) = &card.matrix.evidence else {
        out.push("## Test transitions".to_string());
        out.push(String::new());
        out.push("No test results found in the runs; test transitions are unavailable.".to_string());
        out.push(String::new());
        return out;
    };
    let count = |o: &str| ev.tests.iter().filter(|t| t.outcome == o).count();
    out.push("## Test transitions".to_string());
    out.push(String::new());
    out.push(format!(
        "Outcomes: **{} red-to-green**, **{} regressed**, {} new-failure, {} still-failing, {} became-skip, {} skipped, {} unskipped-pass, {} added-pass, {} pass-pass, {} removed.",
        count("red-to-green"),
        count("regressed"),
        count("new-failure"),
        count("still-failing"),
        count("became-skip"),
        count("skipped"),
        count("unskipped-pass"),
        count("added-pass"),
        count("pass-pass"),
        count("removed")
    ));
    out.push(String::new());
    let interesting: Vec<_> = ev.tests.iter().filter(|t| t.outcome != "pass-pass").collect();
    if !interesting.is_empty() {
        out.push(format!(
            "| Test | Outcome | {} |",
            ev.rows.iter().map(|r| md_cell(r)).collect::<Vec<_>>().join(" | ")
        ));
        out.push(format!("|---|---|{}", "---|".repeat(ev.rows.len())));
        for t in interesting.iter().take(60) {
            let cells: Vec<String> = t
                .statuses
                .iter()
                .map(|s| if s.is_empty() { "—".to_string() } else { s.clone() })
                .collect();
            out.push(format!(
                "| {} / {} | {} | {} |",
                md_cell(&t.suite),
                md_cell(&t.name),
                t.outcome,
                cells.join(" | ")
            ));
        }
        if interesting.len() > 60 {
            out.push(format!("| … {} more in the JSON output | | |", fmt_commas(interesting.len() - 60)));
        }
        out.push(String::new());
    } else {
        out.push("No test changed status between the runs (only unchanged pass-pass / skipped tests).".to_string());
        out.push(String::new());
    }
    let red: Vec<_> = ev.tests.iter().filter(|t| t.outcome == "red-to-green").collect();
    if !red.is_empty() {
        out.push("**Red -> green:**".to_string());
        out.push(String::new());
        for t in red.iter().take(12) {
            out.push(format!(
                "- `{}` / `{}` — baseline: {}; latest: {}",
                t.suite,
                t.name,
                if t.baseline_detail.is_empty() { "FAIL".to_string() } else { clip_detail(&t.baseline_detail, 320) },
                if t.last_detail.is_empty() { "PASS".to_string() } else { clip_detail(&t.last_detail, 320) }
            ));
        }
        if red.len() > 12 {
            out.push(format!("- … {} more in the JSON output", fmt_commas(red.len() - 12)));
        }
        out.push(String::new());
    }
    let regressed: Vec<_> = ev.tests.iter().filter(|t| t.outcome == "regressed").collect();
    if !regressed.is_empty() {
        out.push("**Regressed:**".to_string());
        out.push(String::new());
        for t in regressed.iter().take(12) {
            out.push(format!(
                "- `{}` / `{}` — baseline: {}; latest: {}",
                t.suite,
                t.name,
                if t.baseline_detail.is_empty() { t.baseline.clone().unwrap_or_default() } else { clip_detail(&t.baseline_detail, 320) },
                if t.last_detail.is_empty() { "FAIL".to_string() } else { clip_detail(&t.last_detail, 320) }
            ));
        }
        out.push(String::new());
    }
    if !ev.flaky.is_empty() {
        out.push("**Flaky (same build, different status across runs):**".to_string());
        out.push(String::new());
        for f in &ev.flaky {
            out.push(format!("- {}", md_cell(f)));
        }
        out.push(String::new());
    }
    out.push("**Coverage:**".to_string());
    out.push(String::new());
    for c in &ev.coverage {
        out.push(format!("- game {} / TDB {}: {}", c.game, c.tdb, c.runs.join(", ")));
    }
    out.push(String::new());
    if !ev.notes.is_empty() {
        out.push("**Notes:**".to_string());
        out.push(String::new());
        for n in &ev.notes {
            out.push(format!("- {}", md_cell(n)));
        }
        out.push(String::new());
    }
    out
}

fn render_fault_groups(card: &PrCard) -> Vec<String> {
    let cmp = &card.comparison;
    let mut out: Vec<String> = Vec::new();
    if cmp.new_groups.is_empty() && cmp.removed_groups.is_empty() {
        return out;
    }
    out.push("## Fault group changes".to_string());
    out.push(String::new());
    for g in cmp.new_groups.iter().take(8) {
        out.push(format!(
            "- new: {} dump(s), {}, {}, RIP {}",
            g.after,
            g.kind,
            g.method,
            format_hex(&g.rip)
        ));
    }
    if cmp.new_groups.len() > 8 {
        out.push(format!("- … {} more new group(s) in the JSON output", cmp.new_groups.len() - 8));
    }
    for g in cmp.removed_groups.iter().take(8) {
        out.push(format!(
            "- gone: {} dump(s) -> 0, {}, {}, RIP {}",
            g.before,
            g.kind,
            g.method,
            format_hex(&g.rip)
        ));
    }
    if cmp.removed_groups.len() > 8 {
        out.push(format!("- … {} more removed group(s) in the JSON output", cmp.removed_groups.len() - 8));
    }
    out.push(String::new());
    out
}

fn render_paste_comment(card: &PrCard, version: &str) -> Vec<String> {
    let mut out = vec!["## Paste-ready PR comment".to_string(), String::new(), "```text".to_string()];
    let rows = &card.matrix.rows;
    let latest = rows.last().unwrap();
    let base = &rows[0];
    let label = |r: &crate::models::MatrixRow| -> String {
        format!(
            "`{}` ({}, TDB {})",
            r.label,
            if r.game.is_empty() { "game ?" } else { &r.game },
            if r.tdb_version.is_empty() { "?" } else { &r.tdb_version }
        )
    };
    out.push(format!(
        "Ran the in-game suites: baseline {} -> candidate {}.",
        label(base),
        label(latest)
    ));
    let failed: Vec<&str> = card.checks.conditions.iter().filter(|c| !c.passed).map(|c| c.name.as_str()).collect();
    if card.checks_passed {
        out.push(format!(
            "Checks: {}/{} passed ({}).",
            card.checks.conditions.len(),
            card.checks.conditions.len(),
            card.checks.conditions.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", ")
        ));
    } else {
        out.push(format!(
            "Checks: FAILED ({} of {}): {}.",
            failed.len(),
            card.checks.conditions.len(),
            failed.join(", ")
        ));
    }
    let (bp, bf, bs, _bpend, _) = test_totals(&card.comparison.before.test_suites);
    let (ap, af, asp, _apend, _) = test_totals(&card.comparison.after.test_suites);
    out.push(format!(
        "Tests: {} passed / {} failed / {} skipped -> {} passed / {} failed / {} skipped.",
        bp, bf, bs, ap, af, asp
    ));
    if let Some(ev) = &card.matrix.evidence {
        let red: Vec<String> = ev
            .tests
            .iter()
            .filter(|t| t.outcome == "red-to-green")
            .map(|t| format!("{}: {}", t.suite, t.name))
            .collect();
        if !red.is_empty() {
            out.push(format!("Red -> green: {}.", red.iter().take(5).cloned().collect::<Vec<_>>().join("; ")));
        }
        let regressed: Vec<String> = ev
            .tests
            .iter()
            .filter(|t| t.outcome == "regressed" || t.outcome == "new-failure")
            .map(|t| format!("{}: {}", t.suite, t.name))
            .collect();
        if !regressed.is_empty() {
            out.push(format!("Regressed / new failures: {}.", regressed.iter().take(5).cloned().collect::<Vec<_>>().join("; ")));
        }
    }
    let find_metric = |key: &str| card.comparison.metrics.iter().find(|m| m.key == key);
    let mut fault_bits: Vec<String> = Vec::new();
    if let Some(m) = find_metric("call_stack_total") {
        fault_bits.push(format!("call stack dumps {} -> {}", metric_value(m.before), metric_value(m.after)));
    }
    if let Some(m) = find_metric("suppressed_total") {
        fault_bits.push(format!(
            "suppressed repeats {} -> {}",
            metric_value(m.before),
            metric_value(m.after)
        ));
    }
    if let Some(m) = find_metric("fault_occurrences") {
        fault_bits.push(format!(
            "fault occurrences {} -> {}",
            metric_value(m.before),
            metric_value(m.after)
        ));
    }
    if !fault_bits.is_empty() {
        out.push(format!("Faults: {}.", fault_bits.join("; ")));
    }
    if let Some(ev) = &card.matrix.evidence {
        for n in ev.notes.iter().filter(|n| n.starts_with("TDB coverage")) {
            out.push(format!("Coverage note: {n}"));
        }
        if !ev.flaky.is_empty() {
            out.push(format!("Flaky: {}", ev.flaky.iter().take(3).cloned().collect::<Vec<_>>().join("; ")));
        }
    }
    for n in &card.notes {
        out.push(format!("Note: {n}"));
    }
    out.push(format!("(Generated by re-log-triage {version})"));
    out.push("```".to_string());
    out.push(String::new());
    out
}

pub fn render_pr_card_markdown(card: &PrCard, version: &str) -> String {
    let stamp = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let mut out: Vec<String> = Vec::new();
    out.push("# PR evidence card".to_string());
    out.push(String::new());
    out.push(format!("Generated by re-log-triage {version} at {stamp}"));
    out.push(String::new());
    let failed: usize = card.checks.conditions.iter().filter(|c| !c.passed).count();
    let total = card.checks.conditions.len();
    if card.checks_passed {
        out.push(format!("**Verdict: READY** — all {total} check(s) passed."));
    } else {
        out.push(format!("**Verdict: NOT READY** — {failed} of {total} check(s) failed."));
    }
    out.push(String::new());
    out.extend(render_runs(card));
    out.push("## Check gate (baseline -> latest candidate)".to_string());
    out.push(String::new());
    out.push("| Check | Result | Detail |".to_string());
    out.push("|---|---|---|".to_string());
    for c in &card.checks.conditions {
        out.push(format!(
            "| {} | {} | {} |",
            md_cell(&c.name),
            if c.passed { "PASS" } else { "**FAIL**" },
            md_cell(&c.detail)
        ));
    }
    out.push(String::new());
    out.extend(render_metrics(card));
    out.extend(render_test_evidence(card));
    out.extend(render_fault_groups(card));
    out.extend(render_paste_comment(card, version));
    format!("{}\n", out.join("\n").trim_end())
}

/// Comment body (without the Markdown code fence) used for `--github-comment owner/repo#N`.
pub fn render_pr_comment(card: &PrCard, version: &str) -> String {
    let lines = render_paste_comment(card, version);
    let body: Vec<String> = lines.into_iter().filter(|l| !l.trim_start().starts_with("```")).collect();
    format!("{}\n", body.join("\n").trim())
}

/// Parse `owner/repo#123` (also accepts `https://github.com/owner/repo/pull/123` or
/// `owner/repo/pull/123` / `owner/repo/issues/123`).
pub fn parse_issue_ref(input: &str) -> Result<(String, String, u64), String> {
    let text = input.trim().trim_end_matches('/');
    let (repo_part, num_part) = if let Some((a, b)) = text.rsplit_once('#') {
        (a, b)
    } else if let Some((a, b)) = text.rsplit_once("/pull/") {
        (a, b)
    } else if let Some((a, b)) = text.rsplit_once("/issues/") {
        (a, b)
    } else {
        return Err("--github-comment expects owner/repo#N (for example wdre9/REFramework#1921)".to_string());
    };
    let num: u64 = num_part
        .trim()
        .parse()
        .map_err(|_| format!("invalid comment/PR number '{num_part}'"))?;
    if num == 0 {
        return Err("comment/PR number must be positive".to_string());
    }
    let repo_part = repo_part
        .trim_start_matches("https://github.com/")
        .trim_start_matches("http://github.com/")
        .trim_end_matches('/');
    let mut parts = repo_part.split('/');
    let owner = parts.next().unwrap_or("").trim();
    let repo = parts.next().unwrap_or("").trim();
    if owner.is_empty() || repo.is_empty() || parts.next().is_some() {
        return Err(format!("invalid repository '{repo_part}', expected owner/repo"));
    }
    Ok((owner.to_string(), repo.to_string(), num))
}

fn curl_quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"").replace(['\r', '\n'], "")
}

/// Post a comment to `{api_base}/repos/{repo}/issues/{number}/comments` via `curl`.
/// The token is passed through curl's stdin config (`-K -`), never on the command line.
pub fn post_github_comment_at(api_base: &str, repo: &str, number: u64, body: &str, token: &str) -> Result<String, String> {
    if token.trim().is_empty() || token.contains(['\r', '\n']) {
        return Err("GitHub token is empty or contains a newline".to_string());
    }
    let url = format!("{}/repos/{}/issues/{}/comments", api_base.trim_end_matches('/'), repo, number);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let body_path = std::env::temp_dir().join(format!("rlt_gh_comment_{}_{}.json", std::process::id(), stamp));
    let payload = serde_json::json!({ "body": body }).to_string();
    std::fs::write(&body_path, payload).map_err(|e| format!("cannot write temp comment body: {e}"))?;
    let config = format!(
        "header = \"Authorization: Bearer {token}\"\nheader = \"Accept: application/vnd.github+json\"\nheader = \"X-GitHub-Api-Version: 2022-11-28\"\nheader = \"User-Agent: re-log-triage\"\nheader = \"Content-Type: application/json\"\nrequest = \"POST\"\nurl = \"{url}\"\ndata-binary = \"@{body}\"\n",
        token = curl_quote(token.trim()),
        url = curl_quote(&url),
        body = curl_quote(&body_path.display().to_string()),
    );
    use std::io::Write as _;
    let mut child = std::process::Command::new("curl")
        .args(["-sS", "--fail-with-body", "-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run curl (install curl or use --out and post manually): {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(config.as_bytes())
            .map_err(|e| format!("cannot write curl config: {e}"))?;
    }
    let out = child.wait_with_output().map_err(|e| format!("curl failed: {e}"))?;
    let _ = std::fs::remove_file(&body_path);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if !out.status.success() {
        let detail: String = stdout.trim().chars().take(300).collect();
        return Err(format!(
            "GitHub API request failed (curl exit {}): {}",
            out.status.code().unwrap_or(-1),
            detail
        ));
    }
    let value: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("GitHub API returned non-JSON ({e}): {}", stdout.trim().chars().take(200).collect::<String>()))?;
    Ok(value
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string())
}

/// Post using `https://api.github.com` (override with `RLT_GITHUB_API` only for tests/mocks).
pub fn post_github_comment(repo: &str, number: u64, body: &str, token: &str) -> Result<String, String> {
    let base = std::env::var("RLT_GITHUB_API").unwrap_or_else(|_| "https://api.github.com".to_string());
    post_github_comment_at(&base, repo, number, body, token)
}

/// Short stdout summary when `--out` writes the Markdown to a file.
pub fn render_pr_card_status(card: &PrCard) -> String {
    let failed: Vec<&str> = card.checks.conditions.iter().filter(|c| !c.passed).map(|c| c.name.as_str()).collect();
    if card.checks_passed {
        format!(
            "PR card: READY ({} check(s) passed; baseline {} -> {})\n",
            card.checks.conditions.len(),
            card.baseline,
            card.candidates.join(", ")
        )
    } else {
        format!(
            "PR card: NOT READY ({} failed: {}; baseline {} -> {})\n",
            failed.len(),
            failed.join(", "),
            card.baseline,
            card.candidates.join(", ")
        )
    }
}
