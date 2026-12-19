//! Evidence-driven diagnosis: turn an analysis (or comparison) into ranked findings
//! with confidence levels, evidence links and concrete next steps.
use crate::models::*;
use crate::parser::{fmt_commas, format_hex, kind_label};
use crate::render::clip_detail;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Attribution {
    pub side: String,  // mod, reframework, game, system, third-party, environment, unknown
    pub owner: String, // plugin / module / method / script / ""
    pub proof: String, // fact, strong-suspect, suspect, unverified, info
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Suspect {
    pub name: String,
    pub kind: String,     // plugin, module, script
    pub strength: String, // strong, loaded, skipped
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct DiagOptions {
    pub persona: String, // "player" (default) or "author"
    pub mod_name: String,
}

impl Default for DiagOptions {
    fn default() -> Self {
        DiagOptions {
            persona: "player".to_string(),
            mod_name: String::new(),
        }
    }
}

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
    pub attribution: Attribution,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Contact {
    pub target: String, // reframework, mod_author, environment, test_or_mod_call, none
    pub label: String,
    pub owner: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosisReport {
    pub mode: String,
    pub persona: String,
    pub source: String,
    pub verdict: String,
    pub confidence: String,
    pub healthy: bool,
    pub top_finding_id: String,
    pub contact: Contact,
    pub findings: Vec<Finding>,
    pub suspects: Vec<Suspect>,
    pub missing_evidence: Vec<String>,
    pub next_steps: Vec<String>,
    pub retest: Vec<String>,
}

/// Runtime / REFramework-bundled components that must never be suggested for
/// "move out and disable": Ijwhost.dll, REFramework.NET.dll, rftest_plugin.dll,
/// coreclr.dll and friends.
pub fn is_known_infrastructure(name: &str) -> bool {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name).trim().to_lowercase();
    matches!(
        base.as_str(),
        "coreclr.dll"
            | "clrjit.dll"
            | "hostfxr.dll"
            | "hostpolicy.dll"
            | "ijwhost.dll"
            | "reframework.net.dll"
            | "rftest_plugin.dll"
            | "dinput8.dll"
            | "reframework.dll"
            | "mscordaccore.dll"
            | "mscordbi.dll"
            | "system.private.corelib.dll"
    ) || ((base.starts_with("system.") || base.starts_with("microsoft.")) && base.ends_with(".dll"))
}

impl Suspect {
    pub fn is_infrastructure(&self) -> bool {
        self.strength == "infrastructure"
    }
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
        attribution: Attribution::default(),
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

fn action_tokens(text: &str) -> std::collections::BTreeSet<String> {
    text.to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .filter(|w| w.len() > 2)
        .map(|w| w.to_string())
        .collect()
}

/// Two suggested actions are "the same" when most of their meaningful words overlap.
pub fn actions_similar(a: &str, b: &str) -> bool {
    let ta = action_tokens(a);
    let tb = action_tokens(b);
    if ta.is_empty() || tb.is_empty() {
        return a.trim().eq_ignore_ascii_case(b.trim());
    }
    let common = ta.intersection(&tb).count() as f64;
    let union = ta.union(&tb).count() as f64;
    common / union >= 0.55
}

/// Merge near-duplicate next steps (author mode previously repeated similar actions).
fn dedupe_actions(items: Vec<String>, limit: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let trimmed = item.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        if out.iter().any(|existing| actions_similar(existing, &trimmed)) {
            continue;
        }
        out.push(trimmed);
        if out.len() >= limit {
            break;
        }
    }
    out
}

fn route_contact(findings: &[Finding], healthy: bool) -> Contact {
    let mk = |target: &str, label: &str, owner: &str, reason: &str| Contact {
        target: target.to_string(),
        label: label.to_string(),
        owner: owner.to_string(),
        reason: reason.to_string(),
    };
    if healthy {
        return mk("none", "无需提交 issue / No issue needed", "", "未发现需要上报的问题");
    }
    // A confirmed managed finalizer crash in REFramework.NET/CoreCLR is a REFramework issue
    // even when a pending-test finding is also present.
    if let Some(f) = findings.iter().find(|f| f.id == "managed-finalizer-crash") {
        return mk(
            "reframework",
            "提交 REFramework issue / Report to REFramework",
            &f.attribution.owner,
            "Windows 事件 1026 显示 CoreCLR/REFramework.NET 终结器线程未处理异常崩溃",
        );
    }
    for f in findings {
        if confidence_rank(&f.confidence) == 0 {
            continue;
        }
        let owner = if f.attribution.owner.is_empty() {
            match f.id.as_str() {
                "invoke-errors" | "repeated-access-violation" | "global-exception" => f.title.clone(),
                _ => String::new(),
            }
        } else {
            f.attribution.owner.clone()
        };
        match f.id.as_str() {
            "crash-in-plugin" | "crash-in-game-folder-module" | "resolution-confirmed" => {
                return mk(
                    "mod_author",
                    "联系模组作者 / Contact the mod author",
                    &owner,
                    "证据指向该模组/插件（先禁用复测确认后再反馈作者）",
                );
            }
            "crash-in-reframework-core" | "windows-crash-event" => {
                return mk(
                    "reframework",
                    "提交 REFramework issue / Report to REFramework",
                    if owner.is_empty() { "REFramework core" } else { &owner },
                    "崩溃位于 REFramework 核心组件或缺少模组侧指向",
                );
            }
            "crash-in-third-party-module" | "crash-in-system-module" | "crash-in-game-exe"
            | "crash-unmapped-address" | "dump-log-mismatch" | "tests-pending-abrupt" => {
                return mk(
                    "environment",
                    "环境/驱动问题 / Environment or driver issue",
                    if owner.is_empty() { "" } else { &owner },
                    "优先检查显卡驱动、覆盖层、运行库、内存/超频或收集事件与 dump",
                );
            }
            "plugins-skipped" | "author-mod-not-loaded" | "author-mod-not-observed"
            | "log-level-filters-info" | "not-a-reframework-log" | "suite-counts-mismatch"
            | "dump-without-log-exception" | "context-rip-note" | "author-mod" => {
                return mk(
                    "environment",
                    "本地环境/日志问题 / Local setup or log issue",
                    &owner,
                    "先修复插件加载、日志级别或证据采集问题",
                );
            }
            "global-exception" | "invoke-errors" | "repeated-access-violation" | "tests-failed"
            | "test-regression" | "tests-pending" | "error-digest" => {
                return mk(
                    "test_or_mod_call",
                    "测试或模组调用错误 / Test or mod call error",
                    &owner,
                    "异常/失败由具体的模组调用或测试用例触发，按证据中的方法/用例定位",
                );
            }
            _ => {}
        }
    }
    mk("environment", "本地环境/日志问题 / Local setup or log issue", "", "证据不足，先补齐日志/事件/dump")
}

fn is_mod_match(f: &Finding, mod_name: &str) -> bool {
    !mod_name.is_empty()
        && (f.attribution.owner.to_lowercase().contains(&mod_name.to_lowercase())
            || f.title.to_lowercase().contains(&mod_name.to_lowercase()))
}

fn apply_persona_persona(
    persona: &str,
    mod_name: &str,
    findings: &mut [Finding],
    suspects: &[Suspect],
) {
    for f in findings.iter_mut() {
        if persona == "player" {
            match f.id.as_str() {
                "crash-in-plugin" => {
                    if f.attribution.owner.is_empty() {
                        f.attribution.owner = "plugin".to_string();
                    }
                    let owner = f.attribution.owner.clone();
                    f.title = format!("Leading suspect: REFramework plugin {owner} (the crash happened inside it)");
                    f.summary = format!(
                        "{} This is strong technical evidence, but it is not final proof until a disable-and-retry test confirms it; do not delete files yet.",
                        f.summary
                    );
                    let first = format!(
                        "Disable {owner} first by moving it out of the plugins folder (do not delete); reproduce once to see whether the crash disappears."
                    );
                    if f.actions.is_empty() {
                        f.actions.push(first);
                    } else {
                        f.actions[0] = first;
                    }
                }
                "crash-in-reframework-core" => {
                    if !f.actions.iter().any(|a| a.contains("bisect")) {
                        f.actions.push("If the crash disappears with all plugins disabled, enable plugins one at a time (bisect) to find the trigger.".to_string());
                    }
                }
                _ => {}
            }
        } else {
            // Author mode: frame mod-side findings as "your mod", not an REFramework crash.
            if is_mod_match(f, mod_name) && f.attribution.side == "mod" {
                if !f.title.starts_with("Your mod") {
                    f.title = format!("Your mod: {}", f.title);
                }
                if matches!(f.id.as_str(), "crash-in-plugin" | "invoke-errors" | "repeated-access-violation") {
                    if !f.summary.contains("mod side") {
                        f.summary = format!("This is on the mod side, not an REFramework crash. {}", f.summary);
                    }
                }
            }
        }
    }
    if persona == "player" {
        let _ = suspects;
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize(
    mode: &str,
    label: &str,
    persona: &str,
    mod_name: &str,
    mut findings: Vec<Finding>,
    suspects: Vec<Suspect>,
    missing: Vec<String>,
    retest: Vec<String>,
) -> DiagnosisReport {
    apply_persona_persona(persona, mod_name, &mut findings, &suspects);
    findings.sort_by(|a, b| {
        let ma = is_mod_match(a, mod_name);
        let mb = is_mod_match(b, mod_name);
        (mb, confidence_rank(&b.confidence), severity_rank(&b.severity))
            .cmp(&(ma, confidence_rank(&a.confidence), severity_rank(&a.severity)))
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
    let next_steps = dedupe_actions(actions, 5);
    let contact = route_contact(&findings, healthy);
    DiagnosisReport {
        mode: mode.to_string(),
        persona: persona.to_string(),
        source: label.to_string(),
        verdict,
        confidence,
        healthy,
        top_finding_id: top_id,
        contact,
        findings,
        suspects,
        missing_evidence: dedupe(missing, 6),
        next_steps,
        retest: dedupe(retest, 6),
    }
}

/// Assign side / owner / proof to each finding (evidence discipline).
fn annotate(result: &AnalysisResult, findings: &mut [Finding], mod_name: &str) {
    let _ = mod_name;
    for f in findings.iter_mut() {
        let mut attr = match f.id.as_str() {
            "crash-in-plugin" | "crash-in-game-folder-module" => Attribution {
                side: "mod".to_string(),
                owner: result.crash_dump.as_ref().map(|d| d.faulting_module.clone()).unwrap_or_default(),
                proof: "strong-suspect".to_string(),
            },
            "crash-in-reframework-core" => Attribution {
                side: "reframework".to_string(),
                owner: "REFramework core (dinput8.dll)".to_string(),
                proof: if result.crash_dump.as_ref().map(|d| d.log_match == "match").unwrap_or(false) {
                    "fact".to_string()
                } else {
                    "strong-suspect".to_string()
                },
            },
            "crash-in-game-exe" => Attribution {
                side: "game".to_string(),
                owner: result.crash_dump.as_ref().map(|d| d.faulting_module.clone()).unwrap_or_default(),
                proof: "strong-suspect".to_string(),
            },
            "crash-in-third-party-module" => Attribution {
                side: "third-party".to_string(),
                owner: result.crash_dump.as_ref().map(|d| d.faulting_module.clone()).unwrap_or_default(),
                proof: "strong-suspect".to_string(),
            },
            "crash-in-system-module" => Attribution {
                side: "system".to_string(),
                owner: result.crash_dump.as_ref().map(|d| d.faulting_module.clone()).unwrap_or_default(),
                proof: "suspect".to_string(),
            },
            "crash-unmapped-address" | "dump-log-mismatch" => Attribution {
                side: "unknown".to_string(),
                owner: String::new(),
                proof: "suspect".to_string(),
            },
            "global-exception" => {
                let last = result.global_exceptions.last();
                let lower = last.map(|e| e.module_path.to_lowercase()).unwrap_or_default();
                let owner = if lower.contains("\\reframework\\plugins\\") {
                    last.map(|e| e.module_path.rsplit(['\\', '/']).next().unwrap_or("").to_string()).unwrap_or_default()
                } else {
                    last.map(|e| e.method.clone()).unwrap_or_default()
                };
                let side = if lower.contains("\\reframework\\plugins\\") { "mod" } else { "unknown" };
                Attribution { side: side.to_string(), owner, proof: "fact".to_string() }
            }
            "invoke-errors" | "repeated-access-violation" => {
                let owner = ordered_counts(&result.invoke_error_methods).first().map(|(m, _)| m.clone()).unwrap_or_default();
                Attribution { side: "mod".to_string(), owner, proof: "suspect".to_string() }
            }
            "invoke-errors-test" => Attribution {
                side: "mod".to_string(),
                owner: ordered_counts(&result.invoke_error_methods).first().map(|(m, _)| m.clone()).unwrap_or_default(),
                proof: "info".to_string(),
            },
            "plugins-skipped" | "author-mod-not-loaded" => {
                let names: Vec<String> = result.environment.plugins.iter().filter(|p| p.status == "skipped").map(|p| p.name.clone()).collect();
                Attribution { side: "environment".to_string(), owner: names.join(", "), proof: "fact".to_string() }
            }
            "managed-finalizer-crash" | "windows-crash-event" => Attribution {
                side: "reframework".to_string(),
                owner: "managed (.NET) finalizer / CoreCLR".to_string(),
                proof: "fact".to_string(),
            },
            _ => Attribution::default(),
        };
        if attr.proof.is_empty() {
            attr.proof = match f.confidence.as_str() {
                "confirmed" => "fact",
                "likely" => "strong-suspect",
                "possible" => "suspect",
                "info" => "info",
                _ => "unverified",
            }.to_string();
        }
        if attr.side.is_empty() {
            attr.side = "unknown".to_string();
        }
        f.attribution = attr;
    }
}

fn build_suspects(result: &AnalysisResult, events_present: bool) -> Vec<Suspect> {
    let mut out: Vec<Suspect> = Vec::new();
    let mut add = |mut s: Suspect| {
        // Runtime / REFramework-bundled components (coreclr.dll, Ijwhost.dll,
        // REFramework.NET.dll, rftest_plugin.dll, ...) are never "loaded plugins"
        // a player should move out: keep them as infrastructure notes.
        if s.kind == "plugin" && is_known_infrastructure(&s.name) {
            s.reason = format!(
                "REFramework/runtime core component — do not move out (核心组件，勿移出); {}",
                s.reason
            );
            s.kind = "infrastructure".to_string();
            s.strength = "infrastructure".to_string();
        }
        if !s.name.is_empty() && !out.iter().any(|x| x.name.eq_ignore_ascii_case(&s.name)) {
            out.push(s);
        }
    };
    let dump = result.crash_dump.as_ref();
    let managed: String = result
        .windows_events
        .iter()
        .filter(|e| e.provider == ".NET Runtime")
        .flat_map(|e| e.stack.clone())
        .collect::<Vec<_>>()
        .join(" | ")
        .to_lowercase();
    if let Some(d) = dump {
        match d.faulting_category.as_str() {
            "plugin" | "game_dir" => add(Suspect {
                name: d.faulting_module.clone(),
                kind: "plugin".to_string(),
                strength: "strong".to_string(),
                reason: format!(
                    "faulting module in the crash dump is this {} (+{})",
                    dump_category_label(&d.faulting_category),
                    d.faulting_module_offset
                ),
            }),
            "other" | "third-party" => add(Suspect {
                name: d.faulting_module.clone(),
                kind: "module".to_string(),
                strength: "strong".to_string(),
                reason: format!("faulting module in the crash dump (+{})", d.faulting_module_offset),
            }),
            _ => {}
        }
    }
    if events_present {
        for e in &result.windows_events {
            if e.event_id == 1000 && !e.faulting_module.is_empty()
                && !e.faulting_module.eq_ignore_ascii_case("dinput8.dll")
            {
                let lower = e.faulting_module.to_lowercase();
                if !lower.contains("windows\\system32") && !lower.starts_with("ntdll") && !lower.starts_with("kernel") {
                    add(Suspect {
                        name: e.faulting_module.clone(),
                        kind: "plugin".to_string(),
                        strength: "strong".to_string(),
                        reason: format!("faulting module in Windows Application Error 1000 (+{})", e.fault_offset),
                    });
                }
            }
        }
    }
    // Managed stack frames naming a loaded plugin stem are strong suspects.
    for p in &result.environment.plugins {
        if p.status != "loaded" {
            continue;
        }
        let stem = p.name.trim_end_matches(".dll").trim_end_matches(".DLL").to_lowercase();
        if stem.len() >= 4 && managed.contains(&stem) {
            add(Suspect {
                name: p.name.clone(),
                kind: "plugin".to_string(),
                strength: "strong".to_string(),
                reason: "a managed stack frame in Windows Event 1026 names this plugin".to_string(),
            });
        }
    }
    for p in &result.environment.plugins {
        if p.status == "loaded" {
            add(Suspect {
                name: p.name.clone(),
                kind: "plugin".to_string(),
                strength: "loaded".to_string(),
                reason: "loaded at startup (no direct crash evidence)".to_string(),
            });
        }
    }
    if let Some(d) = dump {
        for name in &d.plugins {
            add(Suspect {
                name: name.clone(),
                kind: "plugin".to_string(),
                strength: "loaded".to_string(),
                reason: "loaded in the crash dump (no direct fault evidence)".to_string(),
            });
        }
    }
    for s in &result.scripts {
        add(Suspect {
            name: s.path.clone(),
            kind: "script".to_string(),
            strength: "loaded".to_string(),
            reason: format!("Lua script observed at runtime ({} load(s), no direct crash evidence)", s.loads),
        });
    }
    for p in &result.environment.plugins {
        if p.status == "skipped" {
            add(Suspect {
                name: p.name.clone(),
                kind: "plugin".to_string(),
                strength: "skipped".to_string(),
                reason: format!("skipped while loading: {}", if p.detail.is_empty() { "no reason logged" } else { &p.detail }),
            });
        }
    }
    // Order: strong, loaded, skipped, infrastructure last.
    let rank = |s: &str| match s {
        "strong" => 0,
        "loaded" => 1,
        "skipped" => 2,
        _ => 3,
    };
    out.sort_by(|a, b| (rank(&a.strength), a.name.to_lowercase()).cmp(&(rank(&b.strength), b.name.to_lowercase())));
    out.truncate(12);
    out
}

fn retest_steps(result: &AnalysisResult, persona: &str, mod_name: &str, suspects: &[Suspect]) -> Vec<String> {
    let mut steps: Vec<String> = Vec::new();
    if persona == "author" {
        if !mod_name.is_empty() {
            steps.push(format!("Re-run the same scenario with '{mod_name}' enabled and info/debug logging on."));
        }
        steps.push("If the problem reproduces, collect the info-level log and (for crashes) the dump from the same run.".to_string());
        if result.crash_dump.is_some() {
            steps.push("Symbolicate the dump for your plugin (PDB/symbol server + minidump-stackwalk) to map the offset to a function.".to_string());
        }
        steps.push("Use re-log-triage diagnose new_log --before old_log after each fix attempt to confirm the finding disappears.".to_string());
        return steps;
    }
    let actionable: Vec<&Suspect> = suspects.iter().filter(|s| s.strength != "infrastructure").collect();
    let infra: Vec<&Suspect> = suspects.iter().filter(|s| s.strength == "infrastructure").collect();
    if let Some(top) = actionable.iter().find(|s| s.strength == "strong") {
        steps.push(format!(
            "Disable {} first by moving it out of the mod folder (do not delete; the UI backs it up and can restore it), reproduce once, then re-run diagnose (desktop: re-log-triage diagnose new_log --before old_log) to confirm.",
            top.name
        ));
    }
    if !actionable.is_empty() && !actionable.iter().any(|s| s.strength == "strong") {
        steps.push("Disable loaded mods one at a time (most recently added first), reproduce after each change, and compare the new log against the old one with diagnose --before.".to_string());
    }
    if result.crash_dump.is_none() && actionable.iter().any(|s| s.strength == "strong") {
        steps.push("Keep the crash dump and a log from the same run together when reporting the issue.".to_string());
    } else if result.crash_dump.is_some() && result.windows_events.is_empty() {
        steps.push("When a crash happens again, export Windows Application events (Event 1026/1000) around the crash time and pass --events-xml.".to_string());
    }
    if !infra.is_empty() {
        let names: Vec<&str> = infra.iter().map(|s| s.name.as_str()).collect();
        steps.push(format!(
            "Do not move out core components (核心组件，勿移出): {}.",
            names.join(", ")
        ));
    }
    if steps.is_empty() && !infra.is_empty() {
        // Only infrastructure entries: nothing should be disabled.
        steps.push("No user plugin is identifiable; core components stay untouched. If a problem appears later, re-run diagnose with a fresh log.".to_string());
    }
    if steps.is_empty() {
        steps.push("Nothing to disable; if a problem appears later, re-run diagnose with a fresh log.".to_string());
    }
    dedupe_actions(steps, 6)
}

fn single_findings(result: &AnalysisResult, opts: &DiagOptions) -> (Vec<Finding>, Vec<String>) {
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
                "plugin" if is_known_infrastructure(&dump.faulting_module) => {
                    // Ijwhost.dll, REFramework.NET.dll, coreclr.dll, ... are
                    // bundled runtime components, not user plugins to disable.
                    has_major = true;
                    let module = dump.faulting_module.rsplit(['\\', '/']).next().unwrap_or(&dump.faulting_module).to_string();
                    f.push(finding(
                        "crash-in-reframework-core",
                        format!("Crash inside REFramework/runtime component {module}"),
                        "crash",
                        if matched { "confirmed" } else { "likely" },
                        "high",
                        format!(
                            "The exception happened inside {module} at +{}, which is a runtime/REFramework core component (do not move it out). It is usually triggered by a caller or a mod passing bad data.",
                            dump.faulting_module_offset
                        ),
                        evidence,
                        vec![
                            format!("Do not move out {module}: it ships with REFramework/.NET and is required."),
                            "Update REFramework to the latest build matching this game version and repair/reinstall the .NET Desktop Runtime, then reproduce.".to_string(),
                            "Disable recently added mods or mods that use .NET finalizers/resources one at a time to find the caller.".to_string(),
                            "If reproducible on the latest build, attach this dump, log and Windows events (1026/1000) to a REFramework issue.".to_string(),
                        ],
                    ));
                }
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
                let confirmed_by_events = !result.windows_events.is_empty();
                if confirmed_by_events {
                    for e in &result.windows_events {
                        evidence.push(crate::win_events::describe_event(e));
                    }
                } else {
                    missing.push("Windows Application event log (.NET Runtime 1026 / Application Error 1000) around the end of this session".to_string());
                }
                missing.push("Crash dump from the failing run, if one was written".to_string());
                f.push(finding(
                    "tests-pending-abrupt",
                    format!("{pending_t} unresolved pending test(s) with no clean shutdown: possible abrupt termination"),
                    "tests",
                    if confirmed_by_events { "confirmed" } else { "likely" },
                    "high",
                    if confirmed_by_events {
                        "Tests stayed pending and the log has no clean shutdown line; the attached Windows event evidence confirms an abrupt termination (unhandled .NET/CoreCLR exception)."
                    } else {
                        "Tests stayed pending and the log has no clean shutdown line. The process was probably terminated abruptly (for example a silent CoreCLR failfast in a finalizer)."
                    },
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

    // ---- Windows event evidence ----
    if !result.windows_events.is_empty() {
        let finalizer = result.windows_events.iter().any(|e| {
            e.provider == ".NET Runtime"
                && e.stack.iter().any(|fr| fr.contains("GC.RunFinalizers") || fr.contains("Internal_Finalize") || fr.contains("Finalize"))
        });
        let mut evidence: Vec<String> = result
            .windows_events
            .iter()
            .map(crate::win_events::describe_event)
            .collect();
        for e in &result.windows_events {
            for fr in e.stack.iter().take(5) {
                evidence.push(format!("managed frame: {}", fr.replace('*', "").replace('`', "'")));
            }
        }
        if let Some(d) = &result.crash_dump {
            if let Some(e) = result.windows_events.iter().find(|e| e.event_id == 1000) {
                if !e.faulting_module.is_empty()
                    && e.faulting_module.eq_ignore_ascii_case(&d.faulting_module)
                    && e.fault_offset == d.faulting_module_offset
                {
                    evidence.push(format!(
                        "Windows Event 1000 matches the crash dump faulting module {} + {}.",
                        d.faulting_module, d.faulting_module_offset
                    ));
                }
            }
        }
        if finalizer {
            has_major = true;
            f.push(finding(
                "managed-finalizer-crash",
                "Managed finalizer crash confirmed by Windows Event 1026",
                "crash",
                "confirmed",
                "high",
                "Windows Event 1026 shows an unhandled .NET exception on the GC finalizer thread (GC.RunFinalizers / Internal_Finalize). A managed object's finalizer threw, which usually points at a .NET mod/plugin object lifetime problem.",
                evidence,
                vec![
                    "Check .NET mods/plugins for finalizers or for objects finalized after their native side was released (REFramework.NET ManagedObject lifetime).".to_string(),
                    "Disable the .NET mod/plugin recently added (or named in the managed frames) and retry.".to_string(),
                    "Send the dump, log and Windows events to the mod author.".to_string(),
                ],
            ));
        } else if result.windows_events.iter().any(|e| e.provider == ".NET Runtime" || e.event_id == 1000) {
            has_major = true;
            f.push(finding(
                "windows-crash-event",
                "Windows crash event matched the end of this log",
                "crash",
                "confirmed",
                "high",
                "Windows Application events (1026/1000) were written for this application around the end of the log.",
                evidence,
                vec![
                    "Inspect the faulting module and managed stack above; disable the owning mod/plugin and retry.".to_string(),
                    "Attach the events with --events-xml when sharing the report.".to_string(),
                ],
            ));
        }
    }

    // ---- Knowledge rules: repeated call-path exceptions (mod-side pattern) ----
    if result.invoke_errors >= 3 && !tests_all_green {
        let top_methods = ordered_counts(&result.invoke_error_methods);
        let mut evidence: Vec<String> = Vec::new();
        for (m, c) in top_methods.iter().take(3) {
            evidence.push(format!("{c}x {m}"));
        }
        if let Some(g) = result.fault_groups.first() {
            for fr in g.sample_frames.iter().take(3) {
                evidence.push(format!("frame: {fr}"));
            }
        }
        let owner = top_methods.first().map(|(m, _)| m.clone()).unwrap_or_default();
        f.push(finding(
            "repeated-access-violation",
            format!("Repeated exceptions in the same call path (mod-side pattern): {owner}"),
            "crash",
            "likely",
            "medium",
            "Repeated access violations in the same call path usually mean an invalid argument passed to an API (for example a wrong, wrong-type or already-released 'this' userdata), not a rendering or font problem. Treat it as a mod-side call-site issue to verify.",
            evidence,
            vec![
                "Check the value passed as self/this at the top call site: it must be a valid, still-alive userdata/object of the expected type.".to_string(),
                "Log or print argument types before the call and guard nil/released objects.".to_string(),
                "If it started after a REFramework update, compare the API signature and behaviour between versions.".to_string(),
            ],
        ));
    }

    // ---- Author focus: is the author's own mod loaded? ----
    if opts.persona == "author" && !opts.mod_name.is_empty() {
        let needle = opts.mod_name.to_lowercase();
        let skipped_match = result
            .environment
            .plugins
            .iter()
            .find(|p| p.status == "skipped" && p.name.to_lowercase().contains(&needle));
        let loaded_match = result
            .environment
            .plugins
            .iter()
            .any(|p| p.status == "loaded" && p.name.to_lowercase().contains(&needle));
        let dump_match = result
            .crash_dump
            .as_ref()
            .map(|d| d.faulting_module.to_lowercase().contains(&needle) || d.plugins.iter().any(|n| n.to_lowercase().contains(&needle)))
            .unwrap_or(false);
        let script_match = result.scripts.iter().any(|s| s.path.to_lowercase().contains(&needle));
        if let Some(p) = skipped_match {
            let reason = if p.detail.is_empty() { "no reason logged" } else { &p.detail };
            let mut evidence = vec![format!("skipped {}: {reason}", p.name)];
            if !p.path.is_empty() {
                evidence.push(format!("path: {}", p.path));
            }
            if !p.required_version.is_empty() {
                evidence.push(format!("required version: {}", p.required_version));
            }
            let mut actions = vec![
                "Fix the skip reason first: for 'Access is denied' check file permissions, antivirus quarantine and read-only folders.".to_string(),
                "Verify the plugin filename/folder and that it targets the installed REFramework version.".to_string(),
            ];
            if p.required_version.to_lowercase().starts_with("1.1") || p.required_version.to_lowercase().starts_with("1.2") {
                actions.push("Compare the required REFramework version with the installed tag/commit shown in the log.".to_string());
            }
            f.push(finding(
                "author-mod-not-loaded",
                format!("Your mod {} was skipped while loading: {reason}", p.name),
                "plugins",
                "confirmed",
                "high",
                format!("Your plugin {} is present in the log but REFramework skipped it, so your code never ran.", p.name),
                evidence,
                actions,
            ));
        } else if !loaded_match && !dump_match && !script_match {
            let loaded: Vec<String> = result.environment.plugins.iter().filter(|p| p.status == "loaded").map(|p| p.name.clone()).collect();
            f.push(finding(
                "author-mod-not-observed",
                format!("Your mod '{}' was not seen in this log or crash dump", opts.mod_name),
                "plugins",
                "info",
                "low",
                "No plugin, script or crash module matched the mod name you gave.",
                vec![format!("Loaded plugins: {}", if loaded.is_empty() { "(none)".to_string() } else { loaded.join(", ") })],
                vec!["Check the plugin file name/folder and that REFramework loads it before debugging further.".to_string()],
            ));
        }
    }

    (f, missing)
}

pub fn diagnose_single(result: &AnalysisResult, opts: &DiagOptions) -> DiagnosisReport {
    let (mut findings, missing) = single_findings(result, opts);
    annotate(result, &mut findings, &opts.mod_name);
    let suspects = build_suspects(result, !result.windows_events.is_empty());
    let retest = retest_steps(result, &opts.persona, &opts.mod_name, &suspects);
    let mode = if result.meta.total_lines == 0 && result.crash_dump.is_some() { "dump-only" } else { "single" };
    let suspects_out = if opts.persona == "player" { suspects } else { Vec::new() };
    finalize(mode, &result.meta.source_name, &opts.persona, &opts.mod_name, findings, suspects_out, missing, retest)
}

pub fn diagnose_compare(cmp: &ComparisonResult, opts: &DiagOptions) -> DiagnosisReport {
    let (after_findings, mut missing) = single_findings(&cmp.after, opts);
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
    // Environment change between runs (useful for "behaviour changed after a REF update").
    let be = &cmp.before.environment;
    let ae = &cmp.after.environment;
    let ref_changed = (!be.commit.is_empty() && !ae.commit.is_empty() && be.commit != ae.commit)
        || (!be.tag.is_empty() && !ae.tag.is_empty() && be.tag != ae.tag)
        || (!be.tdb_version.is_empty() && !ae.tdb_version.is_empty() && be.tdb_version != ae.tdb_version);
    if ref_changed {
        let mut evidence = Vec::new();
        if be.commit != ae.commit {
            evidence.push(format!("REFramework commit: {} -> {}", if be.commit.is_empty() { "(none)" } else { &be.commit }, if ae.commit.is_empty() { "(none)" } else { &ae.commit }));
        }
        if be.tag != ae.tag {
            evidence.push(format!("REFramework tag: {} -> {}", if be.tag.is_empty() { "(none)" } else { &be.tag }, if ae.tag.is_empty() { "(none)" } else { &ae.tag }));
        }
        if be.tdb_version != ae.tdb_version {
            evidence.push(format!("TDB version: {} -> {}", if be.tdb_version.is_empty() { "(none)" } else { &be.tdb_version }, if ae.tdb_version.is_empty() { "(none)" } else { &ae.tdb_version }));
        }
        let breaking = !bad.is_empty() || !cmp.new_groups.is_empty() || !cmp.after.global_exceptions.is_empty();
        extra.push(finding(
            "reframework-version-change",
            "REFramework environment changed between the two runs",
            "environment",
            if breaking { "likely" } else { "info" },
            if breaking { "medium" } else { "low" },
            if breaking {
                "The REFramework build/TDB changed and the newer run has regressions or new faults; an API or behaviour change in the update is a likely cause."
            } else {
                "The REFramework build/TDB changed between the two runs; keep this in mind when comparing behaviour."
            },
            evidence,
            vec![
                "Check the REFramework changelog / commit diff for the affected APIs and behaviours.".to_string(),
                "If a specific call or test regressed, compare its usage and arguments between the two builds.".to_string(),
            ],
        ));
    }
    // A/B retest closure: a fault group disappeared after disabling a plugin.
    let disappeared: Vec<&GroupDelta> = cmp.groups.iter().filter(|g| g.before > 0 && g.after == 0).collect();
    let loaded_set = |r: &AnalysisResult| -> Vec<String> {
        let mut v: Vec<String> = r.environment.plugins.iter().filter(|p| p.status == "loaded").map(|p| p.name.clone()).collect();
        if let Some(d) = &r.crash_dump {
            for n in &d.plugins {
                if !v.iter().any(|x| x.eq_ignore_ascii_case(n)) {
                    v.push(n.clone());
                }
            }
        }
        v
    };
    let before_loaded = loaded_set(&cmp.before);
    let after_loaded = loaded_set(&cmp.after);
    let disabled: Vec<String> = before_loaded
        .iter()
        .filter(|n| !after_loaded.iter().any(|x| x.eq_ignore_ascii_case(n)))
        .cloned()
        .collect();
    if !disappeared.is_empty() && cmp.new_groups.is_empty() && !disabled.is_empty() && bad.is_empty() {
        let mut evidence: Vec<String> = disappeared
            .iter()
            .take(4)
            .map(|g| format!("Disappeared group: {} {} at RIP {} ({} -> 0 dumps)", g.method, kind_label(&g.kind), format_hex(&g.rip), g.before))
            .collect();
        evidence.push(format!("Plugins loaded before but not in the newer log: {}", disabled.join(", ")));
        extra.push(finding(
            "resolution-confirmed",
            format!("Fault disappeared after disabling {} (A/B retest)", disabled.join(", ")),
            "resolution",
            "confirmed",
            "high",
            "The fault group present in the older log is gone in the newer log, and the listed plugin(s) were no longer loaded. This is retest evidence linking the fault to those plugin(s).",
            evidence,
            vec![
                "Keep the disabled plugin(s) out (or update them) and report the issue to the plugin author.".to_string(),
                "Re-enable them one at a time to double-check the attribution.".to_string(),
            ],
        ));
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
    annotate(&cmp.after, &mut findings, &opts.mod_name);
    for f in findings.iter_mut() {
        if f.id == "reframework-version-change" {
            f.attribution = Attribution { side: "environment".to_string(), owner: "REFramework upgrade".to_string(), proof: if f.confidence == "likely" { "suspect".to_string() } else { "info".to_string() } };
        } else if f.id == "resolution-confirmed" {
            f.attribution = Attribution { side: "mod".to_string(), owner: disabled.join(", "), proof: "fact".to_string() };
        }
    }
    let suspects = build_suspects(&cmp.after, !cmp.after.windows_events.is_empty());
    let retest = retest_steps(&cmp.after, &opts.persona, &opts.mod_name, &suspects);
    let label = format!("{} -> {}", cmp.before.meta.source_name, cmp.after.meta.source_name);
    let suspects_out = if opts.persona == "player" { suspects } else { Vec::new() };
    finalize("compare", &label, &opts.persona, &opts.mod_name, findings, suspects_out, missing, retest)
}

// ---------------- Rendering ----------------

pub fn render_diagnosis_text(report: &DiagnosisReport) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("re-log-triage diagnosis".to_string());
    lines.push(String::new());
    lines.push(format!("Mode: {}", report.mode));
    lines.push(format!("Persona: {}", report.persona));
    lines.push(format!("Scope: {}", report.source));
    lines.push(format!("Verdict: {}", report.verdict));
    lines.push(format!("Confidence: {}", report.confidence));
    lines.push(format!("Status: {}", if report.healthy { "no problem detected" } else { "action needed" }));
    lines.push(format!("Contact: {}", report.contact.label));
    if !report.contact.owner.is_empty() {
        lines.push(format!("  Owner: {}", report.contact.owner));
    }
    if !report.contact.reason.is_empty() {
        lines.push(format!("  Why: {}", report.contact.reason));
    }
    if !report.healthy && !report.findings.is_empty() {
        lines.push(String::new());
        lines.push(format!("Findings ({}) in priority order:", report.findings.len()));
        for (i, f) in report.findings.iter().enumerate() {
            let attr = &f.attribution;
            let mut tag = format!("{}/{}", f.confidence, f.severity);
            if !attr.proof.is_empty() {
                tag.push_str(&format!(", proof: {}", attr.proof));
            }
            if !attr.side.is_empty() && attr.side != "unknown" {
                tag.push_str(&format!(", side: {}", attr.side));
            }
            if !attr.owner.is_empty() {
                tag.push_str(&format!(", owner: {}", attr.owner));
            }
            lines.push(format!("  {}. [{tag}] {}: {}", i + 1, f.category, f.title));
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
    if !report.suspects.is_empty() {
        lines.push(String::new());
        lines.push("Suspects (disable one at a time by moving it out; do not delete files yet):".to_string());
        for (i, s) in report.suspects.iter().enumerate() {
            lines.push(format!("  {}. [{}] {} {}: {}", i + 1, s.strength, s.kind, s.name, s.reason));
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
    if !report.retest.is_empty() {
        lines.push(String::new());
        lines.push("Retest checklist:".to_string());
        for (i, step) in report.retest.iter().enumerate() {
            lines.push(format!("  {}. {step}", i + 1));
        }
    }
    format!("{}\n", lines.join("\n").replace('`', "'").replace('*', ""))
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
        let mut attr_bits: Vec<String> = Vec::new();
        if !f.attribution.side.is_empty() && f.attribution.side != "unknown" {
            attr_bits.push(format!("side: {}", f.attribution.side));
        }
        if !f.attribution.owner.is_empty() {
            attr_bits.push(format!("owner: {}", f.attribution.owner));
        }
        if !f.attribution.proof.is_empty() {
            attr_bits.push(format!("proof: {}", f.attribution.proof));
        }
        cards.push_str(&format!(
            "<article class=\"card\"><div class=\"row\"><span class=\"badge {conf}\">{}</span><span class=\"sev\">severity: {}</span><span class=\"cat\">{}</span><span class=\"cat\">{}</span></div><h3>{}</h3><p>{}</p>",
            esc(&f.confidence),
            esc(&f.severity),
            esc(&f.category),
            esc(&attr_bits.join(" · ")),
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
    let mut suspects_html = String::new();
    if !report.suspects.is_empty() {
        suspects_html.push_str("<section class=\"panel\"><h2>Suspects (disable one at a time by moving it out; never move out core components marked infrastructure)</h2><ul>");
        for s in &report.suspects {
            suspects_html.push_str(&format!(
                "<li><b>[{}]</b> {} <code>{}</code> — {}</li>",
                esc(&s.strength),
                esc(&s.kind),
                esc(&s.name),
                esc(&s.reason)
            ));
        }
        suspects_html.push_str("</ul></section>");
    }
    let mut retest_html = String::new();
    if !report.retest.is_empty() {
        retest_html.push_str("<section class=\"panel\"><h2>Retest checklist</h2><ol>");
        for s in &report.retest {
            retest_html.push_str(&format!("<li>{}</li>", esc(s)));
        }
        retest_html.push_str("</ol></section>");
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
    let contact_html = format!(
        "<section class=\"panel\"><h2>Who to contact / 该找谁</h2><p><b>{}</b>{}</p><p>{}</p></section>",
        esc(&report.contact.label),
        if report.contact.owner.is_empty() { String::new() } else { format!(" — <code>{}</code>", esc(&report.contact.owner)) },
        esc(&report.contact.reason)
    );
    let page_title = if report.healthy {
        "No problem detected · re-log-triage".to_string()
    } else {
        format!("{} · re-log-triage", report.verdict)
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{}</title><style>\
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
<div class=\"verdict\"><span class=\"badge {badge_class}\">{badge_text}</span><h1>{}</h1><p>Mode: {} &middot; Persona: {} &middot; Scope: {}</p><p>Confidence: {}</p></div>\
{}{}{}{}{}{}\
<footer>re-log-triage-rs diagnosis &middot; offline, evidence-based, no data leaves this machine</footer>\
</main></body></html>\n",
        esc(&page_title),
        esc(&report.verdict),
        esc(&report.mode),
        esc(&report.persona),
        esc(&report.source),
        esc(&report.confidence),
        cards,
        contact_html,
        suspects_html,
        missing,
        steps,
        retest_html
    )
}

/// Plain-text card the user can copy into a forum post / issue / chat ("复制给我去提问").
pub fn render_ask_card(report: &DiagnosisReport) -> String {
    let mut l: Vec<String> = Vec::new();
    l.push("【re-log-triage 诊断摘要，请帮我看看 / paste this when asking for help】".to_string());
    l.push(format!("结论 / Verdict: {} (置信度 confidence: {})", report.verdict, report.confidence));
    let mut who = format!("该找谁 / Contact: {}", report.contact.label);
    if !report.contact.owner.is_empty() {
        who.push_str(&format!(" — {}", report.contact.owner));
    }
    l.push(who);
    if !report.contact.reason.is_empty() {
        l.push(format!("原因 / Why: {}", report.contact.reason));
    }
    if !report.healthy {
        l.push(String::new());
        l.push("关键证据 / Key evidence:".to_string());
        for f in report.findings.iter().filter(|f| confidence_rank(&f.confidence) > 0).take(3) {
            l.push(format!("- [{}] {}", f.confidence, f.title));
            l.push(format!("  {}", f.summary));
            for e in f.evidence.iter().take(3) {
                l.push(format!("  · {e}"));
            }
        }
        if !report.next_steps.is_empty() {
            l.push(String::new());
            l.push("我已尝试/准备做的步骤 / Steps:".to_string());
            for (i, s) in report.next_steps.iter().enumerate() {
                l.push(format!("{}. {}", i + 1, s));
            }
        }
        let actionable: Vec<&Suspect> = report.suspects.iter().filter(|s| s.strength != "infrastructure").take(3).collect();
        if !actionable.is_empty() {
            let names: Vec<String> = actionable.iter().map(|s| format!("{} [{}]", s.name, s.strength)).collect();
            l.push(format!("可疑模组 / Suspects: {}", names.join(", ")));
        }
        let infra: Vec<&Suspect> = report.suspects.iter().filter(|s| s.strength == "infrastructure").collect();
        if !infra.is_empty() {
            let names: Vec<&str> = infra.iter().map(|s| s.name.as_str()).collect();
            l.push(format!("核心组件（勿移出） / Core components: {}", names.join(", ")));
        }
        if !report.missing_evidence.is_empty() {
            l.push(format!("还缺证据 / Missing: {}", report.missing_evidence.join("; ")));
        }
    }
    l.join("\n")
}
