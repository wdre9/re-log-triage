//! Evidence-driven diagnosis: turn an analysis (or comparison) into ranked findings
//! with confidence levels, evidence links and concrete next steps.
use crate::i18n::{tr, Lang};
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
    pub lang: Lang, // language of explanatory sentences (default: English)
}

impl Default for DiagOptions {
    fn default() -> Self {
        DiagOptions {
            persona: "player".to_string(),
            mod_name: String::new(),
            lang: Lang::En,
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
    /// How the claim rests on evidence: `observed` (in this log/dump/results), `inferred` (drawn from a
    /// pattern), or `assumed` (unverified). A `confirmed` finding must be `observed`, otherwise it is
    /// downgraded to `likely` in `finalize`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub basis: String,
    /// What kind of claim this is: `bug` (a demonstrated failure), `suspicion` (possible, not proven),
    /// `info`, or `behaviour-change` / `latent` for callers that classify a change that way.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub claim_class: String,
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
    /// Concrete "how to collect it" steps for the missing evidence (omitted when nothing is missing).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_evidence_hints: Vec<String>,
    pub next_steps: Vec<String>,
    pub retest: Vec<String>,
    /// Crash timeline / last changes before the end (omitted when nothing is timestamped or attached).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timeline: Vec<TimelineEntry>,
    /// Language of the explanatory sentences; skipped in JSON so the schema stays unchanged.
    #[serde(skip)]
    pub lang: Lang,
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
        basis: String::new(),
        claim_class: String::new(),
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

fn route_contact(lang: Lang, findings: &[Finding], healthy: bool) -> Contact {
    let mk = |target: &str, label: String, owner: &str, reason: String| Contact {
        target: target.to_string(),
        label,
        owner: owner.to_string(),
        reason,
    };
    let ref_issue = || tr(lang, "Report to REFramework", "提交 REFramework issue");
    let mod_author = || tr(lang, "Contact the mod author", "联系模组作者");
    let env_issue = || tr(lang, "Environment or driver issue", "环境/驱动问题");
    let local_issue = || tr(lang, "Local setup or log issue", "本地环境/日志问题");
    let call_issue = || tr(lang, "Test or mod call error", "测试或模组调用错误");
    if healthy {
        return mk(
            "none",
            tr(lang, "No issue needed", "无需提交 issue"),
            "",
            tr(lang, "No problem that needs to be reported was found.", "未发现需要上报的问题"),
        );
    }
    // A confirmed managed finalizer crash in REFramework.NET/CoreCLR is a REFramework issue
    // even when a pending-test finding is also present.
    if let Some(f) = findings.iter().find(|f| f.id == "managed-finalizer-crash") {
        return mk(
            "reframework",
            ref_issue(),
            &f.attribution.owner,
            tr(
                lang,
                "Windows Event 1026 shows an unhandled exception on the CoreCLR/REFramework.NET finalizer thread.",
                "Windows 事件 1026 显示 CoreCLR/REFramework.NET 终结器线程未处理异常崩溃",
            ),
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
                    mod_author(),
                    &owner,
                    tr(
                        lang,
                        "The evidence points at this mod/plugin; disable it and retest to confirm before reporting to its author.",
                        "证据指向该模组/插件（先禁用复测确认后再反馈作者）",
                    ),
                );
            }
            "crash-in-reframework-core" | "windows-crash-event" => {
                return mk(
                    "reframework",
                    ref_issue(),
                    if owner.is_empty() { "REFramework core" } else { &owner },
                    tr(
                        lang,
                        "The crash is inside a REFramework core component, or there is no mod-side pointer.",
                        "崩溃位于 REFramework 核心组件或缺少模组侧指向",
                    ),
                );
            }
            "crash-in-third-party-module" | "crash-in-system-module" | "crash-in-game-exe"
            | "crash-unmapped-address" | "dump-log-mismatch" | "tests-pending-abrupt"
            | "d3d-device-lost" | "gpu-driver-reset" | "out-of-memory" | "wine-crash"
            | "third-party-module" => {
                return mk(
                    "environment",
                    env_issue(),
                    if owner.is_empty() { "" } else { &owner },
                    tr(
                        lang,
                        "Check GPU drivers, overlays, runtimes, memory/overclocking first, and collect Windows events and a dump.",
                        "优先检查显卡驱动、覆盖层、运行库、内存/超频或收集事件与 dump",
                    ),
                );
            }
            "plugins-skipped" | "author-mod-not-loaded" | "author-mod-not-observed"
            | "log-level-filters-info" | "not-a-reframework-log" | "suite-counts-mismatch"
            | "dump-without-log-exception" | "context-rip-note" | "author-mod"
            | "test-helper-missing" | "run-incomplete" | "plugin-duplicate" => {
                return mk(
                    "environment",
                    local_issue(),
                    &owner,
                    tr(
                        lang,
                        "Fix plugin loading, the log level or evidence collection first.",
                        "先修复插件加载、日志级别或证据采集问题",
                    ),
                );
            }
            "global-exception" | "invoke-errors" | "repeated-access-violation" | "tests-failed"
            | "test-regression" | "tests-pending" | "error-digest" => {
                return mk(
                    "test_or_mod_call",
                    call_issue(),
                    &owner,
                    tr(
                        lang,
                        "The exception/failure is triggered by a specific mod call or test case; locate it with the method/case in the evidence.",
                        "异常/失败由具体的模组调用或测试用例触发，按证据中的方法/用例定位",
                    ),
                );
            }
            _ => {}
        }
    }
    mk(
        "environment",
        local_issue(),
        "",
        tr(lang, "Not enough evidence; collect the missing log/events/dump first.", "证据不足，先补齐日志/事件/dump"),
    )
}

fn is_mod_match(f: &Finding, mod_name: &str) -> bool {
    !mod_name.is_empty()
        && (f.attribution.owner.to_lowercase().contains(&mod_name.to_lowercase())
            || f.title.to_lowercase().contains(&mod_name.to_lowercase()))
}

fn apply_persona_persona(
    lang: Lang,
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
                    f.title = crate::tr!(
                        lang,
                        "Leading suspect: REFramework plugin {owner} (the crash happened inside it)",
                        "首要嫌疑人：REFramework 插件 {owner}（崩溃发生在它内部）"
                    );
                    f.summary = crate::tr!(
                        lang,
                        "{prev} This is strong technical evidence, but it is not final proof until a disable-and-retry test confirms it; do not delete files yet.",
                        "{prev} 这是较强的技术证据，但在“移出禁用 → 复测”确认之前还不是最终结论；先不要删除文件。",
                        prev = f.summary
                    );
                    let first = crate::tr!(
                        lang,
                        "Disable {owner} first by moving it out of the plugins folder (do not delete); reproduce once to see whether the crash disappears.",
                        "先把 {owner} 移出 plugins 目录禁用（不要删除），复现一次看崩溃是否消失。"
                    );
                    if f.actions.is_empty() {
                        f.actions.push(first);
                    } else {
                        f.actions[0] = first;
                    }
                }
                "crash-in-reframework-core" => {
                    if !f.actions.iter().any(|a| a.contains("bisect") || a.contains("逐个")) {
                        let action = tr(
                            lang,
                            "If the crash disappears with all plugins disabled, enable plugins one at a time (bisect) to find the trigger.",
                            "如果禁用全部插件后崩溃消失，再逐个启用插件（bisect）找出触发者。",
                        );
                        f.actions.push(action);
                    }
                }
                _ => {}
            }
        } else {
            // Author mode: frame mod-side findings as "your mod", not an REFramework crash.
            if is_mod_match(f, mod_name) && f.attribution.side == "mod" {
                if !f.title.starts_with("Your mod") && !f.title.starts_with("你的模组") {
                    f.title = crate::tr!(lang, "Your mod: {title}", "你的模组：{title}", title = f.title);
                }
                if matches!(f.id.as_str(), "crash-in-plugin" | "invoke-errors" | "repeated-access-violation") {
                    if !f.summary.contains("mod side") && !f.summary.contains("模组侧") {
                        f.summary = crate::tr!(
                            lang,
                            "This is on the mod side, not an REFramework crash. {prev}",
                            "这属于模组侧问题，不是 REFramework 崩溃。{prev}",
                            prev = f.summary
                        );
                    }
                }
            }
        }
    }
    if persona == "player" {
        let _ = suspects;
    }
}

/// Turns "missing evidence" entries into concrete collection steps (keyword match, order preserved, at most 4).
fn missing_hints(lang: Lang, missing: &[String]) -> Vec<String> {
    let joined = missing.join(" ").to_lowercase();
    let mut out: Vec<String> = Vec::new();
    if joined.contains("event") || joined.contains("事件") {
        out.push(tr(
            lang,
            "To supply Windows events: reproduce the crash, export Application log events 1000 (Application Error) and 1026 (.NET Runtime) around that time, then pass them with --events or --events-xml.",
            "补齐 Windows 事件：复现崩溃后，导出该时间点前后的 Application 日志事件 1000（Application Error）与 1026（.NET Runtime），再用 --events 或 --events-xml 传入。",
        ).to_string());
    }
    if joined.contains("crash dump") || joined.contains(" dump") || joined.contains("转储") || joined.contains("崩溃 dump") {
        out.push(tr(
            lang,
            "To supply the crash dump: reproduce with REFramework crash dumps enabled and pass that run's reframework_crash.dmp with --dump.",
            "补齐崩溃 dump：启用 REFramework 崩溃转储后复现一次，把同一次运行的 reframework_crash.dmp 用 --dump 传入。",
        ).to_string());
    }
    if joined.contains("previous") || joined.contains("baseline") || joined.contains("旧日志") || joined.contains("基线") || joined.contains("之前") {
        out.push(tr(
            lang,
            "To supply a baseline: keep a log from a run without the problem (or the backup re2_framework_log.prev.txt) and pass it with --before.",
            "补齐基线：保留一份没有出现问题时的日志（或改动前备份的 re2_framework_log.prev.txt），用 --before 传入做前后对比。",
        ).to_string());
    }
    if joined.contains("results json") || joined.contains("test results") || joined.contains("结果 json") || joined.contains("测试结果") || joined.contains("rftest") {
        out.push(tr(
            lang,
            "To supply test results: run with the plugin/regression suites installed so reframework/data/rftest/results/*.json is written next to the log.",
            "补齐测试结果：带上 plugin / regression 套件运行，让 reframework/data/rftest/results/*.json 写到日志旁边。",
        ).to_string());
    }
    if joined.contains("config") || joined.contains("配置") {
        out.push(tr(
            lang,
            "To supply configs: pass the old and new re2_fw_config.txt with --before-config and --config.",
            "补齐配置：把改动前后的 re2_fw_config.txt 分别用 --before-config 与 --config 传入。",
        ).to_string());
    }
    dedupe(out, 4)
}

#[allow(clippy::too_many_arguments)]
fn finalize(
    lang: Lang,
    mode: &str,
    label: &str,
    persona: &str,
    mod_name: &str,
    mut findings: Vec<Finding>,
    suspects: Vec<Suspect>,
    missing: Vec<String>,
    retest: Vec<String>,
) -> DiagnosisReport {
    apply_persona_persona(lang, persona, mod_name, &mut findings, &suspects);
    // Evidence discipline: say how each finding is grounded, classify the claim, and do not let a finding be
    // `confirmed` on an assumption (a guess stays `likely`/`suspicion`).
    for f in findings.iter_mut() {
        f.basis = match f.attribution.proof.as_str() {
            "fact" | "strong-suspect" | "info" => "observed",
            "suspect" => "inferred",
            _ => "assumed",
        }
        .to_string();
        f.claim_class = if confidence_rank(&f.confidence) == 0 || f.severity == "info" {
            "info"
        } else if f.basis == "assumed" || f.confidence == "possible" {
            "suspicion"
        } else {
            "bug"
        }
        .to_string();
        if f.confidence == "confirmed" && f.basis != "observed" {
            f.confidence = "likely".to_string();
            f.claim_class = "suspicion".to_string();
        }
    }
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
                tr(lang, "No problem detected in this log", "这份日志中未发现问题"),
                "health",
                "info",
                "info",
                tr(
                    lang,
                    "No crash, failing test, pending test or plugin loading problem was found.",
                    "没有发现崩溃、失败测试、未决测试或插件加载问题。",
                ),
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
        None => (
            tr(lang, "No problem detected", "未发现问题"),
            "info".to_string(),
            "healthy".to_string(),
            true,
        ),
    };
    let mut actions: Vec<String> = Vec::new();
    for f in &findings {
        if confidence_rank(&f.confidence) > 0 {
            actions.extend(f.actions.clone());
        }
    }
    let next_steps = dedupe_actions(actions, 5);
    let contact = route_contact(lang, &findings, healthy);
    let missing_evidence = dedupe(missing, 6);
    let missing_evidence_hints = missing_hints(lang, &missing_evidence);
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
        missing_evidence,
        missing_evidence_hints,
        next_steps,
        retest: dedupe(retest, 6),
        timeline: Vec::new(),
        lang,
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
            "d3d-device-lost" => Attribution {
                side: "environment".to_string(),
                owner: "GPU driver / Direct3D device".to_string(),
                proof: String::new(),
            },
            "gpu-driver-reset" => Attribution {
                side: "environment".to_string(),
                owner: "GPU driver (TDR reset)".to_string(),
                proof: String::new(),
            },
            "out-of-memory" => Attribution {
                side: "environment".to_string(),
                owner: "system memory / VRAM".to_string(),
                proof: String::new(),
            },
            "third-party-module" => Attribution {
                side: "third-party".to_string(),
                owner: "overlay / upscaler / proxy modules".to_string(),
                proof: String::new(),
            },
            "plugin-duplicate" => {
                let seen: Vec<String> = result.duplicate_plugins.iter().map(|d| d.name.to_lowercase()).collect();
                Attribution { side: "mod".to_string(), owner: seen.join(", "), proof: String::new() }
            }
            "wine-crash" => Attribution {
                side: "environment".to_string(),
                owner: "Wine/Proton (+seh trace)".to_string(),
                proof: String::new(),
            },
            "wine-exception-flood" => Attribution {
                side: "environment".to_string(),
                owner: "Wine/Proton (+seh trace)".to_string(),
                proof: "info".to_string(),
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

fn build_suspects(result: &AnalysisResult, events_present: bool, lang: Lang) -> Vec<Suspect> {
    let mut out: Vec<Suspect> = Vec::new();
    let mut add = |mut s: Suspect| {
        // Runtime / REFramework-bundled components (coreclr.dll, Ijwhost.dll,
        // REFramework.NET.dll, rftest_plugin.dll, ...) are never "loaded plugins"
        // a player should move out: keep them as infrastructure notes.
        if s.kind == "plugin" && is_known_infrastructure(&s.name) {
            s.reason = crate::tr!(
                lang,
                "REFramework/runtime core component — do not move out; {reason}",
                "REFramework/运行时核心组件 — 勿移出（核心组件）；{reason}",
                reason = s.reason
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
                reason: crate::tr!(
                    lang,
                    "faulting module in the crash dump is this {label} (+{off})",
                    "crash dump 中的出错模块就是该 {label}（+{off}）",
                    label = dump_category_label(&d.faulting_category),
                    off = d.faulting_module_offset
                ),
            }),
            "other" | "third-party" => add(Suspect {
                name: d.faulting_module.clone(),
                kind: "module".to_string(),
                strength: "strong".to_string(),
                reason: crate::tr!(
                    lang,
                    "faulting module in the crash dump (+{off})",
                    "crash dump 中的出错模块（+{off}）",
                    off = d.faulting_module_offset
                ),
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
                        reason: crate::tr!(
                            lang,
                            "faulting module in Windows Application Error 1000 (+{off})",
                            "Windows Application Error 1000 中的出错模块（+{off}）",
                            off = e.fault_offset
                        ),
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
                reason: tr(
                    lang,
                    "a managed stack frame in Windows Event 1026 names this plugin",
                    "Windows Event 1026 的托管堆栈帧点名了这个插件",
                ),
            });
        }
    }
    for p in &result.environment.plugins {
        if p.status == "loaded" {
            add(Suspect {
                name: p.name.clone(),
                kind: "plugin".to_string(),
                strength: "loaded".to_string(),
                reason: tr(
                    lang,
                    "loaded at startup (no direct crash evidence)",
                    "启动时已加载（没有直接崩溃证据）",
                ),
            });
        }
    }
    if let Some(d) = dump {
        for name in &d.plugins {
            add(Suspect {
                name: name.clone(),
                kind: "plugin".to_string(),
                strength: "loaded".to_string(),
                reason: tr(
                    lang,
                    "loaded in the crash dump (no direct fault evidence)",
                    "crash dump 中已加载（没有直接出错证据）",
                ),
            });
        }
    }
    for s in &result.scripts {
        add(Suspect {
            name: s.path.clone(),
            kind: "script".to_string(),
            strength: "loaded".to_string(),
            reason: crate::tr!(
                lang,
                "Lua script observed at runtime ({n} load(s), no direct crash evidence)",
                "运行时观察到的 Lua 脚本（加载 {n} 次，没有直接崩溃证据）",
                n = s.loads
            ),
        });
    }
    for p in &result.environment.plugins {
        if p.status == "skipped" {
            let detail = if p.detail.is_empty() {
                tr(lang, "no reason logged", "日志未记录原因")
            } else {
                p.detail.clone()
            };
            add(Suspect {
                name: p.name.clone(),
                kind: "plugin".to_string(),
                strength: "skipped".to_string(),
                reason: crate::tr!(
                    lang,
                    "skipped while loading: {detail}",
                    "加载时被跳过：{detail}",
                    detail = detail
                ),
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

fn retest_steps(result: &AnalysisResult, persona: &str, mod_name: &str, suspects: &[Suspect], lang: Lang) -> Vec<String> {
    let mut steps: Vec<String> = Vec::new();
    if persona == "author" {
        if !mod_name.is_empty() {
            steps.push(crate::tr!(
                lang,
                "Re-run the same scenario with '{mod_name}' enabled and info/debug logging on.",
                "开启 '{mod_name}' 并以 info/debug 日志级别重跑同一场景。",
                mod_name = mod_name
            ));
        }
        steps.push(tr(
            lang,
            "If the problem reproduces, collect the info-level log and (for crashes) the dump from the same run.",
            "如果问题复现，收集同一次运行的 info 级日志和（若崩溃）dump。",
        ));
        if result.crash_dump.is_some() {
            steps.push(tr(
                lang,
                "Symbolicate the dump for your plugin (PDB/symbol server + minidump-stackwalk) to map the offset to a function.",
                "用你的插件符号（PDB/symbol server + minidump-stackwalk）为 dump 符号化，把偏移映射到函数。",
            ));
        }
        steps.push(tr(
            lang,
            "Use re-log-triage diagnose new_log --before old_log after each fix attempt to confirm the finding disappears.",
            "每次修复后运行 re-log-triage diagnose new_log --before old_log，确认该发现消失。",
        ));
        return steps;
    }
    let actionable: Vec<&Suspect> = suspects.iter().filter(|s| s.strength != "infrastructure").collect();
    let infra: Vec<&Suspect> = suspects.iter().filter(|s| s.strength == "infrastructure").collect();
    if let Some(top) = actionable.iter().find(|s| s.strength == "strong") {
        steps.push(crate::tr!(
            lang,
            "Disable {name} first by moving it out of the mod folder (do not delete; the UI backs it up and can restore it), reproduce once, then re-run diagnose (desktop: re-log-triage diagnose new_log --before old_log) to confirm.",
            "先把 {name} 移出模组目录禁用（不要删除；UI 会备份并支持撤销），复现一次，再重新运行 diagnose（桌面：re-log-triage diagnose new_log --before old_log）确认。",
            name = top.name
        ));
    }
    if !actionable.is_empty() && !actionable.iter().any(|s| s.strength == "strong") {
        steps.push(tr(
            lang,
            "Disable loaded mods one at a time (most recently added first), reproduce after each change, and compare the new log against the old one with diagnose --before.",
            "每次只禁用一个已加载模组（最近添加的先试），每次改动后复现，并用 diagnose --before 对比新旧日志。",
        ));
    }
    if result.crash_dump.is_none() && actionable.iter().any(|s| s.strength == "strong") {
        steps.push(tr(
            lang,
            "Keep the crash dump and a log from the same run together when reporting the issue.",
            "反馈问题时，把同一次运行的 crash dump 和日志放在一起。",
        ));
    } else if result.crash_dump.is_some() && result.windows_events.is_empty() {
        steps.push(tr(
            lang,
            "When a crash happens again, export Windows Application events (Event 1026/1000) around the crash time and pass --events-xml.",
            "再次崩溃时，导出崩溃时间点附近的 Windows Application 事件（Event 1026/1000）并通过 --events-xml 传入。",
        ));
    }
    if !infra.is_empty() {
        let names: Vec<&str> = infra.iter().map(|s| s.name.as_str()).collect();
        steps.push(crate::tr!(
            lang,
            "Do not move out core components: {names}.",
            "勿移出核心组件：{names}。",
            names = names.join(", ")
        ));
    }
    if steps.is_empty() && !infra.is_empty() {
        // Only infrastructure entries: nothing should be disabled.
        steps.push(tr(
            lang,
            "No user plugin is identifiable; core components stay untouched. If a problem appears later, re-run diagnose with a fresh log.",
            "没有可识别的用户插件，核心组件保持不动。如果之后出现问题，用新日志重新运行 diagnose。",
        ));
    }
    if steps.is_empty() {
        steps.push(tr(
            lang,
            "Nothing to disable; if a problem appears later, re-run diagnose with a fresh log.",
            "没有需要禁用的内容；如果之后出现问题，用新日志重新运行 diagnose。",
        ));
    }
    dedupe_actions(steps, 6)
}

/// Log warnings/errors (event groups) whose component/signature/example contains any needle.
fn matching_error_events(result: &AnalysisResult, needles: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for g in result.event_groups.iter().filter(|g| !g.is_noise) {
        let hay = format!("{} {} {}", g.component, g.signature, g.example).to_lowercase();
        if let Some(n) = needles.iter().find(|n| hay.contains(**n)) {
            if out.len() >= 4 {
                break;
            }
            let line = format!("x{} [{}] {} — {n}", g.count, g.level, clip_detail(&g.example, 150));
            if !out.contains(&line) {
                out.push(line);
            }
        }
    }
    out
}

fn single_findings(result: &AnalysisResult, opts: &DiagOptions) -> (Vec<Finding>, Vec<String>) {
    let lang = opts.lang;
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
                tr(lang, "Crash dump has no exception stream", "crash dump 没有异常流（exception stream）"),
                "crash",
                "possible",
                "medium",
                tr(lang, "The dump could not be tied to a specific exception record.", "无法把这个 dump 对应到具体的异常记录。"),
                vec![format!("File: {} ({} bytes)", dump.source_name, fmt_commas(dump.size_bytes as usize))],
                vec![tr(lang, "Collect a fresh dump written by REFramework's crash handler.", "用 REFramework 的 crash handler 重新生成一份 dump。")],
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
                        crate::tr!(
                            lang,
                            "Crash inside REFramework/runtime component {module}",
                            "崩溃发生在 REFramework/运行时组件 {module} 内",
                            module = module
                        ),
                        "crash",
                        if matched { "confirmed" } else { "likely" },
                        "high",
                        crate::tr!(
                            lang,
                            "The exception happened inside {module} at +{off}, which is a runtime/REFramework core component (do not move it out). It is usually triggered by a caller or a mod passing bad data.",
                            "异常发生在 {module} +{off}，它属于运行时/REFramework 核心组件（勿移出）。通常由调用方或某个模组传入坏数据触发。",
                            module = module,
                            off = dump.faulting_module_offset
                        ),
                        evidence,
                        vec![
                            crate::tr!(lang, "Do not move out {module}: it ships with REFramework/.NET and is required.", "勿移出 {module}：它随 REFramework/.NET 一起提供，是必需组件。", module = module),
                            tr(lang, "Update REFramework to the latest build matching this game version and repair/reinstall the .NET Desktop Runtime, then reproduce.", "更新到与本游戏版本匹配的最新 REFramework，并修复/重装 .NET Desktop Runtime 后复现。"),
                            tr(lang, "Disable recently added mods or mods that use .NET finalizers/resources one at a time to find the caller.", "逐个禁用最近添加的模组或使用 .NET finalizer/资源的模组，找出调用方。"),
                            tr(lang, "If reproducible on the latest build, attach this dump, log and Windows events (1026/1000) to a REFramework issue.", "如果最新版本仍可复现，把这份 dump、日志和 Windows 事件（1026/1000）附到 REFramework issue。"),
                        ],
                    ));
                }
                "plugin" => {
                    has_major = true;
                    let module = dump.faulting_module.clone();
                    f.push(finding(
                        "crash-in-plugin",
                        crate::tr!(
                            lang,
                            "Crash inside REFramework plugin {module}",
                            "崩溃发生在 REFramework 插件 {module} 内",
                            module = module
                        ),
                        "crash",
                        "confirmed",
                        "high",
                        crate::tr!(
                            lang,
                            "The crash dump exception happened inside REFramework plugin {module} at +{off}. Disable or update that plugin first.",
                            "crash dump 的异常发生在 REFramework 插件 {module} +{off}。请先禁用或更新该插件。",
                            module = module,
                            off = dump.faulting_module_offset
                        ),
                        evidence,
                        vec![
                            crate::tr!(lang, "Disable or update {module} and re-run the same scenario to confirm.", "禁用或更新 {module}，重跑同一场景确认。", module = module),
                            crate::tr!(lang, "Report the crash to the {module} author with this dump and a log recorded at info level.", "把这份 dump 和 info 级日志发给 {module} 作者。", module = module),
                            tr(lang, "If the plugin ships a PDB/symbol server, symbolicate the crash (minidump-stackwalk) to get the exact function.", "如果插件提供 PDB/symbol server，可用 minidump-stackwalk 符号化崩溃以得到确切函数。"),
                            tr(lang, "If it only crashes with a specific mod combination, bisect the other plugins.", "如果只在特定模组组合下崩溃，用二分法逐个排查其他插件。"),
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
                        tr(lang, "Crash inside REFramework core (dinput8.dll)", "崩溃发生在 REFramework 核心（dinput8.dll）内"),
                        "crash",
                        if matched { "confirmed" } else { "likely" },
                        "high",
                        crate::tr!(
                            lang,
                            "The exception is inside REFramework's own dinput8.dll at +{off}{matched}.",
                            "异常发生在 REFramework 自身的 dinput8.dll +{off}{matched}。",
                            off = dump.faulting_module_offset,
                            matched = if matched {
                                tr(lang, "; it matches the last exception block in the log", "；与日志中最后一个异常块匹配")
                            } else {
                                String::new()
                            }
                        ),
                        evidence,
                        vec![
                            tr(lang, "Update REFramework to the latest build matching this game version, then reproduce.", "更新到与本游戏版本匹配的最新 REFramework 后复现。"),
                            tr(lang, "Try a clean run without other plugins to see whether a plugin triggers the core crash.", "尝试不带其他插件的干净运行，看看是否是某个插件触发了核心崩溃。"),
                            tr(lang, "Collect the Windows Application event log (.NET Runtime 1026 / Application Error 1000) from the crash time.", "收集崩溃时间点的 Windows Application 事件日志（.NET Runtime 1026 / Application Error 1000）。"),
                            tr(lang, "If reproducible on the latest build, attach this dump, log and Windows events to a REFramework issue.", "如果最新版本仍可复现，把这份 dump、日志和 Windows 事件附到 REFramework issue。"),
                        ],
                    ));
                }
                "game_exe" => {
                    has_major = true;
                    f.push(finding(
                        "crash-in-game-exe",
                        crate::tr!(lang, "Crash inside the game executable ({module})", "崩溃发生在游戏可执行文件（{module}）内", module = dump.faulting_module),
                        "crash",
                        "likely",
                        "high",
                        crate::tr!(lang, "The exception happened in {module} at +{off}.", "异常发生在 {module} +{off}。", module = dump.faulting_module, off = dump.faulting_module_offset),
                        evidence,
                        vec![
                            tr(lang, "Verify game files / check game updates.", "校验游戏文件 / 检查游戏更新。"),
                            tr(lang, "Try without mods/plugins to see whether a mod triggers it.", "尝试不带模组/插件运行，看是否由模组触发。"),
                            tr(lang, "Check GPU driver/overlay software if the crash is in rendering paths.", "如果崩溃发生在渲染路径，检查显卡驱动/覆盖层软件。"),
                        ],
                    ));
                }
                "game_dir" => {
                    has_major = true;
                    f.push(finding(
                        "crash-in-game-folder-module",
                        crate::tr!(lang, "Crash inside game-folder DLL {module}", "崩溃发生在游戏目录中的 DLL {module} 内", module = dump.faulting_module),
                        "crash",
                        "likely",
                        "high",
                        crate::tr!(
                            lang,
                            "The exception happened inside {module} (DLL in the game folder) at +{off}.",
                            "异常发生在 {module}（游戏目录中的 DLL）+{off}。",
                            module = dump.faulting_module,
                            off = dump.faulting_module_offset
                        ),
                        evidence,
                        vec![
                            crate::tr!(lang, "Identify which mod provides {module} and update or disable it.", "确认 {module} 由哪个模组提供，并更新或禁用它。", module = dump.faulting_module),
                            tr(lang, "Re-run with only that mod to confirm the attribution.", "只保留该模组重跑，确认归因。"),
                        ],
                    ));
                }
                "other" => {
                    has_major = true;
                    f.push(finding(
                        "crash-in-third-party-module",
                        crate::tr!(lang, "Crash inside third-party module {module}", "崩溃发生在第三方模块 {module} 内", module = dump.faulting_module),
                        "crash",
                        "likely",
                        "high",
                        crate::tr!(
                            lang,
                            "The exception happened inside {module} at +{off}, outside the game folder and REFramework.",
                            "异常发生在 {module} +{off}，位于游戏目录和 REFramework 之外。",
                            module = dump.faulting_module,
                            off = dump.faulting_module_offset
                        ),
                        evidence,
                        vec![
                            crate::tr!(
                                lang,
                                "Check which overlay/injected DLL provides {module} and update, reconfigure or disable it.",
                                "检查是哪个覆盖层/注入 DLL 提供 {module}，并更新、改配置或禁用它。",
                                module = dump.faulting_module
                            ),
                            tr(lang, "Disable overlays (Steam/Discord/RTSS/GPU overlays) and re-test.", "关闭覆盖层（Steam/Discord/RTSS/显卡覆盖层）后复测。"),
                        ],
                    ));
                }
                "system" => {
                    has_major = true;
                    f.push(finding(
                        "crash-in-system-module",
                        crate::tr!(lang, "Crash inside Windows module {module}", "崩溃发生在 Windows 模块 {module} 内", module = dump.faulting_module),
                        "crash",
                        "possible",
                        "medium",
                        crate::tr!(
                            lang,
                            "The exception happened inside {module} at +{off}, which is usually triggered by a caller passing bad data.",
                            "异常发生在 {module} +{off}，通常由调用方传入坏数据触发。",
                            module = dump.faulting_module,
                            off = dump.faulting_module_offset
                        ),
                        evidence,
                        vec![
                            tr(lang, "Update GPU driver, Windows and VC++/.NET runtimes.", "更新显卡驱动、Windows 以及 VC++/.NET 运行库。"),
                            tr(lang, "Disable overlays and third-party injection tools, then re-test.", "关闭覆盖层和第三方注入工具后复测。"),
                            tr(lang, "Enable REFramework info logs to see which mod was active right before the crash.", "开启 REFramework info 日志，查看崩溃前哪个模组在活动。"),
                        ],
                    ));
                }
                "unmapped" => {
                    has_major = true;
                    f.push(finding(
                        "crash-unmapped-address",
                        tr(lang, "Crash at an address outside any loaded module", "崩溃地址不在任何已加载模块内"),
                        "crash",
                        "possible",
                        "high",
                        tr(lang, "The exception address is not inside any loaded module, which usually means a dangling/corrupted pointer.", "异常地址不在任何已加载模块内，通常意味着悬空/损坏的指针。"),
                        evidence,
                        vec![
                            tr(lang, "Disable recently added plugins and re-test.", "禁用最近添加的插件后复测。"),
                            tr(lang, "Close memory-editing/overlay tools and disable overclocking/XMP while testing.", "测试时关闭内存修改/覆盖层工具，并关闭超频/XMP。"),
                            tr(lang, "If a plugin is implicated, ask its author to check object lifetime/finalizers.", "如果怀疑某个插件，请其作者检查对象生命周期/finalizer。"),
                        ],
                    ));
                }
                _ => {}
            }
        }
        if dump.log_match == "mismatch" {
            f.push(finding(
                "dump-log-mismatch",
                tr(lang, "Crash dump does not match this log", "crash dump 与这份日志不匹配"),
                "crash",
                "likely",
                "medium",
                tr(
                    lang,
                    "The dump's exception (code/RIP) or module base disagrees with the last 'Exception occurred:' block in the log; the dump is probably from another run.",
                    "dump 的异常（code/RIP）或模块基址与日志最后一个 'Exception occurred:' 块不一致；这份 dump 很可能来自另一次运行。",
                ),
                vec![format!("Log cross-check: {}", dump.log_note)],
                vec![tr(lang, "Collect the dump and the log from the same run and re-run the diagnosis.", "收集同一次运行的 dump 和日志后重新诊断。")],
            ));
            missing.push(tr(lang, "Crash dump collected together with this log from the same run", "与这份日志来自同一次运行的 crash dump"));
        } else if dump.log_match == "no-log-exception" {
            f.push(finding(
                "dump-without-log-exception",
                tr(lang, "Dump has no matching 'Exception occurred:' block in the log", "dump 在日志中没有匹配的 'Exception occurred:' 块"),
                "crash",
                "info",
                "low",
                tr(
                    lang,
                    "The log does not contain an exception block to cross-check the dump against (the log may stop before the crash or not be from the same run).",
                    "日志中没有可用于交叉校验 dump 的异常块（日志可能在崩溃前就停止，或不是同一次运行）。",
                ),
                vec![dump.log_note.clone()],
                Vec::new(),
            ));
            missing.push(tr(lang, "Log from the same run that includes the 'Exception occurred:' block", "来自同一次运行且包含 'Exception occurred:' 块的日志"));
        }
        if !dump.context_note.is_empty() {
            f.push(finding(
                "context-rip-note",
                tr(lang, "Saved registers point at exception dispatching, not the faulting instruction", "保存的寄存器指向异常分发流程，而不是出错指令"),
                "crash",
                "info",
                "low",
                dump.context_note.clone(),
                vec![format!(
                    "Exception address 0x{} vs saved context RIP {}",
                    dump.exception_address,
                    dump.registers.get("rip").cloned().unwrap_or_default()
                )],
                vec![tr(lang, "Use the exception address and faulting module offset as the fault location, not the context RIP.", "请用异常地址和出错模块偏移作为故障位置，而不是 context RIP。")],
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
            crate::tr!(lang, "Global unhandled exception: {method}", "全局未处理异常：{method}", method = last.method),
            "crash",
            "confirmed",
            "high",
            crate::tr!(
                lang,
                "{n} unhandled exception block(s) were logged; the last one is {code} at RIP {rip}.",
                "日志中记录了 {n} 个未处理异常块；最后一个是 {code}，RIP {rip}。",
                n = result.global_exceptions.len(),
                code = format_hex(&last.code),
                rip = format_hex(&last.rip)
            ),
            evidence,
            vec![
                tr(lang, "Open the 'Exception occurred:' block in the log and check the faulting module/method above it.", "打开日志中的 'Exception occurred:' 块，查看其上方的出错模块/方法。"),
                tr(lang, "Attach the crash dump and Windows Application events from the same run for confirmation.", "附上同一次运行的 crash dump 和 Windows Application 事件以确认。"),
                tr(lang, "If the method belongs to a mod/plugin, disable or update that mod first.", "如果该方法属于某个模组/插件，先禁用或更新它。"),
            ],
        ));
        if result.crash_dump.is_none() {
            missing.push(tr(lang, "Crash dump (reframework_crash.dmp) from this run", "这次运行的 crash dump（reframework_crash.dmp）"));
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
            crate::tr!(
                lang,
                "Find the mod/script that owns the throwing method ({method}).",
                "找出抛出异常的方法所属的 mod/script（{method}）。",
                method = top_methods.first().map(|(m, _)| m.clone()).unwrap_or_default()
            ),
            tr(lang, "Enable info/debug logging and reproduce to see the VMContext exception chain.", "开启 info/debug 日志并复现，查看 VMContext 异常链。"),
        ];
        if result.managed_exceptions > 0 {
            if let Some((etype, _)) = ordered_counts(&result.managed_exception_types).first() {
                actions.insert(1, crate::tr!(
                    lang,
                    "Check managed exception type {etype}: usually a managed (.NET/CSharp) mod or plugin bug or version mismatch.",
                    "检查托管异常类型 {etype}：通常是托管（.NET/CSharp）模组或插件的 bug 或版本不匹配。",
                    etype = etype
                ));
            }
        }
        if tests_present {
            actions.push(tr(lang, "Some dumps in a test run are triggered on purpose; check whether a test caused them.", "测试运行中的部分 dump 是故意触发的；确认是否是某个测试导致的。"));
        }
        if tests_all_green {
            f.push(finding(
                "invoke-errors-test",
                crate::tr!(
                    lang,
                    "{n} invoke dump(s) in a passing rftest run (top: {top})",
                    "通过的 rftest 运行中有 {n} 个 invoke dump（最多：{top}）",
                    n = result.invoke_errors,
                    top = top
                ),
                "crash",
                "info",
                "low",
                crate::tr!(
                    lang,
                    "The translator logged {n} exception(s), but every rftest suite passed; dumps in a test run may be triggered on purpose by one of the tests.",
                    "translator 记录了 {n} 个异常，但所有 rftest suite 都通过了；测试运行中的 dump 可能是某个测试故意触发的。",
                    n = result.invoke_errors
                ),
                evidence,
                vec![tr(lang, "No action needed unless a test starts failing; if so, attach the dump and an info-level log for that test.", "除非测试开始失败，否则无需处理；若失败，附上该测试的 dump 和 info 级日志。")],
            ));
        } else {
            f.push(finding(
                "invoke-errors",
                crate::tr!(
                    lang,
                    "{n} invoke error(s) in the log (top: {top})",
                    "日志中有 {n} 个 invoke 错误（最多：{top}）",
                    n = result.invoke_errors,
                    top = top
                ),
                "crash",
                if tests_present { "possible" } else { "likely" },
                "medium",
                crate::tr!(
                    lang,
                    "The translator caught {n} exception(s){suffix}.",
                    "translator 捕获了 {n} 个异常{suffix}。",
                    n = result.invoke_errors,
                    suffix = if filtered {
                        tr(lang, "; info-level messages are missing, so only the invoke error lines remain", "；缺少 info 级消息，只剩 invoke 错误行")
                    } else {
                        String::new()
                    }
                ),
                evidence,
                actions,
            ));
        }
    }

    if !result.skipped_fonts.is_empty() {
        let evidence: Vec<String> = result.skipped_fonts.iter().take(5).map(|s| format!("skipped font: {s}")).collect();
        f.push(finding(
            "font-skipped",
            crate::tr!(
                lang,
                "{n} font file(s) were skipped at startup",
                "{n} 个字体文件在启动时被跳过",
                n = result.skipped_fonts.len()
            ),
            "environment",
            "info",
            "low",
            tr(
                lang,
                "Unreadable entries in reframework\\fonts were skipped while scanning (for example Access is denied). REFramework still starts; only those font files are ignored.",
                "扫描 reframework\\fonts 时跳过了无法读取的条目（例如 Access is denied）。REFramework 仍会启动，只是忽略这些字体文件。",
            ),
            evidence,
            vec![tr(
                lang,
                "Check the permissions of the font file/link, or move the unreadable entry out of reframework\\fonts if it is not needed.",
                "检查该字体文件/链接的权限，或把不需要的不可读条目移出 reframework\\fonts。",
            )],
        ));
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
                    // Failures already explained as test-run problems (missing helper, cut-off run) are not code failures.
                    if crate::parser::is_helper_missing_detail(&case.detail)
                        || crate::parser::is_run_incomplete_detail(&case.detail)
                    {
                        continue;
                    }
                    failed_names.push(format!("{}: {}", suite.suite, case.name));
                } else if case.status == "PENDING" {
                    if crate::parser::is_run_incomplete_detail(&case.detail) {
                        continue;
                    }
                    pending_names.push(format!("{}: {}", suite.suite, case.name));
                }
            }
        }
        // Test-run problems that are not code failures: a missing/stale helper plugin, or a run that ended early.
        let helper_missing: Vec<&TestAnomaly> = result.test_anomalies.iter().filter(|a| a.kind == "helper-missing").collect();
        let helper_missing_count: usize = helper_missing.iter().map(|a| a.count).sum();
        if !helper_missing.is_empty() {
            has_major = true;
            let mut evidence: Vec<String> = helper_missing
                .iter()
                .map(|a| format!("{} x{}: {}", a.suite, a.count, clip_detail(&a.detail, 300)))
                .collect();
            evidence.push(format!(
                "Test totals: {} passed, {} failed, {} skipped, {} pending unresolved across {} suite(s)",
                passed_t, failed_t, skipped_t, pending_t, result.test_suites.len()
            ));
            f.push(finding(
                "test-helper-missing",
                crate::tr!(
                    lang,
                    "Test setup problem: rftest helper plugin missing or stale ({n} failure(s))",
                    "测试环境问题：rftest 插件 helper 缺失或过旧（{n} 个失败）",
                    n = helper_missing_count
                ),
                "tests",
                "confirmed",
                "medium",
                tr(
                    lang,
                    "Failing tests report that rftest_* helpers from tests/plugin are not registered. That is the test harness, not the code under test: either rftest_plugin.dll is stale/missing or the `plugin` suite was not installed for this run.",
                    "失败测试报告 tests/plugin 提供的 rftest_* helper 没有注册。这是测试环境问题，不是被测代码：rftest_plugin.dll 过旧/缺失，或这次运行没有安装 `plugin` 套件。",
                ),
                evidence,
                vec![
                    tr(lang, "Rebuild the test plugin (tests\\plugin\\build.bat) and make sure Run-RFTests.ps1 installs it (include the plugin suite).", "重新编译测试插件（tests\\plugin\\build.bat），并确保 Run-RFTests.ps1 安装它（套件里包含 plugin）。"),
                    tr(lang, "Re-run the same build; only treat remaining failures as code failures.", "用同一构建重跑；只有重跑后仍失败的测试才算代码失败。"),
                ],
            ));
        }
        let incomplete: Vec<&TestAnomaly> = result
            .test_anomalies
            .iter()
            .filter(|a| a.kind == "run-incomplete" || a.kind == "run-crashed")
            .collect();
        if !incomplete.is_empty() {
            has_major = true;
            let cut_off: usize = incomplete.iter().filter(|a| a.kind == "run-incomplete").map(|a| a.count).sum();
            let crashed = incomplete.iter().any(|a| a.kind == "run-crashed");
            let evidence: Vec<String> = incomplete
                .iter()
                .map(|a| {
                    if a.kind == "run-crashed" {
                        clip_detail(&a.detail, 300)
                    } else {
                        format!("{} x{}: {}", a.suite, a.count, clip_detail(&a.detail, 300))
                    }
                })
                .collect();
            let (title, summary) = if crashed && cut_off == 0 {
                (
                    tr(lang, "Test run did not finish cleanly: runner summary reports a crash", "测试运行未正常结束：runner 汇总报告了一次崩溃").to_string(),
                    tr(
                        lang,
                        "The run's summary.json reports a crash, so the suite results of this run are incomplete even if some suites passed. Re-run to completion (or with the crash dump attached) before trusting the counts.",
                        "该次运行的 summary.json 报告了崩溃，因此即使部分套件显示通过，这次运行的测试结果也不完整；先完整重跑（或附上崩溃 dump）再相信这些计数。",
                    ).to_string(),
                )
            } else {
                (
                    crate::tr!(
                        lang,
                        "Test run incomplete: {n} test(s) were cut off before shutdown",
                        "测试运行不完整：{n} 个测试在关机前被截断",
                        n = if cut_off > 0 { cut_off } else { incomplete.len() }
                    ),
                    tr(
                        lang,
                        "The game exited without running its TerminateScene entry, so shutdown-only test results were never written. This is an incomplete run, not a failing assertion.",
                        "游戏退出前没有执行 TerminateScene 入口，只在该阶段记录结果的测试没有写出来。这是运行不完整，不是断言失败。",
                    ).to_string(),
                )
            };
            f.push(finding(
                "run-incomplete",
                title,
                "tests",
                "confirmed",
                "medium",
                summary,
                evidence,
                vec![
                    tr(lang, "Check whether the game crashed or was closed before the suites finished, then re-run to completion.", "检查游戏是否在套件结束前崩溃或被关闭，然后完整重跑。"),
                    tr(lang, "Compare the same build against a complete run before treating shutdown tests as failed.", "把这个构建与一次完整运行对比后，再把关机阶段测试当失败处理。"),
                ],
            ));
        }
        let failed_code = failed_names.len();
        if failed_code > 0 {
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
                crate::tr!(
                    lang,
                    "{n} failing test(s): {names}",
                    "{n} 个失败测试：{names}",
                    n = failed_code,
                    names = failed_names.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
                ),
                "tests",
                "confirmed",
                "high",
                crate::tr!(lang, "{n} test(s) ended in FAIL.", "{n} 个测试最终为 FAIL。", n = failed_code),
                evidence,
                vec![
                    tr(lang, "Re-run the failing test(s) in isolation to confirm they reproduce.", "单独重跑失败测试，确认可以复现。"),
                    tr(lang, "Compare with the previous/baseline run to see whether a change introduced the failures.", "与上次/基线运行对比，看是否是某项改动引入了失败。"),
                    tr(lang, "Capture an info-level log and crash dump for the failing run.", "为失败的运行采集 info 级日志和 crash dump。"),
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
                    missing.push(tr(lang, "Windows Application event log (.NET Runtime 1026 / Application Error 1000) around the end of this session", "本次会话结束时间点附近的 Windows Application 事件日志（.NET Runtime 1026 / Application Error 1000）"));
                }
                missing.push(tr(lang, "Crash dump from the failing run, if one was written", "失败运行生成的 crash dump（如果生成了的话）"));
                f.push(finding(
                    "tests-pending-abrupt",
                    crate::tr!(
                        lang,
                        "{n} unresolved pending test(s) with no clean shutdown: possible abrupt termination",
                        "{n} 个未决 pending 测试且没有正常关闭日志：可能异常终止",
                        n = pending_t
                    ),
                    "tests",
                    if confirmed_by_events { "confirmed" } else { "likely" },
                    "high",
                    if confirmed_by_events {
                        tr(
                            lang,
                            "Tests stayed pending and the log has no clean shutdown line; the attached Windows event evidence confirms an abrupt termination (unhandled .NET/CoreCLR exception).",
                            "测试停留在 pending 且日志没有正常关闭行；附带的 Windows 事件证据确认了异常终止（未处理的 .NET/CoreCLR 异常）。",
                        )
                    } else {
                        tr(
                            lang,
                            "Tests stayed pending and the log has no clean shutdown line. The process was probably terminated abruptly (for example a silent CoreCLR failfast in a finalizer).",
                            "测试停留在 pending 且日志没有正常关闭行。进程很可能是异常终止的（例如 finalizer 中的静默 CoreCLR failfast）。",
                        )
                    },
                    evidence,
                    vec![
                        tr(lang, "Check the Windows Application event log for .NET Runtime Event 1026 (managed stack) and Application Error 1000 (faulting module) at the end of this session.", "检查本次会话结束时的 Windows Application 事件日志，找 .NET Runtime Event 1026（托管堆栈）和 Application Error 1000（出错模块）。"),
                        tr(lang, "If Event 1026 shows GC.RunFinalizers / Internal_Finalize, treat it as a managed finalizer crash and look for the mod owning the managed object.", "如果 Event 1026 显示 GC.RunFinalizers / Internal_Finalize，按托管 finalizer 崩溃处理，找出拥有该托管对象的模组。"),
                        tr(lang, "Re-run the test suite and note the last test printed before it stops.", "重跑测试套件，记下停止前最后打印的测试。"),
                    ],
                ));
            } else {
                f.push(finding(
                    "tests-pending",
                    crate::tr!(lang, "{n} unresolved pending test(s)", "{n} 个未决 pending 测试", n = pending_t),
                    "tests",
                    "possible",
                    "medium",
                    tr(lang, "Some tests logged a pending placeholder and never recorded a final result.", "部分测试只记录了 pending 占位，从未记录最终结果。"),
                    evidence,
                    vec![tr(lang, "Check whether the test eventually finished and whether the log is complete.", "检查该测试最终是否完成，以及日志是否完整。")],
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
                    crate::tr!(lang, "Suite {suite} DONE counts disagree with parsed test lines", "suite {suite} 的 DONE 计数与解析出的测试行不一致", suite = suite.suite),
                    "tests",
                    "likely",
                    "medium",
                    tr(lang, "The log may be truncated, or a test was renamed between writes.", "日志可能被截断，或某个测试在写入之间被重命名。"),
                    evidence,
                    vec![tr(lang, "Check the end of the log for truncation and look for renamed tests in the suite.", "检查日志末尾是否截断，并查找 suite 中被重命名的测试。")],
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
            crate::tr!(
                lang,
                "{n} plugin(s) were skipped while loading: {names}",
                "加载时有 {n} 个 plugin(s) 被跳过：{names}",
                n = skipped.len(),
                names = names
            ),
            "plugins",
            "likely",
            "medium",
            tr(lang, "REFramework skipped loading at least one plugin, so its features are missing.", "REFramework 至少跳过了加载一个 plugin，因此其功能缺失。"),
            evidence,
            vec![
                tr(lang, "Fix the failure reason shown for each skipped plugin (for 'Access is denied' check file permissions, antivirus quarantine or read-only folders).", "按每个被跳过 plugin 显示的原因修复（'Access is denied' 时检查文件权限、杀软隔离或只读目录）。"),
                tr(lang, "Check that the plugin version requirement is satisfied by the installed REFramework version.", "确认已安装的 REFramework 版本满足该 plugin 的版本要求。"),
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
            tr(lang, "Log level hides info-level diagnostics", "日志级别屏蔽了 info 级诊断信息"),
            "log-quality",
            "info",
            "low",
            tr(lang, "Info-level messages are missing or stop early, so exception chains and VMContext details are incomplete.", "缺少 info 级消息或提前中断，导致异常链和 VMContext 细节不完整。"),
            evidence,
            vec![tr(lang, "Set the REFramework log level to info (or debug) and reproduce the problem.", "把 REFramework 日志级别设为 info（或 debug）后复现问题。")],
        ));
        missing.push(tr(lang, "Log recorded with info/debug logging enabled", "开启 info/debug 级别日志后记录的日志"));
    }
    let binary_file = result.warnings.iter().any(|w| w.contains("File looks binary"));
    if result.warnings.iter().any(|w| w.contains("No [REFramework] log lines were found")) {
        f.push(finding(
            "not-a-reframework-log",
            tr(lang, "No REFramework log lines were found", "没有找到 REFramework 日志行"),
            "log-quality",
            "unknown",
            "medium",
            if binary_file {
                tr(lang, "This file looks binary (NUL bytes in the first 64 KB); it is not a text log.", "这个文件看起来是二进制文件（前 64 KB 含 NUL 字节），不是文本日志。")
            } else {
                tr(lang, "This file does not look like a REFramework log, or it is empty.", "这个文件看起来不是 REFramework 日志，或者是空文件。")
            },
            Vec::new(),
            vec![tr(lang, "Check that REFramework is installed and that the correct re2_framework_log.txt was selected.", "确认已安装 REFramework，并且选对了 re2_framework_log.txt。")],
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
                    crate::tr!(
                        lang,
                        "{n} error/warning group(s) in a passing rftest run (top: {comp}: {sig})",
                        "通过的 rftest 运行中有 {n} 组 error/warning（最多：{comp}: {sig}）",
                        n = actionable.len(),
                        comp = top.component,
                        sig = clip_detail(&top.signature, 60)
                    ),
                    "errors",
                    "info",
                    "low",
                    tr(lang, "The log contains error/warning groups, but every rftest suite passed; these are likely expected diagnostics from the test run.", "日志中有 error/warning 组，但所有 rftest suite 都通过了；这些很可能是测试运行预期会产生的诊断信息。"),
                    evidence,
                    vec![tr(lang, "No action needed unless a test starts failing; then compare these groups against a passing baseline.", "除非测试开始失败，否则无需处理；若失败，把这些组与通过的基线对比。")],
                ));
            } else {
                f.push(finding(
                    "error-digest",
                    crate::tr!(
                        lang,
                        "{n} actionable error/warning group(s) in the log (top: {comp}: {sig})",
                        "日志中有 {n} 组可处理的 error/warning（最多：{comp}: {sig}）",
                        n = actionable.len(),
                        comp = top.component,
                        sig = clip_detail(&top.signature, 60)
                    ),
                    "errors",
                    "possible",
                    "medium",
                    tr(lang, "No crash or failing test was found, but the log contains repeated errors/warnings.", "没有发现崩溃或失败测试，但日志里有重复的 error/warning。"),
                    evidence,
                    vec![
                        crate::tr!(lang, "Inspect the top group from component '{comp}' and the mod/plugin that logs it.", "检查组件 '{comp}' 的 top group，以及打这条日志的 mod/plugin。", comp = top.component),
                        tr(lang, "Compare this log with a working baseline run to see which groups are new.", "与正常工作的基线运行对比，看哪些组是新增的。"),
                        tr(lang, "Enable debug logging if the message signature is not specific enough.", "如果消息签名不够具体，开启 debug 日志。"),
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
                tr(lang, "Managed finalizer crash confirmed by Windows Event 1026", "Windows Event 1026 确认的托管 finalizer 崩溃"),
                "crash",
                "confirmed",
                "high",
                tr(
                    lang,
                    "Windows Event 1026 shows an unhandled .NET exception on the GC finalizer thread (GC.RunFinalizers / Internal_Finalize). A managed object's finalizer threw, which usually points at a .NET mod/plugin object lifetime problem.",
                    "Windows Event 1026 显示 GC finalizer 线程（GC.RunFinalizers / Internal_Finalize）上有未处理的 .NET 异常。某个托管对象的 finalizer 抛出异常，通常指向 .NET mod/plugin 的对象生命周期问题。",
                ),
                evidence,
                vec![
                    tr(lang, "Check .NET mods/plugins for finalizers or for objects finalized after their native side was released (REFramework.NET ManagedObject lifetime).", "检查 .NET mod/plugin 的 finalizer，或是否在 native 侧释放后对象才被 finalize（REFramework.NET ManagedObject 生命周期）。"),
                    tr(lang, "Disable the .NET mod/plugin recently added (or named in the managed frames) and retry.", "禁用最近添加的（或托管堆栈帧点名的）.NET mod/plugin 后重试。"),
                    tr(lang, "Send the dump, log and Windows events to the mod author.", "把 dump、日志和 Windows 事件发给模组作者。"),
                ],
            ));
        } else if result.windows_events.iter().any(|e| e.provider == ".NET Runtime" || e.event_id == 1000) {
            has_major = true;
            // Event 1000 carries its own faulting module + offset: cross-check it against the dump.
            // A conflict means the event probably belongs to another run/process, so the attribution
            // must be downgraded instead of claiming confirmed evidence.
            let conflict: Option<String> = if let Some(d) = &result.crash_dump {
                if !d.faulting_module.is_empty() && !d.faulting_module_offset.is_empty() {
                    result
                        .windows_events
                        .iter()
                        .find(|e| {
                            e.event_id == 1000
                                && !e.faulting_module.is_empty()
                                && !e.fault_offset.is_empty()
                                && (!e.faulting_module.eq_ignore_ascii_case(&d.faulting_module)
                                    || e.fault_offset.trim().to_lowercase() != d.faulting_module_offset.trim().to_lowercase())
                        })
                        .map(|e| {
                            format!(
                                "Windows Event 1000 faulting module {} + {} conflicts with the crash dump faulting module {} + {}",
                                e.faulting_module, e.fault_offset, d.faulting_module, d.faulting_module_offset
                            )
                        })
                } else {
                    None
                }
            } else {
                None
            };
            let conflicting = conflict.is_some();
            if let Some(line) = &conflict {
                evidence.push(line.clone());
                missing.push(tr(
                    lang,
                    "Crash dump and Windows events from the same run that agree on the faulting module/offset",
                    "来自同一次运行且出错模块/偏移一致的 crash dump 与 Windows 事件",
                ));
            }
            f.push(finding(
                "windows-crash-event",
                if conflicting {
                    tr(lang, "Windows crash event matched, but conflicts with the crash dump", "匹配到 Windows 崩溃事件，但与 crash dump 冲突")
                } else {
                    tr(lang, "Windows crash event matched the end of this log", "Windows 崩溃事件与日志末尾匹配")
                },
                "crash",
                if conflicting { "possible" } else { "confirmed" },
                if conflicting { "medium" } else { "high" },
                if conflicting {
                    tr(
                        lang,
                        "Windows Application events (1026/1000) were written around the end of the log, but Event 1000's faulting module/offset disagrees with the attached crash dump. The event probably belongs to another run or process; treat this attribution as uncertain.",
                        "日志结束附近有 Windows Application 事件（1026/1000），但 Event 1000 的出错模块/偏移与附带的 crash dump 不一致。该事件很可能来自另一次运行或另一个进程，归因只能视为不确定。",
                    )
                } else {
                    tr(lang, "Windows Application events (1026/1000) were written for this application around the end of the log.", "日志结束时间附近，Windows Application 事件（1026/1000）记录了这个应用程序。")
                },
                evidence,
                vec![
                    tr(lang, "Inspect the faulting module and managed stack above; disable the owning mod/plugin and retry.", "检查上面的出错模块和托管堆栈；禁用所属 mod/plugin 后重试。"),
                    tr(lang, "Attach the events with --events-xml when sharing the report.", "分享报告时用 --events-xml 附上事件。"),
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
            crate::tr!(
                lang,
                "Repeated exceptions in the same call path (mod-side pattern): {owner}",
                "同一调用路径反复出现异常（模组侧模式）：{owner}",
                owner = owner
            ),
            "crash",
            "likely",
            "medium",
            tr(
                lang,
                "Repeated access violations in the same call path usually mean an invalid argument passed to an API (for example a wrong, wrong-type or already-released 'this' userdata), not a rendering or font problem. Treat it as a mod-side call-site issue to verify.",
                "同一调用路径反复出现 access violation，通常意味着传给 API 的参数无效（例如错误、类型不对或已释放的 'this' userdata），而不是渲染或字体问题。请按模组侧调用点问题来验证。",
            ),
            evidence,
            vec![
                tr(lang, "Check the value passed as self/this at the top call site: it must be a valid, still-alive userdata/object of the expected type.", "检查顶层调用点传入的 self/this：必须是有效、仍存活且类型正确的 userdata/对象。"),
                tr(lang, "Log or print argument types before the call and guard nil/released objects.", "在调用前记录/打印参数类型，并对 nil/已释放对象做保护。"),
                tr(lang, "If it started after a REFramework update, compare the API signature and behaviour between versions.", "如果是在 REFramework 更新后出现的，对比各版本间的 API 签名和行为。"),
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
            let reason = if p.detail.is_empty() {
                tr(lang, "no reason logged", "日志未记录原因")
            } else {
                p.detail.clone()
            };
            let mut evidence = vec![format!("skipped {}: {reason}", p.name)];
            if !p.path.is_empty() {
                evidence.push(format!("path: {}", p.path));
            }
            if !p.required_version.is_empty() {
                evidence.push(format!("required version: {}", p.required_version));
            }
            let mut actions = vec![
                tr(lang, "Fix the skip reason first: for 'Access is denied' check file permissions, antivirus quarantine and read-only folders.", "先修复被跳过的原因：'Access is denied' 时检查文件权限、杀软隔离和只读目录。"),
                tr(lang, "Verify the plugin filename/folder and that it targets the installed REFramework version.", "确认插件文件名/目录，以及它是否针对已安装的 REFramework 版本。"),
            ];
            if p.required_version.to_lowercase().starts_with("1.1") || p.required_version.to_lowercase().starts_with("1.2") {
                actions.push(tr(lang, "Compare the required REFramework version with the installed tag/commit shown in the log.", "把要求的 REFramework 版本与日志中显示的已安装 tag/commit 对比。"));
            }
            f.push(finding(
                "author-mod-not-loaded",
                crate::tr!(
                    lang,
                    "Your mod {name} was skipped while loading: {reason}",
                    "你的模组 {name} 在加载时被跳过：{reason}",
                    name = p.name,
                    reason = reason
                ),
                "plugins",
                "confirmed",
                "high",
                crate::tr!(
                    lang,
                    "Your plugin {name} is present in the log but REFramework skipped it, so your code never ran.",
                    "你的插件 {name} 出现在日志中但被 REFramework 跳过，所以你的代码从未执行。",
                    name = p.name
                ),
                evidence,
                actions,
            ));
        } else if !loaded_match && !dump_match && !script_match {
            let loaded: Vec<String> = result.environment.plugins.iter().filter(|p| p.status == "loaded").map(|p| p.name.clone()).collect();
            f.push(finding(
                "author-mod-not-observed",
                crate::tr!(
                    lang,
                    "Your mod '{name}' was not seen in this log or crash dump",
                    "在这份日志或 crash dump 中没有看到你的模组 '{name}'",
                    name = opts.mod_name
                ),
                "plugins",
                "info",
                "low",
                tr(lang, "No plugin, script or crash module matched the mod name you gave.", "没有插件、脚本或崩溃模块匹配你提供的模组名。"),
                vec![format!("Loaded plugins: {}", if loaded.is_empty() { "(none)".to_string() } else { loaded.join(", ") })],
                vec![tr(lang, "Check the plugin file name/folder and that REFramework loads it before debugging further.", "继续调试前，先检查插件文件名/目录，并确认 REFramework 已加载它。")],
            ));
        }
    }

    // ---- Common environment / rendering / loading failures ----
    let d3d = matching_error_events(
        result,
        &[
            "dxgi_error_device_removed",
            "dxgi_error_device_hung",
            "dxgi_error_device_reset",
            "dxgi_error_driver_internal_error",
            "device removed",
            "device hung",
        ],
    );
    if !d3d.is_empty() {
        has_major = true;
        let mut evidence = d3d.clone();
        if let Some(e) = result
            .windows_events
            .iter()
            .find(|e| e.event_id == 4101 || e.description.to_lowercase().contains("display driver"))
        {
            evidence.push(format!("Windows Event {} ({}): {}", e.event_id, e.provider, clip_detail(&e.summary, 120)));
        }
        f.push(finding(
            "d3d-device-lost",
            tr(lang, "GPU device lost / removed during rendering (D3D device removed/hung)", "渲染过程中 GPU 设备丢失（D3D device removed/hung）"),
            "crash",
            "confirmed",
            "high",
            tr(
                lang,
                "The log records a Direct3D/DXGI device-removed, device-hung or driver-reset error. The GPU stopped responding or the driver crashed/reset, so the game or a mod's rendering call failed.",
                "日志记录了 Direct3D/DXGI 设备被移除（device removed/hung）或驱动重置错误：GPU 停止响应或驱动崩溃/重置，导致游戏或模组的渲染调用失败。",
            ),
            evidence,
            vec![
                tr(lang, "Update or clean-install the GPU driver (use the vendor's clean install option / DDU if needed).", "更新或干净重装显卡驱动（必要时用厂商清洁安装或 DDU）。"),
                tr(lang, "Remove GPU overclocks/undervolts and check GPU temperatures and power limits; then retry the same scene.", "取消显卡超频/降压，检查显卡温度与功耗限制后重试同一场景。"),
                tr(lang, "Lower VRAM-heavy settings (textures, ray tracing, frame generation) or disable ReShade/overlay/upscaler mods to test.", "降低显存占用高的设置（纹理、光追、帧生成）或禁用 ReShade/覆盖层/超分辨率模组测试。"),
            ],
        ));
    }
    let driver = result.windows_events.iter().find(|e| {
        let text = format!("{} {} {}", e.provider, e.description, e.summary).to_lowercase();
        e.event_id == 4101
            || text.contains("display driver")
            || text.contains("nvlddmkm")
            || text.contains("amdkmdag")
            || text.contains("video tdr")
            || text.contains("video hardware error")
    });
    if let Some(e) = driver {
        has_major = true;
        f.push(finding(
            "gpu-driver-reset",
            tr(lang, "Windows logged a display driver crash/reset (TDR)", "Windows 事件记录到显卡驱动崩溃/重置（TDR）"),
            "crash",
            "confirmed",
            "high",
            tr(
                lang,
                "Windows Application events show the display driver stopped responding and recovered (or was reset). This matches GPU driver hangs, overclock instability or power/thermal problems and often produces a D3D device-removed error in the log.",
                "Windows 应用程序事件显示显卡驱动停止响应并重置（TDR），通常与驱动缺陷、超频不稳、供电或温度问题有关，并常伴随日志中的 D3D device removed 错误。",
            ),
            vec![format!(
                "Windows Event {} ({}): {}",
                e.event_id,
                e.provider,
                clip_detail(if e.summary.is_empty() { &e.description } else { &e.summary }, 160)
            )],
            vec![
                tr(lang, "Update or clean-install the GPU driver.", "更新或干净重装显卡驱动。"),
                tr(lang, "Reset GPU clocks/undervolt to stock and re-test the same scene.", "将显卡频率/电压恢复默认后重测同一场景。"),
                tr(lang, "If the crash keeps happening in the same game location, lower GPU load settings and check power/thermals.", "如果在同一游戏位置稳定复现，降低显卡负载设置并检查供电/散热。"),
            ],
        ));
    }
    let oom = matching_error_events(
        result,
        &[
            "std::bad_alloc",
            "bad_alloc",
            "out of memory",
            "outofmemory",
            "insufficient memory",
            "not enough memory",
            "paging file is too small",
            "ran out of memory",
        ],
    );
    if !oom.is_empty() {
        has_major = true;
        f.push(finding(
            "out-of-memory",
            tr(lang, "Out of memory during the run", "运行期间内存不足"),
            "crash",
            "likely",
            "medium",
            tr(
                lang,
                "The log records an allocation failure / out-of-memory error. A mod or the game requested more RAM/VRAM than was available; this may be a leak or a too-high texture/setting load.",
                "日志记录了内存分配失败（out of memory / bad_alloc）。模组或游戏申请的内存/显存超过可用量，可能是内存泄漏或纹理/画质设置过高。",
            ),
            oom,
            vec![
                tr(lang, "Close other memory-heavy apps, increase the Windows page file, and lower texture/VRAM-heavy settings.", "关闭其他占内存的程序，增大 Windows 页面文件，并降低纹理/显存占用高的设置。"),
                tr(lang, "Disable mods that load large assets/textures or run for a long time, one at a time, to find a leak.", "逐个禁用加载大量资源/纹理或长时间运行的模组，排查内存泄漏。"),
                tr(lang, "Capture a fresh log (or the crash dump) if it persists after freeing memory.", "如果释放内存后仍出现，重新抓取日志或 crash dump。"),
            ],
        ));
    }
    // Duplicate plugins: the same DLL basename loaded from two different folders.
    let mut by_base: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for d in &result.duplicate_plugins {
        by_base.insert(d.name.to_lowercase(), d.paths.clone());
    }
    if result.duplicate_plugins.is_empty() {
        for p in result.environment.plugins.iter().filter(|p| p.status != "skipped") {
            let raw = if p.path.is_empty() { p.name.as_str() } else { p.path.as_str() };
            let base = raw.rsplit(['\\', '/']).next().unwrap_or(raw).trim().to_lowercase();
            if base.is_empty() {
                continue;
            }
            let path = if p.path.is_empty() { p.name.clone() } else { p.path.clone() };
            let entry = by_base.entry(base).or_default();
            if !entry.iter().any(|e| e.eq_ignore_ascii_case(&path)) {
                entry.push(path);
            }
        }
    }
    let duplicates: Vec<(String, Vec<String>)> = by_base.into_iter().filter(|(_, paths)| paths.len() >= 2).collect();
    if !duplicates.is_empty() {
        let mut evidence = Vec::new();
        for (base, paths) in duplicates.iter().take(4) {
            evidence.push(format!("{base}: {}", paths.iter().take(3).cloned().collect::<Vec<_>>().join(" | ")));
        }
        let names: Vec<String> = duplicates.iter().map(|(b, _)| b.clone()).collect();
        f.push(finding(
            "plugin-duplicate",
            crate::tr!(lang, "Duplicate plugin copies loaded: {names}", "加载了重复的插件副本：{names}", names = names.join(", ")),
            "plugins",
            "likely",
            "medium",
            tr(
                lang,
                "The same plugin filename was loaded from more than one folder. Two copies of one plugin can double-hook functions, conflict over config/state or crash each other.",
                "同一个插件文件名从多个目录被加载。同一插件的两份副本可能重复挂钩、争用配置/状态或互相导致崩溃。",
            ),
            evidence,
            vec![
                tr(lang, "Keep only one copy of each plugin and move the others out of the game/plugins folders (do not delete until confirmed).", "每个插件只保留一份，把其余副本移出游戏/插件目录（确认前不要删除）。"),
                tr(lang, "Check both the game folder's plugins directory and any shared/global plugin folder configured for REFramework.", "同时检查游戏目录的 plugins 目录以及为 REFramework 配置的全局/共享插件目录。"),
                tr(lang, "Re-run and compare the loaded plugin list to confirm only one copy remains.", "重跑并对比已加载插件列表，确认只剩一份。"),
            ],
        ));
    }
    // Third-party overlays / upscalers / frame-gen / proxy DLLs seen in the dump or plugin list.
    let mut third_party: Vec<String> = Vec::new();
    // Plugin names/paths: an REFramework plugin named like an upscaler/frame-gen tool is a mod the
    // user installed deliberately. Dump modules: DLSS/FSR runtime DLLs (nvngx_dlss*.dll,
    // amd_fidelityfx_*.dll) ship with many modern games, so only ReShade/DXVK-style overlays or
    // translation layers are treated as a signal there.
    let plugin_needles = [
        "reshade",
        "nvngx_dlss",
        "nvngx_ngx",
        "dlssg",
        "dlss",
        "ffx_fsr",
        "fidelityfx",
        "fsr2",
        "fsr3",
        "dxvk",
        "rideshade",
        "framegen",
        "frame_gen",
    ];
    let dump_needles = ["reshade", "dxvk", "rideshade"];
    {
        let mut consider = |name: &str, label: &str, needles: &[&str], out: &mut Vec<String>| {
            let lower = name.to_lowercase();
            if needles.iter().any(|n| lower.contains(n)) {
                let item = format!("{label}: {name}");
                if !out.iter().any(|x| x == &item) {
                    out.push(item);
                }
            }
        };
        if let Some(d) = &result.crash_dump {
            for m in &d.non_system_modules {
                consider(&m.name, "dump module", &dump_needles, &mut third_party);
            }
            for p in &d.plugins {
                consider(p, "plugin at crash", &plugin_needles, &mut third_party);
            }
        }
        for p in &result.environment.plugins {
            consider(
                if p.path.is_empty() { &p.name } else { &p.path },
                "plugin",
                &plugin_needles,
                &mut third_party,
            );
        }
    }
    if !third_party.is_empty() {
        f.push(finding(
            "third-party-module",
            tr(lang, "Third-party overlay / upscaler / frame-generation / proxy modules present", "检测到第三方覆盖层 / 超分辨率 / 帧生成 / 代理模块"),
            "plugins",
            "likely",
            "medium",
            tr(
                lang,
                "Modules such as ReShade, DLSS/FSR upscalers, frame-generation mods or DXVK were loaded in this run. They hook the same rendering paths as REFramework and mods, so they are a common source of conflicts and crashes.",
                "本次运行加载了 ReShade、DLSS/FSR 超分、帧生成模组或 DXVK 等模块。它们与 REFramework 及模组挂钩相同的渲染路径，是冲突和崩溃的常见来源。",
            ),
            third_party,
            vec![
                tr(lang, "Disable upscaler/frame-gen mods and ReShade (ReShade, DLSS/FSR mods, DXVK) one at a time and retry.", "逐个禁用超分/帧生成模组与 ReShade（ReShade、DLSS/FSR 模组、DXVK）后重试。"),
                tr(lang, "If a proxy DLL (d3d11.dll/d3d12.dll/dxgi.dll/dinput8.dll in the game folder) is involved, keep only the one required by REFramework or the mod loader.", "如果涉及代理 DLL（游戏目录中的 d3d11.dll/d3d12.dll/dxgi.dll/dinput8.dll），只保留 REFramework 或模组加载器所需的那一个。"),
                tr(lang, "Re-test with overlays off; if the crash disappears, update the overlay/upscaler or report the conflict to its author.", "关闭覆盖层重测；如果崩溃消失，更新对应覆盖层/超分工具或向其作者反馈冲突。"),
            ],
        ));
    }
    // ---- Wine / Proton (+seh trace) ----
    if let Some(w) = &result.wine_trace {
        if !w.flood_groups.is_empty() {
            let mut evidence = vec![format!(
                "{} of {} dispatch_exception events are repeats in {} group(s); trace: {}",
                w.flood_total,
                w.total_dispatches,
                w.flood_groups.len(),
                w.source_name
            )];
            for g in w.flood_groups.iter().take(4) {
                evidence.push(format!(
                    "thread {} {} at 0x{} x{}{}",
                    g.thread,
                    g.code,
                    g.addr,
                    g.count,
                    if g.unwound { " (unwound)" } else { " (handled loop)" }
                ));
            }
            f.push(finding(
                "wine-exception-flood",
                tr(lang, "Wine/Proton +seh trace: handled exceptions repeat thousands of times (stutter cost)", "Wine/Proton +seh 日志：被处理的异常在同一地址重复上千次（拖慢/卡顿来源）"),
                "performance",
                "info",
                "info",
                tr(
                    lang,
                    "These dispatches are handled exceptions (Wine logs them, REFramework catches them and continues). They are not the fatal crash itself, but the repeated dispatch/unwind cost frame time and flood the +seh trace. If stutter started with a REFramework/plugin update, report the top address to the mod/core author.",
                    "这些是已处理的异常（Wine 记录后 REFramework 捕获并继续执行），本身不是致命崩溃；但反复派发/展开会拉高帧时间，并让 +seh 日志噪音很大。如果卡顿与某次 REFramework/插件更新同时出现，可把最上面的地址反馈给模组/核心作者。",
                ),
                evidence,
                vec![
                    tr(lang, "Use +seh only for short diagnostic runs; do not play with WINEDEBUG=+seh enabled.", "只在短时间诊断时使用 +seh，不要长期开启 WINEDEBUG=+seh 游玩。"),
                    tr(lang, "Note the top thread/address and check whether it came with a recent mod or REFramework update; disable that mod to A/B it.", "记录出现最多的线程/地址，检查是否随最近模组或 REFramework 更新出现，禁用对应模组做 A/B 对比。"),
                ],
            ));
        }
        if let Some(ev) = w.crash_events.last() {
            has_major = true;
            let mut evidence = vec![format!(
                "Wine +seh unwound exception 0x{} at 0x{} on thread {} ({} unwound dispatch(es) in {})",
                ev.code, ev.addr, ev.thread, w.unwound_total, w.source_name
            )];
            if !ev.ip.is_empty() {
                evidence.push(format!("rip=0x{}", ev.ip));
            }
            for (i, info) in ev.info.iter().enumerate().take(2) {
                if !info.is_empty() {
                    evidence.push(format!("info[{i}]=0x{info}"));
                }
            }
            let regs: Vec<String> = ["rip", "rsp", "rcx", "rdx", "rax", "rbx"]
                .iter()
                .filter_map(|k| ev.registers.get(*k).map(|v| format!("{k}=0x{v}")))
                .collect();
            if !regs.is_empty() {
                evidence.push(format!("registers: {}", regs.join(" ")));
            }
            for frame in ev.backtrace.iter().take(6) {
                evidence.push(format!("frame: {frame}"));
            }
            let top = ev.backtrace.first().map(|s| s.as_str()).unwrap_or("(no frames)");
            f.push(finding(
                "wine-crash",
                crate::tr!(
                    lang,
                    "Wine/Proton +seh trace ends in an unwound exception (top frame: {top})",
                    "Wine/Proton +seh 日志中出现展开的致命异常（最顶帧：{top}）",
                    top = top
                ),
                "crash",
                "confirmed",
                "high",
                tr(
                    lang,
                    "The Wine/Proton SEH trace shows an exception that unwound out of the crashed path (the same stack a crash dump/log would show). Use the top frame and registers to attribute it to a plugin, REFramework core or the game.",
                    "Wine/Proton 的 SEH 日志显示异常沿调用栈展开（等同于崩溃时的调用栈）。可根据最顶帧和寄存器判断属于插件、REFramework 核心还是游戏本体。",
                ),
                evidence,
                vec![
                    tr(lang, "Match the top frame against the plugins/crash dump from the same run: a module in plugins/ points at that plugin; a game .exe frame points at the game or a mod hooking it.", "把最顶帧与同一次运行的插件列表/crash dump 对照：位于 plugins/ 的模块指向对应插件，游戏 .exe 帧指向游戏本体或其上的模组挂钩。"),
                    tr(lang, "Try a different Proton-GE/Wine version (and DXVK/VKD3D build) and retry the same scene; Wine bugs often disappear on a newer runner.", "换用其他 Proton-GE/Wine 版本（及 DXVK/VKD3D 构建）重试同一场景；Wine 侧问题常在新版 runner 上消失。"),
                    tr(lang, "Disable recently added plugins/mod scripts and retry; attach log, +seh trace and the top frames when reporting.", "禁用最近添加的插件/脚本模组后重试；反馈时附上日志、+seh 轨迹和最顶帧。"),
                ],
            ));
        }
    }

    (f, missing)
}

pub fn diagnose_single(result: &AnalysisResult, opts: &DiagOptions) -> DiagnosisReport {
    let (mut findings, missing) = single_findings(result, opts);
    annotate(result, &mut findings, &opts.mod_name);
    let suspects = build_suspects(result, !result.windows_events.is_empty(), opts.lang);
    let retest = retest_steps(result, &opts.persona, &opts.mod_name, &suspects, opts.lang);
    let mode = if result.meta.total_lines == 0 && result.crash_dump.is_some() { "dump-only" } else { "single" };
    let suspects_out = if opts.persona == "player" { suspects } else { Vec::new() };
    let mut report = finalize(opts.lang, mode, &result.meta.source_name, &opts.persona, &opts.mod_name, findings, suspects_out, missing, retest);
    report.timeline = crate::timeline::build_timeline(result, &[], 12);
    report
}

pub fn diagnose_compare(cmp: &ComparisonResult, opts: &DiagOptions) -> DiagnosisReport {
    let lang = opts.lang;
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
            crate::tr!(
                lang,
                "{n} test(s) regressed or newly fail: {names}",
                "{n} 个测试回归或新增失败：{names}",
                n = bad.len(),
                names = bad.iter().take(3).map(|c| format!("{}: {}", c.suite, c.name)).collect::<Vec<_>>().join(", ")
            ),
            "tests",
            "confirmed",
            "high",
            tr(lang, "Tests that passed (or were absent) in the previous log now fail or stay pending in the newer log.", "上一份日志中通过（或不存在）的测试，在新日志中失败或停留在 pending。"),
            evidence,
            vec![
                tr(lang, "Open the failing test(s) and reproduce them in isolation.", "单独重跑失败的测试以复现。"),
                tr(lang, "Check what changed between the two runs: REFramework commit, config, plugins and new crash dumps.", "检查两次运行之间改了什么：REFramework commit、config、plugins 和新增 crash dump。"),
                tr(lang, "If the test triggers a crash, collect the dump and Windows Application events from the newer run.", "如果测试触发崩溃，收集新一次运行的 dump 和 Windows Application 事件。"),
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
            crate::tr!(
                lang,
                "{n} new fault group(s) appeared after the change",
                "改动后新增了 {n} 个 fault group",
                n = cmp.new_groups.len()
            ),
            "crash",
            "confirmed",
            "high",
            tr(lang, "Fault groups that were absent in the previous log appear in the newer log.", "上一份日志中没有的 fault group 出现在了新日志中。"),
            evidence,
            vec![
                tr(lang, "Attribute the new fault group to what changed between the runs (enabled mod, config, commit).", "把新的 fault group 归因到两次运行间的变化（启用的模组、config、commit）。"),
                tr(lang, "Correlate its RIP/method with the failing tests and any new crash dump.", "把它的 RIP/method 与失败测试及新增 crash dump 关联起来。"),
            ],
        ));
        if cmp.after.crash_dump.is_none() {
            missing.push(tr(lang, "Crash dump from the newer run", "新一次运行的 crash dump"));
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
            tr(lang, "REFramework environment changed between the two runs", "两次运行之间 REFramework 环境发生了变化"),
            "environment",
            if breaking { "likely" } else { "info" },
            if breaking { "medium" } else { "low" },
            if breaking {
                tr(
                    lang,
                    "The REFramework build/TDB changed and the newer run has regressions or new faults; an API or behaviour change in the update is a likely cause.",
                    "REFramework 构建/TDB 发生了变化，且新运行出现回归或新 fault；更新中的 API 或行为变化很可能是原因。",
                )
            } else {
                tr(
                    lang,
                    "The REFramework build/TDB changed between the two runs; keep this in mind when comparing behaviour.",
                    "两次运行之间 REFramework 构建/TDB 变了；对比行为时请留意这一点。",
                )
            },
            evidence,
            vec![
                tr(lang, "Check the REFramework changelog / commit diff for the affected APIs and behaviours.", "查看 REFramework changelog / commit diff 中受影响 API 和行为的变化。"),
                tr(lang, "If a specific call or test regressed, compare its usage and arguments between the two builds.", "如果某个调用或测试回归，对比它在两个构建中的用法和参数。"),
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
            crate::tr!(
                lang,
                "Fault disappeared after disabling {names} (A/B retest)",
                "禁用 {names} 后故障消失（A/B 复测）",
                names = disabled.join(", ")
            ),
            "resolution",
            "confirmed",
            "high",
            tr(
                lang,
                "The fault group present in the older log is gone in the newer log, and the listed plugin(s) were no longer loaded. This is retest evidence linking the fault to those plugin(s).",
                "旧日志中存在的 fault group 在新日志中消失，且列出的 plugin(s) 不再被加载。这是把故障与这些 plugin(s) 关联起来的复测证据。",
            ),
            evidence,
            vec![
                tr(lang, "Keep the disabled plugin(s) out (or update them) and report the issue to the plugin author.", "保持禁用这些 plugin(s)（或更新它们），并把问题反馈给插件作者。"),
                tr(lang, "Re-enable them one at a time to double-check the attribution.", "逐个重新启用它们，再次确认归因。"),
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
            crate::tr!(lang, "{n} test(s) fixed or resolved", "{n} 个测试已修复或已解决", n = improved.len()),
            "tests",
            "info",
            "low",
            tr(lang, "Some tests that previously failed or were pending now pass.", "之前失败或 pending 的部分测试现在通过了。"),
            improved
                .iter()
                .take(4)
                .map(|c| format!("{}: {} ({} -> {})", c.suite, c.name, c.before.clone().unwrap_or_default(), c.after.clone().unwrap_or_default()))
                .collect(),
            Vec::new(),
        ));
    }
    // Config diff (re2_fw_config.txt) between the two runs, when supplied.
    if !cmp.config_changes.is_empty() {
        let breaking_cfg = !bad.is_empty() || !cmp.new_groups.is_empty();
        let evidence: Vec<String> = cmp
            .config_changes
            .iter()
            .map(|c| {
                format!(
                    "{}: {} -> {}",
                    c.key,
                    c.before.clone().unwrap_or_else(|| "(not set)".to_string()),
                    c.after.clone().unwrap_or_else(|| "(not set)".to_string())
                )
            })
            .collect();
        let keys = cmp.config_changes.iter().take(4).map(|c| c.key.clone()).collect::<Vec<_>>().join(", ");
        extra.push(finding(
            "config-changes",
            crate::tr!(
                lang,
                "{n} re2_fw_config.txt key(s) changed between the runs: {keys}",
                "两次运行之间有 {n} 个 re2_fw_config.txt 键发生变化：{keys}",
                n = cmp.config_changes.len(),
                keys = keys
            ),
            "config",
            if breaking_cfg { "likely" } else { "info" },
            if breaking_cfg { "medium" } else { "low" },
            if breaking_cfg {
                tr(lang, "The config differs between the two runs and the newer run has regressions or new faults; a config switch may be involved.", "两次运行的 config 不同，且新运行出现回归或新 fault；可能与某个配置开关有关。")
            } else {
                tr(lang, "These re2_fw_config.txt keys differ between the two runs; check whether the change was intended before comparing behaviour.", "两次运行之间这些 re2_fw_config.txt 键不同；对比行为前先确认改动是否有意为之。")
            },
            evidence,
            vec![
                tr(lang, "Confirm whether each changed key was intended (mod settings, log level, feature switches).", "确认每个变化的键是否有意修改（模组设置、日志级别、功能开关）。"),
                tr(lang, "Re-run with the previous config to see whether the regression or new fault disappears.", "用之前的 config 重跑，看回归或新 fault 是否消失。"),
            ],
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
        } else if f.id == "config-changes" {
            f.attribution = Attribution { side: "environment".to_string(), owner: "re2_fw_config.txt".to_string(), proof: if f.confidence == "likely" { "suspect".to_string() } else { "info".to_string() } };
        }
    }
    let suspects = build_suspects(&cmp.after, !cmp.after.windows_events.is_empty(), lang);
    let retest = retest_steps(&cmp.after, &opts.persona, &opts.mod_name, &suspects, lang);
    let label = format!("{} -> {}", cmp.before.meta.source_name, cmp.after.meta.source_name);
    let suspects_out = if opts.persona == "player" { suspects } else { Vec::new() };
    let mut report = finalize(lang, "compare", &label, &opts.persona, &opts.mod_name, findings, suspects_out, missing, retest);
    let extra: Vec<TimelineEntry> = cmp
        .config_changes
        .iter()
        .map(|c| TimelineEntry {
            timestamp: String::new(),
            kind: "config".to_string(),
            text: format!(
                "config changed: {} {} -> {}",
                c.key,
                c.before.clone().unwrap_or_else(|| "(unset)".to_string()),
                c.after.clone().unwrap_or_else(|| "(unset)".to_string())
            ),
        })
        .collect();
    report.timeline = crate::timeline::build_timeline(&cmp.after, &extra, 12);
    report
}

// ---------------- Rendering ----------------

pub fn render_diagnosis_text(report: &DiagnosisReport) -> String {
    let lang = report.lang;
    let zh = lang.is_zh();
    let mut lines: Vec<String> = Vec::new();
    lines.push(tr(lang, "re-log-triage diagnosis", "re-log-triage 诊断"));
    lines.push(String::new());
    if zh {
        let persona_zh = if report.persona == "author" { "模组作者" } else { "玩家" };
        lines.push(format!(
            "模式：{} · 视角：{}（{}）· 范围：{}",
            report.mode, persona_zh, report.persona, report.source
        ));
    } else {
        lines.push(format!("Mode: {}", report.mode));
        lines.push(format!("Persona: {}", report.persona));
        lines.push(format!("Scope: {}", report.source));
    }
    let colon = if zh { "：" } else { ": " };
    lines.push(format!("{}{colon}{}", tr(lang, "Verdict", "结论"), report.verdict));
    lines.push(format!("{}{colon}{}", tr(lang, "Confidence", "置信度"), report.confidence));
    let status = if report.healthy {
        tr(lang, "no problem detected", "未发现问题（no problem detected）")
    } else {
        tr(lang, "action needed", "需要处理（action needed）")
    };
    lines.push(format!("{}{colon}{status}", tr(lang, "Status", "状态")));
    lines.push(format!("{}{colon}{}", tr(lang, "Contact", "该找谁"), report.contact.label));
    if !report.contact.owner.is_empty() {
        lines.push(format!("  {}{colon}{}", tr(lang, "Owner", "归属"), report.contact.owner));
    }
    if !report.contact.reason.is_empty() {
        lines.push(format!("  {}{colon}{}", tr(lang, "Why", "原因"), report.contact.reason));
    }
    if !report.healthy && !report.findings.is_empty() {
        lines.push(String::new());
        if zh {
            lines.push(format!("发现（{} 条，按优先级）：", report.findings.len()));
        } else {
            lines.push(format!("Findings ({}) in priority order:", report.findings.len()));
        }
        for (i, f) in report.findings.iter().enumerate() {
            let attr = &f.attribution;
            let mut tag = format!("{}/{}", f.confidence, f.severity);
            if !attr.proof.is_empty() {
                tag.push_str(&format!(", proof: {}", attr.proof));
            }
            if !f.basis.is_empty() {
                tag.push_str(&format!(", basis: {}", f.basis));
            }
            if !f.claim_class.is_empty() {
                tag.push_str(&format!(", class: {}", f.claim_class));
            }
            if !attr.side.is_empty() && attr.side != "unknown" {
                tag.push_str(&format!(", side: {}", attr.side));
            }
            if !attr.owner.is_empty() {
                tag.push_str(&format!(", owner: {}", attr.owner));
            }
            if zh {
                lines.push(format!("  {}. [{tag}] {}：{}", i + 1, f.category, f.title));
            } else {
                lines.push(format!("  {}. [{tag}] {}: {}", i + 1, f.category, f.title));
            }
            lines.push(format!("     {}", f.summary));
            if !f.evidence.is_empty() {
                lines.push(format!("     {}{colon}", tr(lang, "Evidence", "证据")));
                for e in &f.evidence {
                    lines.push(format!("       - {e}"));
                }
            }
            if !f.actions.is_empty() {
                lines.push(format!("     {}{colon}", tr(lang, "What to do", "建议")));
                for a in &f.actions {
                    lines.push(format!("       - {a}"));
                }
            }
        }
    }
    if !report.suspects.is_empty() {
        lines.push(String::new());
        lines.push(tr(
            lang,
            "Suspects (disable one at a time by moving it out; do not delete files yet):",
            "嫌疑人排序（一次只处理一个，先备份移出，不要删除文件）：",
        ));
        for (i, s) in report.suspects.iter().enumerate() {
            lines.push(format!("  {}. [{}] {} {}: {}", i + 1, s.strength, s.kind, s.name, s.reason));
        }
    }
    if !report.missing_evidence.is_empty() {
        lines.push(String::new());
        lines.push(tr(
            lang,
            "Missing evidence that would confirm or rule out the findings:",
            "还缺的证据（用于确认或排除以上发现）：",
        ));
        for m in &report.missing_evidence {
            lines.push(format!("  - {m}"));
        }
        if !report.missing_evidence_hints.is_empty() {
            lines.push(format!("  {}:", tr(lang, "How to collect", "如何补齐")));
            for h in &report.missing_evidence_hints {
                lines.push(format!("  - {h}"));
            }
        }
    }
    if !report.timeline.is_empty() {
        lines.push(String::new());
        lines.push(tr(
            lang,
            "Timeline (last changes before the end):",
            "时间线（结束前的最后变化）：",
        ));
        for e in &report.timeline {
            let ts = if e.timestamp.is_empty() { "(no timestamp)" } else { e.timestamp.as_str() };
            lines.push(format!("  - [{ts}] {}: {}", e.kind, e.text));
        }
    }
    if !report.next_steps.is_empty() {
        lines.push(String::new());
        lines.push(format!("{}{colon}", tr(lang, "Next steps", "下一步")));
        for (i, step) in report.next_steps.iter().enumerate() {
            lines.push(format!("  {}. {step}", i + 1));
        }
    }
    if !report.retest.is_empty() {
        lines.push(String::new());
        lines.push(format!("{}{colon}", tr(lang, "Retest checklist", "复测清单")));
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
    let lang = report.lang;
    let zh = lang.is_zh();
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
        if !f.basis.is_empty() {
            attr_bits.push(format!("basis: {}", f.basis));
        }
        if !f.claim_class.is_empty() {
            attr_bits.push(format!("class: {}", f.claim_class));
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
            cards.push_str(&format!("<h4>{}</h4><ul>", tr(lang, "Evidence", "证据")));
            for e in &f.evidence {
                cards.push_str(&format!("<li>{}</li>", esc(e)));
            }
            cards.push_str("</ul>");
        }
        if !f.actions.is_empty() {
            cards.push_str(&format!("<h4>{}</h4><ol>", tr(lang, "What to do", "建议")));
            for a in &f.actions {
                cards.push_str(&format!("<li>{}</li>", esc(a)));
            }
            cards.push_str("</ol>");
        }
        cards.push_str("</article>");
    }
    if report.healthy {
        cards.push_str(&format!(
            "<article class=\"card\"><h3>{}</h3><p>{}</p></article>",
            tr(lang, "No problem detected", "未发现问题"),
            esc(&report.findings.first().map(|f| f.summary.clone()).unwrap_or_default())
        ));
    }
    let mut suspects_html = String::new();
    if !report.suspects.is_empty() {
        suspects_html.push_str(&format!(
            "<section class=\"panel\"><h2>{}</h2><ul>",
            tr(
                lang,
                "Suspects (disable one at a time by moving it out; never move out core components marked infrastructure)",
                "嫌疑人排序（一次只处理一个，先备份移出；标为 infrastructure 的核心组件勿移出）"
            )
        ));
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
        retest_html.push_str(&format!("<section class=\"panel\"><h2>{}</h2><ol>", tr(lang, "Retest checklist", "复测清单")));
        for s in &report.retest {
            retest_html.push_str(&format!("<li>{}</li>", esc(s)));
        }
        retest_html.push_str("</ol></section>");
    }
    let mut missing = String::new();
    if !report.missing_evidence.is_empty() {
        missing.push_str(&format!("<section class=\"panel\"><h2>{}</h2><ul>", tr(lang, "Missing evidence", "还缺的证据")));
        for m in &report.missing_evidence {
            missing.push_str(&format!("<li>{}</li>", esc(m)));
        }
        missing.push_str("</ul>");
        if !report.missing_evidence_hints.is_empty() {
            missing.push_str(&format!("<h4>{}</h4><ul>", tr(lang, "How to collect", "如何补齐")));
            for h in &report.missing_evidence_hints {
                missing.push_str(&format!("<li>{}</li>", esc(h)));
            }
            missing.push_str("</ul>");
        }
        missing.push_str("</section>");
    }
    let mut alert_html = String::new();
    if report.findings.iter().any(|f| f.id == "test-helper-missing" || f.id == "run-incomplete") {
        alert_html = format!(
            "<div class=\"env-alert\"><b>{}</b></div>",
            esc(&tr(
                lang,
                "Test run environment issue: this is not a failure in the code under test; fix the test setup first, then judge the test results.",
                "测试运行环境问题：这不是被测代码失败；先按下方建议修好测试环境，再看测试结果。",
            ))
        );
    }
    let mut timeline_html = String::new();
    if !report.timeline.is_empty() {
        timeline_html.push_str(&format!(
            "<section class=\"panel\"><h2>{}</h2><ul>",
            tr(lang, "Timeline (last changes before the end)", "时间线（结束前的最后变化）")
        ));
        for e in &report.timeline {
            timeline_html.push_str(&format!(
                "<li><code>{}</code> <b>{}</b> — {}</li>",
                if e.timestamp.is_empty() { "(no timestamp)" } else { &e.timestamp },
                esc(&e.kind),
                esc(&e.text)
            ));
        }
        timeline_html.push_str("</ul></section>");
    }
    let mut steps = String::new();
    if !report.next_steps.is_empty() {
        steps.push_str(&format!("<section class=\"panel\"><h2>{}</h2><ol>", tr(lang, "Next steps", "下一步")));
        for s in &report.next_steps {
            steps.push_str(&format!("<li>{}</li>", esc(s)));
        }
        steps.push_str("</ol></section>");
    }
    let contact_html = format!(
        "<section class=\"panel\"><h2>{}</h2><p><b>{}</b>{}</p><p>{}</p></section>",
        tr(lang, "Who to contact", "该找谁"),
        esc(&report.contact.label),
        if report.contact.owner.is_empty() { String::new() } else { format!(" — <code>{}</code>", esc(&report.contact.owner)) },
        esc(&report.contact.reason)
    );
    let page_title = if report.healthy {
        format!("{} · re-log-triage", tr(lang, "No problem detected", "未发现问题"))
    } else {
        format!("{} · re-log-triage", report.verdict)
    };
    let html_lang = lang.code();
    format!(
        "<!DOCTYPE html>\n<html lang=\"{html_lang}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{}</title><style>\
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
.env-alert{{background:#fff7e6;border:1px solid #f0c36d;border-left:5px solid #d48806;border-radius:8px;padding:10px 14px;margin:0 0 12px;color:#5c3b00}}\
footer{{color:#6b7787;font-size:12px;text-align:center;margin:18px 0}}</style></head><body><main>\
<div class=\"verdict\"><span class=\"badge {badge_class}\">{badge_text}</span><h1>{}</h1><p>{}</p><p>{}</p></div>\
 {}{}{}{}{}{}{}{}\
<footer>{}</footer>\
</main></body></html>\n",
        esc(&page_title),
        esc(&report.verdict),
        if zh {
            format!("模式：{} · 视角：{}（{}）· 范围：{}", esc(&report.mode), if report.persona == "author" { "模组作者" } else { "玩家" }, esc(&report.persona), esc(&report.source))
        } else {
            format!("Mode: {} &middot; Persona: {} &middot; Scope: {}", esc(&report.mode), esc(&report.persona), esc(&report.source))
        },
        format!("{}：{}", tr(lang, "Confidence", "置信度"), esc(&report.confidence)),
        alert_html,
        cards,
        contact_html,
        suspects_html,
        missing,
        timeline_html,
        steps,
        retest_html,
        tr(
            lang,
            "re-log-triage diagnosis &middot; offline, evidence-based, no data leaves this machine",
            "re-log-triage 诊断 &middot; 离线、证据驱动，数据不离开本机"
        )
    )
}

/// Plain-text card the user can copy into a forum post / issue / chat ("复制给我去提问").
pub fn render_ask_card(report: &DiagnosisReport) -> String {
    let lang = report.lang;
    let zh = lang.is_zh();
    let mut l: Vec<String> = Vec::new();
    if zh {
        l.push("【re-log-triage 诊断摘要，请帮我看看 / paste this when asking for help】".to_string());
        l.push(format!("结论 / Verdict: {} (置信度 confidence: {})", report.verdict, report.confidence));
    } else {
        l.push("[re-log-triage diagnosis summary - paste this when asking for help]".to_string());
        l.push(format!("Verdict: {} (confidence: {})", report.verdict, report.confidence));
    }
    let mut who = format!("{}: {}", tr(lang, "Contact", "该找谁 / Contact"), report.contact.label);
    if !report.contact.owner.is_empty() {
        who.push_str(&format!(" — {}", report.contact.owner));
    }
    l.push(who);
    if !report.contact.reason.is_empty() {
        l.push(format!("{}: {}", tr(lang, "Why", "原因 / Why"), report.contact.reason));
    }
    if !report.healthy {
        l.push(String::new());
        l.push(tr(lang, "Key evidence:", "关键证据 / Key evidence:").to_string());
        for f in report.findings.iter().filter(|f| confidence_rank(&f.confidence) > 0).take(3) {
            l.push(format!("- [{}] {}", f.confidence, f.title));
            l.push(format!("  {}", f.summary));
            for e in f.evidence.iter().take(3) {
                l.push(format!("  · {e}"));
            }
        }
        if !report.next_steps.is_empty() {
            l.push(String::new());
            l.push(tr(lang, "Steps I tried / plan to try:", "我已尝试/准备做的步骤 / Steps:").to_string());
            for (i, s) in report.next_steps.iter().enumerate() {
                l.push(format!("{}. {}", i + 1, s));
            }
        }
        let actionable: Vec<&Suspect> = report.suspects.iter().filter(|s| s.strength != "infrastructure").take(3).collect();
        if !actionable.is_empty() {
            let names: Vec<String> = actionable.iter().map(|s| format!("{} [{}]", s.name, s.strength)).collect();
            l.push(format!("{}: {}", tr(lang, "Suspects", "可疑模组 / Suspects"), names.join(", ")));
        }
        let infra: Vec<&Suspect> = report.suspects.iter().filter(|s| s.strength == "infrastructure").collect();
        if !infra.is_empty() {
            let names: Vec<&str> = infra.iter().map(|s| s.name.as_str()).collect();
            l.push(format!(
                "{}: {}",
                tr(lang, "Core components (do not move out)", "核心组件（勿移出） / Core components"),
                names.join(", ")
            ));
        }
        if !report.missing_evidence.is_empty() {
            l.push(format!("{}: {}", tr(lang, "Missing evidence", "还缺证据 / Missing"), report.missing_evidence.join("; ")));
        }
    }
    l.join("\n")
}
