//! Data models for re-log-triage (Rust rewrite of the Python reference).
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogMeta {
    pub source_path: String,
    pub source_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub total_lines: usize,
    pub non_empty_lines: usize,
    pub reframework_lines: usize,
    pub first_timestamp: Option<String>,
    pub last_timestamp: Option<String>,
    pub duration_seconds: Option<f64>,
    pub level_counts: std::collections::BTreeMap<String, usize>,
    pub first_info_timestamp: Option<String>,
    pub last_info_timestamp: Option<String>,
    pub info_line_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FaultGroup {
    pub kind: String,
    pub rip: String,
    pub method: String,
    pub count: usize,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub sample_frames: Vec<String>,
    pub registers: std::collections::BTreeMap<String, String>,
    pub avg_block_lines: f64,
    pub min_block_lines: usize,
    pub max_block_lines: usize,
}

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SuppressedRepeat {
    pub rip: String,
    /// Return address of the caller that reached the faulting RIP (REFramework PR #1921 logs). Empty on older logs.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub caller: String,
    pub count: usize,
    /// Highest `repeat N` printed for this site (2 = the first suppressed repeat). 0 on older logs.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub last_repeat: usize,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
}

/// A problem with the test run itself rather than with a failing assertion.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TestAnomaly {
    /// `helper-missing` (tests/plugin helper not registered: stale or missing rftest_plugin.dll),
    /// `run-incomplete` (game exited before TerminateScene / shutdown test did not run),
    /// `expected-skip` (SKIP because the game's TDB version does not have the feature under test).
    pub kind: String,
    pub suite: String,
    pub count: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScriptRun {
    pub path: String,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub loads: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GlobalException {
    pub timestamp: Option<String>,
    pub code: String,
    pub rip: String,
    pub method: String,
    pub module_base: String,
    pub module_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginInfo {
    pub name: String,
    pub path: String,
    pub status: String,
    pub detail: String,
    pub required_version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnvironmentInfo {
    pub commit: String,
    pub tag: String,
    pub branch: String,
    pub build_date: String,
    pub build_time: String,
    pub commits_past_tag: String,
    pub game: String,
    pub game_module_base: String,
    pub game_module_size: String,
    pub game_path: String,
    pub tdb_version: String,
    pub os_version: String,
    pub plugins: Vec<PluginInfo>,
}

impl EnvironmentInfo {
    pub fn has_data(&self) -> bool {
        !(self.commit.is_empty()
            && self.tag.is_empty()
            && self.branch.is_empty()
            && self.build_date.is_empty()
            && self.game.is_empty()
            && self.game_path.is_empty()
            && self.game_module_base.is_empty()
            && self.tdb_version.is_empty()
            && self.os_version.is_empty()
            && self.plugins.is_empty())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogEventGroup {
    pub component: String,
    pub signature: String,
    pub level: String,
    pub count: usize,
    pub example: String,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub is_noise: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SidecarMetrics {
    pub source: String,
    pub values: Map<String, Value>,
    pub truncated: bool,
    pub skipped: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DumpModule {
    pub name: String,
    pub path: String,
    pub base: String,
    pub size: u64,
    pub category: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackFrame {
    pub index: usize,
    pub module: String,
    pub module_offset: String,
    pub function: String,
    pub file: String,
    pub line: Option<u32>,
    pub trust: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackwalkInfo {
    pub source: String,
    pub binary: String,
    pub crash_type: String,
    pub crash_address: String,
    pub crashing_thread_id: Option<u32>,
    pub frames: Vec<StackFrame>,
    pub module_count: usize,
    pub loaded_symbols: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackCandidate {
    pub stack_offset: String,
    pub value: String,
    pub module: String,
    pub module_offset: String,
    pub category: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrashDumpInfo {
    pub source_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub exception_code: String,
    pub exception_address: String,
    pub exception_thread_id: Option<u32>,
    pub faulting_module: String,
    pub faulting_module_path: String,
    pub faulting_module_base: String,
    pub faulting_module_offset: String,
    pub faulting_category: String,
    pub module_count: usize,
    pub processor_arch: String,
    pub os_version: String,
    pub non_system_modules: Vec<DumpModule>,
    pub plugins: Vec<String>,
    pub log_match: String,
    pub log_note: String,
    pub stackwalk: Option<StackwalkInfo>,
    pub exception_kind: String,
    pub exception_operation: String,
    pub exception_access_address: String,
    pub exception_parameters: Vec<String>,
    pub registers: std::collections::BTreeMap<String, String>,
    pub context_note: String,
    pub module_base_check: String,
    pub stack_candidates: Vec<StackCandidate>,
    pub stack_scan_note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TestCase {
    pub suite: String,
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TestSuiteResult {
    pub suite: String,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub pending: usize,
    pub pending_resolved: usize,
    pub done_pass: Option<i64>,
    pub done_fail: Option<i64>,
    pub done_skip: Option<i64>,
    pub done_snapshots: usize,
    pub counts_match_done: Option<bool>,
    pub tests: Vec<TestCase>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WindowsEvent {
    pub provider: String,
    pub event_id: i64,
    pub timestamp_utc: String,
    pub application: String,
    pub application_path: String,
    pub faulting_module: String,
    pub module_version: String,
    pub exception_code: String,
    pub fault_offset: String,
    pub coreclr_version: String,
    pub dotnet_version: String,
    pub description: String,
    pub stack: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub meta: LogMeta,
    pub call_stack_total: usize,
    pub kind_counts: std::collections::BTreeMap<String, usize>,
    pub fault_groups: Vec<FaultGroup>,
    pub invoke_errors: usize,
    pub invoke_error_methods: std::collections::BTreeMap<String, usize>,
    pub managed_exceptions: usize,
    pub managed_exception_types: std::collections::BTreeMap<String, usize>,
    pub suppressed_total: usize,
    pub suppressed_repeats: Vec<SuppressedRepeat>,
    pub vmcontext_caught: usize,
    pub global_exceptions: Vec<GlobalException>,
    pub scripts: Vec<ScriptRun>,
    pub test_suites: Vec<TestSuiteResult>,
    /// `results-json` when `reframework/data/rftest/results/*.json` next to the log was read; empty otherwise.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub test_results_source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub test_anomalies: Vec<TestAnomaly>,
    /// `[REVTableHook] Restoring method N ... to original ...` lines (REFramework PR #1920 wording).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub vtable_restores: usize,
    /// `[REFrameworkConfig] Skipping font <path>: <reason>` lines (unreadable font/link skipped at startup).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_fonts: Vec<String>,
    /// `[IntegrityCheckBypass] Restored descriptor <addr> func pointer to ... in job func validation` lines (#1902).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub job_restores: usize,
    /// Debug-logged skipped stale job restores (cache mismatch -> noop_job); 0 on normal builds.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub job_restore_skips: usize,
    /// `[IntegrityCheckBypass] NtProtectVirtualMemory ... failed with ...` lines (pre-existing noise in #1902 logs).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub nt_protect_failures: usize,
    /// Same plugin filename loaded from two or more different paths (double-hook / conflict risk).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub duplicate_plugins: Vec<DuplicatePlugin>,
    pub environment: EnvironmentInfo,
    pub event_groups: Vec<LogEventGroup>,
    pub sidecar: Vec<SidecarMetrics>,
    pub crash_dump: Option<CrashDumpInfo>,
    pub windows_events: Vec<WindowsEvent>,
    /// Parsed Wine/Proton `+seh` trace (stderr) attached from `--wine-log` or a sibling log file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wine_trace: Option<WineTraceSummary>,
    pub warnings: Vec<String>,
    pub avg_invoke_block_lines: Option<f64>,
    pub median_invoke_block_lines: Option<f64>,
}

pub fn test_totals(suites: &[TestSuiteResult]) -> (usize, usize, usize, usize, usize) {
    let mut passed = 0;
    let mut failed = 0;
    let mut skipped = 0;
    let mut pending = 0;
    let mut resolved = 0;
    for s in suites {
        passed += s.passed;
        failed += s.failed;
        skipped += s.skipped;
        pending += s.pending;
        resolved += s.pending_resolved;
    }
    (passed, failed, skipped, pending, resolved)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MetricRow {
    pub key: String,
    pub label: String,
    pub before: Option<f64>,
    pub after: Option<f64>,
    pub delta: Option<f64>,
    pub delta_pct: Option<f64>,
    pub unit: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GroupDelta {
    pub kind: String,
    pub rip: String,
    pub method: String,
    pub before: i64,
    pub after: i64,
    pub delta: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TestCaseDelta {
    pub suite: String,
    pub name: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub change: String,
    pub before_detail: String,
    pub after_detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigChange {
    pub key: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ComparisonResult {
    pub before: AnalysisResult,
    pub after: AnalysisResult,
    pub metrics: Vec<MetricRow>,
    pub groups: Vec<GroupDelta>,
    pub new_groups: Vec<GroupDelta>,
    pub removed_groups: Vec<GroupDelta>,
    pub test_changes: Vec<TestCaseDelta>,
    pub sidecar_deltas: Vec<MetricRow>,
    /// re2_fw_config.txt keys that differ between the two runs (only when configs were supplied).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_changes: Vec<ConfigChange>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MatrixRow {
    pub label: String,
    pub source_name: String,
    pub log_path: String,
    /// Runtime platform inferred for this row (`wine`/`proton` when a Wine `+seh` trace or
    /// wine-named log is present); empty for native Windows runs.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub platform: String,
    pub dump_source: String,
    pub game: String,
    pub tdb_version: String,
    pub ref_commit: String,
    pub ref_tag: String,
    pub ref_build: String,
    pub plugins_loaded: usize,
    pub dumps: usize,
    pub top_fault: String,
    pub tests_passed: usize,
    pub tests_failed: usize,
    pub tests_skipped: usize,
    pub tests_pending: usize,
    /// Suppressed repeated faults in this run (matches the normalized `fault occurrences` view).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub suppressed: usize,
    /// Test-run anomalies (helper-missing, run-incomplete, expected-skip ...) as one-line strings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub test_anomalies: Vec<String>,
    pub suites: String,
    pub failing: Vec<String>,
    pub crash_dump: String,
    pub crash_match: String,
    pub windows_event: String,
    pub warnings: Vec<String>,
    pub prev_log: String,
    pub prev_summary: String,
    pub config_source: String,
    pub config_summary: String,
    pub revision_source: String,
    pub revision_summary: String,
    pub sidecar_source: String,
    pub sidecar: Map<String, Value>,
}

/// One test followed across the matrix rows (first row = baseline). `outcome` is one of:
/// `red-to-green`, `regressed`, `new-failure`, `still-failing`, `pass-pass`, `added-pass`,
/// `skipped`, `became-skip`, `unskipped`, `removed`, `changed`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvidenceTest {
    pub suite: String,
    pub name: String,
    pub baseline: Option<String>,
    pub statuses: Vec<String>,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub baseline_detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MatrixCoverage {
    pub game: String,
    pub tdb: String,
    pub runs: Vec<String>,
}

/// Evidence card for a before/after run matrix (for example master vs PR).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MatrixEvidence {
    pub baseline: String,
    pub rows: Vec<String>,
    pub tests: Vec<EvidenceTest>,
    pub flaky: Vec<String>,
    pub coverage: Vec<MatrixCoverage>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MatrixResult {
    pub rows: Vec<MatrixRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<MatrixEvidence>,
}

/// A Wine/Proton `+seh` exception dispatch grouped by (thread, code, address).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WineExceptionGroup {
    pub thread: String,
    pub code: String,
    pub addr: String,
    pub count: usize,
    /// The group went through an unwind/backtrace at least once (crash candidate, not a handled loop).
    pub unwound: bool,
}

/// One Wine `+seh` `dispatch_exception` that produced an unwind backtrace.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WineCrashEvent {
    pub thread: String,
    pub code: String,
    pub addr: String,
    pub ip: String,
    pub info: Vec<String>,
    pub registers: std::collections::BTreeMap<String, String>,
    /// `module + 0xoffset` frames from `virtual_unwind backtrace` (nearest first, capped).
    pub backtrace: Vec<String>,
}

/// Summary of a Wine/Proton `WINEDEBUG=+seh` stderr trace.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WineTraceSummary {
    pub source_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub total_lines: usize,
    pub seh_lines: usize,
    pub total_dispatches: usize,
    /// Repeated dispatches at the same (thread, code, addr), highest count first. These are
    /// usually handled exceptions spinning in a loop (stutter/performance), not the fatal crash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flood_groups: Vec<WineExceptionGroup>,
    /// Dispatches covered by `flood_groups`.
    #[serde(default)]
    pub flood_total: usize,
    /// Dispatches that produced an unwind backtrace (fatal crash candidates).
    #[serde(default)]
    pub unwound_total: usize,
    /// Unwound exceptions with a backtrace (usually the fatal crash), last ones first kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crash_events: Vec<WineCrashEvent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// One plugin filename observed loading from multiple distinct paths.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DuplicatePlugin {
    pub name: String,
    pub paths: Vec<String>,
}

/// One timestamped (or trailing) entry in the "crash timeline / last changes" view.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub timestamp: String,
    pub kind: String,
    pub text: String,
}

pub fn dump_category_label(category: &str) -> &str {
    match category {
        "game_exe" => "game executable",
        "game_dir" => "DLL in the game folder",
        "reframework" => "REFramework core (dinput8.dll)",
        "plugin" => "REFramework plugin",
        "system" => "Windows system DLL",
        "other" => "third-party / outside the game folder",
        "unmapped" => "not inside any loaded module",
        _ => "unknown",
    }
}
