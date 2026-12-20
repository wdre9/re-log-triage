# Changelog

All notable changes to `re-log-triage` are recorded here.

## Version mapping (tag vs crate)

- Python-only releases `v0.6.0` ... `v0.8.1`: the git tag and the Python package (`re-log-triage`) share the same version. The Python package stays at **0.8.1** and is archived on branch/tag `python-reference-v0.8.1` (removed from `main` in v0.17.0).
- Rust releases `v0.9.0` ... `v0.15.0`: the git tag `vX.Y.Z` and the Rust crate `re-log-triage-rs` used different numbers (`v0.9.0` = crate 0.1.0, `v0.9.1` = 0.2.0, `v0.10.0` = 0.3.0, `v0.11.0` = 0.4.0, `v0.12.0` = 0.5.0, `v0.12.1` = 0.5.1, `v0.13.0` = 0.6.0, `v0.14.0` = 0.7.0, `v0.15.0` = 0.8.0).
- **From `v0.16.0` on, the tag and the Rust crate share one version** (`v0.16.0` = crate `0.16.0`, `v0.17.0` = crate `0.17.0`, `v0.17.1` = crate `0.17.1`, `v0.18.0` = crate `0.18.0`, `v0.19.0` = crate `0.19.0`, `v0.20.0` = crate `0.20.0`, `v0.21.0` = crate `0.21.0`, `v0.21.1` = crate `0.21.1`, `v0.22.0` = crate `0.22.0`). `re-log-triage --version` prints `re-log-triage 0.22.0`.

## v0.22.0 (crate 0.22.0) — Wine/Proton traces, run bundles, crash timeline, common-failure rules, GitHub comments

- **Wine / Proton (incl. macOS GPTK) `+seh` traces**: `wine.rs` parses `WINEDEBUG=+seh` stderr text (`dispatch_exception code/flags/addr/ip`, `info[0..]`, registers, `virtual_unwind backtrace` module+offset frames). `AnalysisResult.wine_trace` holds totals, repeated handled-exception loops (`flood_groups` ≥20 dispatches at the same thread/code/addr, `flood_total`), unwound crash events (`crash_events` with registers/top frames, `unwound_total`) and notes. Attached with `--wine-log PATH` (analyze/diagnose) or auto-detected as `wine_seh.log` / `wine_stderr.log` / `wine.log` etc. next to the log; warnings feed the summary/UI; `compare` adds `wine_dispatches` / `wine_flood_dispatches` / `wine_unwound` only when a trace exists; `diagnose` adds `wine-crash` (confirmed/high, environment; top-frame actions) and `wine-exception-flood` (info/performance: handled loops cost frame time, not the crash itself).
- **Run bundles & one-step auto evidence**: pass a log, a **run folder**, or a `.zip` of a run folder to `analyze`/`diagnose` (`bundle.rs`; ZIPs are unpacked with the system `tar` into a unique OS temp folder). The bundle resolves `re2_framework_log.txt` (or the newest `*framework_log*.txt`), `re2_framework_log.prev.txt`, all `*.dmp`, `re2_fw_config.txt` + previous config and a Wine trace. `--auto-evidence` attaches the companions sitting next to a single log (dump / previous log / config pair / Wine trace); with several dumps, `pick_dump_for_log` chooses the dump whose exception RIP+code matches the last `Exception occurred:` block (falls back to the newest parseable dump) and prints what was attached to stderr. UI auto-discovery also attaches a Wine trace; dropped `wine`/`seh`/`proton` text logs are sent as `wine`.
- **Crash timeline**: `timeline.rs` merges global exceptions, fault groups (last seen), script loads, top error/warning groups, repeated noise, Windows events, Wine flood/crash, crash dump and config changes into a timestamp-ordered list of the last 12 changes. Shown as "Timeline (last changes before the end)" in the diagnose text/HTML, `DiagnosisReport.timeline` JSON, the UI timeline card (with copy button) and the UI summary sections.
- **New common-failure rules** (each with fixture and control assertions): `d3d-device-lost` (DXGI device removed/hung/reset in log errors, confirmed), `gpu-driver-reset` (Windows `Display` 4101 / display-driver reset events — live `--events` now also queries System `Display 4101`; GPU events are matched by time window without an app name), `out-of-memory` (`std::bad_alloc` / out-of-memory text, likely), `plugin-duplicate` (same plugin DLL loaded from ≥2 paths, new `duplicate_plugins` field), `third-party-module` (REFramework plugins named like ReShade/DLSS/FSR/frame-gen/DXVK, or dump modules ReShade/DXVK; official DLSS/FSR runtime DLLs in game dumps are ignored to avoid false positives). Environment routing added for these findings.
- **Parser robustness**: tests cover empty/binary/garbage inputs, invalid UTF-16, a 400 KB single line, truncated dump data (error, no panic) and a 20k-line log.
- **Matrix platform column**: `MatrixRow.platform` (`wine/proton` when a Wine trace is attached or the path is under Wine/Proton, else empty; Markdown/HTML show `windows`/`wine/proton` columns only when any row is non-Windows; summary prints `platform ...`).
- **`pr-card --github-comment REF`**: posts the paste-ready comment body (without code fences; `render_pr_comment`) to `owner/repo#N` or a PR/issue URL via curl (token read from `GH_TOKEN`/`GITHUB_TOKEN`, passed to curl through stdin config, never argv). New workflow template `docs/integrations/github-actions-pr-card.yml`. Covered by a local mock-HTTP test.
- **UI small steps**: timeline card + copy button, Wine/Proton `+seh` exceptions card in the summary sections, Wine trace auto-attach/classification, English translations kept zero-CJK.
- **Corpus tooling**: new `scripts/eval/add_case.py` (append/replace labelled cases with split, label-first reminder); `rust_diagnose_eval.py --summary-md FILE` writes a Markdown headline + per-finding precision/recall table for release notes; fixture layer grew from 8 to 13 cases (new rule fixtures + Wine trace fixture).
- **Verification**: `cargo test --locked` 77/77 (21 unit + 18 p0_p1 + 30 port + 8 v022); golden GOLDEN_OK 24 cases; diagnose fixtures 13/13 with thresholds OK; local corpus dev 36/36 (13 fixture + 6 built-in real + 17 dev) and held-out 24/24 with thresholds OK; UI fixtures 49/49. No macOS native build (item skipped; Wine/GPTK traces are parsed from text logs produced on any host).

## v0.21.1 (crate 0.21.1) — targeted counters for REFramework issue #1902 logs

- **IntegrityCheckBypass counters**: `job_restores` counts `Restored descriptor <addr> func pointer to ... in job func validation` lines; `job_restore_skips` counts debug `Skipped stale restore ...` lines (the cache-mismatch -> `noop_job` path we will log in a test build); `nt_protect_failures` counts `[IntegrityCheckBypass] NtProtectVirtualMemory ... failed with ...` lines (pre-existing noise in the #1902 logs). All three are omitted from JSON and summary when zero, so existing outputs are unchanged.
- **`compare` metrics**: `job_restores`, `job_restore_skips` and `nt_protect_failures` rows are added only when either log has them, so a master-vs-patched comparison shows the restore count change (for example 1 vs 517) and whether the NtProtectVirtualMemory failures stayed the same. `pr-card` shows the same rows through its metrics table.
- **Fixture/golden**: added `fixtures/job_restores.log` (2 restores, 1 skipped stale restore, 2 NtProtectVirtualMemory failures); golden now 24 cases (15 analyze + 2 compare + 7 check). Tests: `cargo test --locked` 63/63 (15 unit + 30 port + 18 p0_p1).

## v0.21.0 (crate 0.21.0) — UI evidence tags & test-run banner, run-summary cross-check, dev/held-out corpus and thresholds

- **UI evidence display**: finding cards on the page and in the standalone diagnosis HTML now show `basis` (`observed` / `inferred` / `assumed`) and `class` (`bug` / `suspicion` / `info`) next to the existing proof/side/owner; a highlighted banner (`env-alert`) appears when the run has a test-environment finding (`test-helper-missing` / `run-incomplete`); single-mode results show a short "add an older log to compare" hint. All new page strings are translated for the English page (zero-CJK check kept).
- **Diagnose "how to collect"**: `DiagnosisReport.missing_evidence_hints` maps missing evidence (Windows events, crash dump, baseline, test results, config) to concrete collection steps; shown in JSON, the text report and the HTML panel.
- **New log lines**: `vtable_restores` counts `[REVTableHook] Restoring method N ... to original ...` lines (PR #1920 wording, not counted as a new hook); `skipped_fonts` collects `[REFrameworkConfig] Skipping font ...` entries, shown in the summary, and a `font-skipped` `info`/`low` finding (observed, class info; an otherwise-clean run stays healthy).
- **Runner `summary.json` cross-check**: its per-suite Pass/Fail/Skip counts are compared with the parsed suites (the runner counts unresolved pending placeholders as Fail, so `summary.fail == parsed.failed + parsed.pending`); disagreements become a `summary-mismatch` anomaly + warning and fail the `test-infra` check. A `run-crashed` anomaly is still recorded when `crash` is non-empty.
- **Evaluation harness**: `rust_diagnose_eval.py` gains `--split dev|heldout|all`, `--summary-json`, `--thresholds` (min cases/pass/top-1/healthy/contact/confirmed precision/confirmed recall) and prints confirmed recall + per-finding top-1 precision/recall. `scripts/eval/thresholds.json` is passed by the CI eval job for the fixture layer.
- **Fixtures/golden**: added `fixtures/font_skipped.log` (restore line + skipped font); golden now 23 cases (14 analyze + 2 compare + 7 check). Tests: `cargo test --locked` 62/62 (15 unit + 30 port + 17 p0_p1).
- **Local corpus v0.21**: 55 labelled real-log cases split dev 31 (8 fixture + 6 built-in real + 17 older real) / held-out 24 (new PR/test runs, evidence/probe logs, dump-only, one mismatched-dump case; RE4 TDB 71, RE9 TDB 83, DD2 TDB 83). dev 31/31 and held-out 24/24 on the first run with thresholds satisfied; disclosure: held-out labels were assigned with tool output visible and two ambiguous artificial mismatch pairs were excluded, so it is a fresh-log check rather than a blind benchmark. No Linux/Proton log was available locally.

## v0.20.0 (crate 0.20.0) — PR-review follow-ups: new suppressed-line format, test-run health, PR evidence card

- **Suppressed repeats (REFramework PR #1921 logs)**: the parser accepts both `(repeat; suppressing ...)` and the new `(caller <hex>, repeat <n>; suppressing ...)` shape. Sites are grouped by RIP + caller; `SuppressedRepeat` gains `caller` and `last_repeat` (omitted for old logs); `count` prefers the highest `repeat N` minus one when present. Summary and Markdown show the caller/repeat table only when the log has the new fields, so old reports stay byte-identical. `compare` adds `fault_occurrences` (dumps + suppressed) only when suppression is present in either log, so `3 dumps` and `1 dump + 2 repeats` normalize to the same 3 occurrences.
- **rftest results JSON**: `analyze_file` reads `reframework/data/rftest/results/*.json` (or `results/` / files next to the log) when present; the results JSON wins over log-line suites (a count disagreement becomes a warning), and `test_results_source = "results-json"` is recorded and shown. Falls back to `[rftest]` log lines as before.
- **Test-run health**: `test_anomalies` classifies `helper-missing` (failing `rftest_*` helpers: stale/missing `tests/plugin` `rftest_plugin.dll` or the `plugin` suite was not installed), `run-incomplete` (game exited before `TerminateScene`), and `expected-skip` (TDB-gated SKIPs). Warnings are emitted for the first two. `diagnose` adds `test-helper-missing` / `run-incomplete` findings routed to `environment`, and no longer reports helper-missing / cut-off failures as generic `tests-failed`.
- **New `check` rules**: single `test-infra`, `run-incomplete`; compare `test-weakened` (a PASS/FAIL/PENDING test turned into SKIP), `skip-growth`, `test-count-drop`. Defaults are unchanged.
- **Matrix PR evidence card**: for two or more runs with tests, the first run is the baseline and `matrix` adds an Evidence section (Markdown + summary, `evidence` in JSON): per-test outcome (`red-to-green`, `regressed`, `new-failure`, `still-failing`, `pass-pass`, `added-pass`, `removed`, `skipped`, `became-skip`, `unskipped-pass`, `changed`), baseline/latest detail for red-to-green and regressed tests, flaky tests (same build identity, different statuses across runs), game/TDB coverage, and notes (single-TDB coverage, runs without tests, unchanged pass-pass controls, test anomalies). HTML stays the simplified table (final).
- **Diagnose evidence basis and claim class**: every finding carries `basis` (`observed` / `inferred` / `assumed`, derived from the attribution proof) and `claim_class` (`bug` / `suspicion` / `info`; the fields also accept `behaviour-change` / `latent`). A `confirmed` finding whose basis is not `observed` is downgraded to `likely` in `finalize`. Both appear in the text report tags.
- **`pr-card` command**: one command for PR evidence — `re-log-triage pr-card BASELINE CANDIDATE [CANDIDATE...]` builds the matrix evidence, compares the baseline with the latest candidate, runs the PR check gate (`regression`, `test-weakened`, `skip-growth`, `test-count-drop`, `test-infra`, `run-incomplete`) and renders a Markdown card (runs, check table, metrics table, test transitions, red→green / regressed details, flaky, coverage, notes, fault group changes and a paste-ready PR comment). `--out` writes the Markdown, `--json` the full card; exit code 0 = READY (all checks passed), 1 = NOT READY, 2 = usage error; `--checks` overrides the default gate.
- **Run-level health**: `skip-unexplained` anomaly for SKIPs without a reason; `analyze_file` reads the runner's `summary.json` next to the log and records `run-crashed` when its `crash` field is non-empty (warning + `run-incomplete` check fails + `diagnose` finding routed to `environment`); rftest results-JSON pending placeholders (`FAIL` with `pending: ...` detail) are mapped back to `PENDING`, matching log-line parsing so abrupt runs still diagnose as `tests-pending-abrupt`.
- **Fixtures and golden**: added `fixtures/suppressed_caller.log` (caller + `repeat N` lines) and `fixtures/rftest_helper_missing.log` (helper-missing, run-incomplete, TDB expected skip, unexplained skip); golden now has 22 cases (13 analyze + 2 compare + 7 check), including the new `chk_test_infra`.
- **UI**: no page rewrite needed — the UI summary area renders `summary_text`, so the new suppressed-site (RIP + caller + repeat) and test-run-issue lines appear there and in the report JSON; verified through `/api/diagnose` (new integration test) alongside the existing "older log" slot / automatic `re_log_prev` baseline for comparing with the previous log.
- **Tests/docs**: `cargo test --locked` 59/59 (15 unit + 30 port + 14 p0_p1); `golden_check.py` GOLDEN_OK (22 cases); `rust_diagnose_eval.py --fixtures-only` 8/8; full local real-log corpus 31/31 (top-1 25/25, healthy 6/6, contact 31/31, confirmed 16/16); `rust_ui_eval.py --fixtures-only` 49/49. CHANGELOG/README/ROADMAP/rust README updated.

## v0.19.0 (crate 0.19.0) — UI upgrade, config pair in the UI, wider accuracy corpus

- **UI refresh**: the first screen is now auto-discovery → summary placeholder → collapsed "Manual file selection" panel (log / older log / crash dump / optional config pair). Added a top progress bar, bottom toast feedback, a "Newest" pill on the newest discovered game folder, verdict confidence colouring, cleaner cards/buttons and a refreshed `docs/screenshot-ui.png`. All new strings are translated for the English page (zero CJK check kept) and Chinese mode.
- **Config pair in the UI**: optional slots 4/5 accept an older and a current `re2_fw_config.txt`; multi-file drop/select auto-assigns a config pair (older/bak/prev/baseline → old config, the other → current config; a single config file is ignored). `POST /api/diagnose` accepts `before_config` / `config_after` with the log pair and feeds the existing `config-changes` finding; the run button guards partial selections (missing log pair or one-sided config) with a clear message. Backend rejects one-sided config payloads and config pairs without an older log.
- **Accuracy corpus**: `scripts/eval/rust_diagnose_eval.py --extra-cases FILE` appends a local labelled JSON corpus. 17 new real cases were labelled and evaluated locally — extra benchmark test runs (healthy, failed, pending-abrupt, global exception with dump), two probe runs with repeated access violations, Steam RE4 current/previous logs, Steam Requiem current log with a mismatched dump plus previous log, and the 61k-line DD2 log. Combined local run: 32/32 cases (8 fixture + 24 real), top-1 26/26, healthy-negative 6/6, contact 32/32, confirmed precision 17/17. Third-party logs stay local and are not committed.
- **Docs/tests**: README/ROADMAP/eval README/rust README updated; ask-card issue URL prefilling is explicitly declined in ROADMAP (final decision). `cargo test` 45/45 (15 unit + 30 integration); golden OK; diagnose 8 fixture cases and 32/32 with the local extension; UI eval 49 fixture checks / 52 with local bench; new API config-pair and collapsed-manual checks.

## v0.18.0 (crate 0.18.0) — next-direction iteration: config diff, event/dump cross-check, multi-file drop

- **Config diff in compare / diagnose**:
  - `compare --before-config PATH --after-config PATH` parses both `re2_fw_config.txt` files and lists changed/added/removed keys (`config_changes` in JSON, omitted when empty so existing reports/golden are unchanged; rendered in summary, Markdown and HTML).
  - `diagnose --before OLD --before-config OLD_CFG --config NEW_CFG` adds a `config-changes` finding (info/low normally, likely/medium when regressions or new fault groups are also present) with each key change as evidence and concrete actions; attributed to side `environment` / owner `re2_fw_config.txt`; localized in en/zh.
- **Windows Event 1000 × crash dump cross-check**: if the matched Event 1000 faulting module/offset disagrees with the attached crash dump, the `windows-crash-event` finding is downgraded from `confirmed/high` to `possible/medium` with an explicit conflict evidence line and a missing-evidence item; matching events stay `confirmed` (unit test covers both).
- **UI multi-file drop / selection auto-assignment**: dropping or selecting several files at once classifies them by name and modification time: `.dmp` → crash dump slot; names containing `prev`/`previous`/`old`/`before`/`baseline` → older log; remaining logs newest → log slot, next newest → older log; JSON/config/revision files are ignored with a count. Status line reports what was assigned; localized in en/zh. Single-file drop into a specific slot keeps its old behaviour.
- **Docs/tests**: README quick-start notes for multi-file drop and config diff; ROADMAP Next trimmed (event matching tightening, config diff in diagnose, UI multi-file drop moved to done); issue template version example updated. `cargo test` 44/44 (15 unit + 29 integration); UI eval 44 fixture checks / 47 with local bench; golden + fixture diagnosis unchanged.

## v0.17.1 (crate 0.17.1) — polish: errors, bilingual output, metadata, repo front door

- **Directory input error**: `require_file` now distinguishes a missing path ("not found") from a directory ("is not a file (directory?)"); localized in `--lang zh`; covered by a CLI test.
- **Binary file hint**: `analyze` on an exe/dll/dump adds the signal `File looks binary (NUL bytes in the first 64 KB) - not a text log.` at the front of Signals, and the `not-a-reframework-log` finding explains that the file looks binary. Empty/text logs behave as before.
- **Bilingual `--lang en|zh`** (global option before or after the subcommand; `RE_LOG_TRIAGE_LANG` fallback; default `en`; invalid value exit 2 with `--lang must be en or zh`):
  - New `i18n.rs` (`Lang`, `tr`, `tr_global`, `extract_lang`, `tr!` macro); no key table, inline templates.
  - `diagnose` generates verdicts, finding titles/summaries, actions, next steps, retest checklist, contact label/reason, suspect reasons and missing evidence in the selected language; `DiagOptions.lang` + `DiagnosisReport.lang` (`#[serde(skip)]`, JSON schema unchanged).
  - Text / HTML / ask card fully localized (`en` output contains no Chinese characters; `zh` uses Chinese labels/explanations with English technical terms; ask card stays bilingual “结论 / Verdict” style in zh and all-English in en; HTML `lang` attribute follows the language).
  - `analyze/compare --summary`, Markdown/HTML report titles/headings/footers, `check` headings, `action` output and `--help` localized.
  - UI: `ui --lang zh|en`, `?lang=zh|en` switch (ZH / EN links), API `lang` field applies to report/summary/summary_text/html/ask_card; English page has zero CJK characters (verified automatically).
  - Tests: 14 unit + 27 integration (6 new CLI/ask-card cases); UI eval 43 checks (en/zh page + API + `ui --lang zh`).
- **Matrix sidecars**: auto-attached `*metrics*.json` only when named `<log_stem>_metrics.json` (plus `probe.json` always); `matrix fixtures/*.log` no longer attaches unrelated `sample_metrics*.json` to every row.
- **UI footer**: `re-log-triage-rs` → `re-log-triage`.
- **Windows PE metadata & icon**: `rust/build.rs` + `winresource` (Windows targets only) embeds `FileVersion`/`ProductVersion` = crate version, `ProductName` = `re-log-triage`, `FileDescription`, `OriginalFilename`, `LegalCopyright` and `rust/assets/icon.ico`.
- **Repository front door**: README screenshot (`docs/screenshot-ui.png`), GitHub issue template (`bug_report.yml`) and PR template, repository topics updated (`python` removed; `rust`, `windows`, `diagnose`, `crash-dump` added). Test/screenshot hook `RE_LOG_TRIAGE_DISCOVER_IGNORE_STEAM=1` skips Steam libraries when only explicit scan dirs should be used.

## v0.17.0 (crate 0.17.0) — repository cleanup, Rust-only main

- Removed the Python reference implementation from `main` (`src/`, `tests/*.py`, `pyproject.toml`, `examples/`, old `scripts/verify_evidence_logs.py`); it is archived intact on branch/tag `python-reference-v0.8.1` (last Python version 0.8.1, commit 58f3d2b).
- Moved sanitized fixtures from `tests/fixtures/` to top-level `fixtures/` (Rust tests and eval scripts updated).
- Consolidated 70 loose golden files into a single `scripts/eval/golden.json` (247 KB); replaced `rust_parity.py` + `rust_matrix_eval.py` with `golden_check.py` (Rust-only, no Python oracle needed); CI now runs Rust tests (Ubuntu + Windows) and a Rust-only fixture eval job (golden check + fixture diagnosis eval + fixture UI eval — no Python package).
- Rewrote README (60 KB → concise quick-start/commands/limits/dev), trimmed ROADMAP to current + next + permanent decisions, updated `rust/README.md`, `scripts/eval/README.md`; removed generated caches/examples from the published tree.
- No functional changes to the binary beyond the version bump (`re-log-triage 0.17.0`).

## v0.16.0 (Rust crate 0.16.0) — correctness, feature completion, engineering cleanup

### Fixed
- `discover`: `--scan-dir` / `RE_LOG_TRIAGE_SCAN_DIRS` now scans two levels below each folder (e.g. `rftest-bench\runs\1923-1page-master`), and prunes `re_log_triage_backup` subtrees at every level so action snapshots (old `re2_fw_config.txt` / logs) can never be re-discovered as live evidence.
- `action disable-plugin` text output no longer glues a `backup/` prefix onto an absolute path; backup files are stored directly under `<backup>\<id>\plugin\<file>` to stay below legacy Windows path limits. `action list --json` verified.
- Python/Rust rendering order of full crash-dump registers now matches the reference parser on real dumps.

### Added
- **Full Markdown and HTML renderers in Rust** (`render_md.rs`, `render_html.rs`) for `analyze` and `compare`: `--md PATH`, `--html PATH`; without `--summary/--md/--html/--json` the Markdown report (analyze) or comparison Markdown (compare) is printed, matching the Python CLI. Byte-identical to the Python reference (version/generated-at stamp normalized) across all fixture and real parity cases.
- **`--stackwalk [PATH]` and `--symbols-url URL`** in Rust `analyze`: external `minidump-stackwalk` process with the stable JSON schema, crash type/address/thread, crashing-thread frames (module, offset, function, file/line, trust), module/symbol counts, rendered in summary, Markdown, HTML and JSON. No automatic download; install with `cargo install minidump-stackwalk`. Verified on the real 2.1 MB `re4-original` dump (48 frames, frame 0 `dinput8.dll + 0x4b5764` matches the built-in dump attribution; saved-context RIP `ntdll.dll + 0xa1864` note preserved).
- **Verification harness moved into the repo** (`scripts/eval/`):
  - `rust_parity.py`: Python↔Rust parity for analyze/compare/check incl. summary, JSON, Markdown, HTML; fixture layer by default, real-log layer with `--bench-dir`; `--update-golden` / `--check-golden` with normalized golden snapshots in `scripts/eval/golden/` (70 files, fixture-only; no third-party logs committed).
  - `rust_diagnose_eval.py`: fixture + real diagnosis evaluation with a stratified accuracy/calibration report (top-1, healthy negatives, contact routing, confirmed precision); 15/15 on the current corpus (8 fixture + 7 real), contact 15/15, confirmed 10/10.
  - `rust_matrix_eval.py`, `rust_ui_eval.py` (41 HTTP checks; 38 with `--fixtures-only`).
  - `.github/workflows/ci.yml` new `eval-fixtures` job builds the Rust binary and runs fixture parity, golden check and fixture diagnosis eval.
- **Release pipeline** `.github/workflows/release.yml`: on `v*` tags (or manual dispatch, also supports `-rc` test tags) builds and tests Windows + Linux binaries with `--locked`, smoke-tests the binaries, creates the GitHub Release and uploads `re-log-triage-windows-x64.exe`, `re-log-triage-linux-x64`, `SHA256SUMS.txt`.
- README: Install section now leads with downloading the Windows exe (double-click) and a PowerShell `iwr` one-liner (no Markdown-of-the-Web flag); Python installation moved to the Development appendix. Integrations templates added under `docs/integrations/` (rftest bench `check` hook + mod-page troubleshooting snippet).

### Changed
- Version alignment: tag `v0.16.0` = crate `0.16.0`; `--version` prints `re-log-triage 0.16.0`.
- ROADMAP: matrix full HTML is explicitly simplified-version-is-final; remaining Python-oracle removal after golden snapshots is scheduled for a later release; pending items (event matching tightening, config diff in diagnose, ask-card issue prefill) remain deferred until a real triage case needs them.

## v0.15.0 (crate 0.8.0)
- True one-click auto-discovery (`discover.rs`, UI panel, `diagnose --auto`), who-to-contact routing + copy-ready ask card, infrastructure-aware suspects (coreclr/Ijwhost/REFramework.NET/rftest_plugin/... never disable advice), backup-first undoable actions (`action list|disable-plugin|config-set|undo`, UI buttons) with pre-action snapshot retest baseline; `[nearest export, no TDB]` labels; merged next steps; SHA256SUMS release asset.

## v0.14.0 (crate 0.7.0)
- Hardened local UI (random free port, per-run session token, Host/Origin checks, `--idle-exit`) and in-page "汇总分析 Summary analysis".

## v0.13.0 (crate 0.6.0)
- `matrix` + issue-bundle discovery (summary/JSON/Markdown parity, simplified HTML).

## v0.12.x (crate 0.5.x)
- Pure-Rust local `ui`, no-arg double-click launch, portable static-CRT Windows exe asset.

## v0.11.0 (crate 0.4.0)
- Player/author personas, attribution, suspect ranking, A/B retest closure, Windows events (1026/1000) in Rust.

## v0.10.0 (crate 0.3.0)
- Evidence-based `diagnose` (verdict, confidence, findings, evidence, actions, missing evidence, HTML card, JSON).

## v0.9.x (crate 0.2.0)
- Rust rewrite stages 1–2: `analyze`, `compare`, `check` with Python parity.

## v0.8.1 and earlier (Python)
- Python CLI, markdown/HTML reports, matrix, `check` gate, `--stackwalk`, Windows events, dump deep parsing and local web UI; kept at 0.8.1 as the reference oracle.
