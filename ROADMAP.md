# Roadmap and deferred work

This file records what was deliberately left for later. Nothing here is promised for a specific release; items move into code only when a real triage task needs them.

## Done in v0.16.0 (Rust rewrite stage 9: feature completion + engineering cleanup)

- `discover.rs`: extra scan dirs now two levels deep; `re_log_triage_backup` pruned at every level (never re-discovered as live evidence).
- `actions.rs`: clean backup path output (no `backup/` prefix bug), plugin backup stored flat under `plugin\<file>` to keep paths short; `action list --json` verified.
- Rust `render_md.rs` + `render_html.rs`: full Markdown/HTML renderers for `analyze`/`compare` (byte-identical to Python modulo version/generated-at), CLI defaults to Markdown like Python; **matrix full HTML stays the simplified version (final)**.
- `stackwalk.rs`: external `minidump-stackwalk` runner + JSON parser ported, wired to `analyze --stackwalk [PATH] --symbols-url URL`; verified on the real 2.1 MB dump (48 frames, frame 0 = `dinput8.dll + 0x4b5764`, saved-context RIP `ntdll.dll + 0xa1864` note).
- Verification harness moved into `scripts/eval/` (`rust_parity.py`, `rust_diagnose_eval.py`, `rust_matrix_eval.py`, `rust_ui_eval.py`), fixture layer in CI (`eval-fixtures` job), normalized golden snapshots in `scripts/eval/golden/` (Python-free `--check-golden`), real-log layer local via `--bench-dir`.
- Version alignment: tag `v0.16.0` = crate `0.16.0`; `CHANGELOG.md` records the historical mapping; README Install leads with the Windows exe + PowerShell `iwr`.
- `.github/workflows/release.yml`: tag/dispatch driven Windows + Linux build/test/smoke, GitHub Release creation/update and asset upload incl. `SHA256SUMS.txt`.
- Integration templates: `docs/integrations/` (rftest bench `check` hook, mod-page troubleshooting snippet).
- Verification (release binary): `cargo test` 33/33 (12 unit + 21 integration), Python 117/117, parity full real+fixture identical (incl. md/html; stackwalk real dump identical), diagnose eval 15/15 (contact 15/15, confirmed 10/10), matrix 3/3, UI 41/41; CI green.
- Next: remove the Python oracle from the main branch after golden snapshots have proven sufficient for a release (kept for now by user request); Authenticode signing is permanently out (no certificate).

## Done in v0.15.0 (Rust rewrite stage 8: true one-click + actionable next steps)

- P0-2 auto-discovery (`discover.rs`): Steam registry + `libraryfolders.vdf` + default library paths + `steamapps\common\*` + `--scan-dir` / `RE_LOG_TRIAGE_SCAN_DIRS`; finds `re2_framework_log.txt` / `.prev.txt` / `reframework_crash.dmp` / `re2_fw_config.txt` / `reframework_revision.txt` / `probe.json`, newest first. CLI `diagnose --auto`, UI panel (`GET /api/discover`, `POST /api/diagnose {"auto":{"index":N}}`, `ui --scan-dir`), automatic dump + baseline (pre-action snapshot or previous log), copy-ready `ask_card` + "复制给我去提问" button, page title reflects verdict.
- P0-1 infrastructure components (`is_known_infrastructure`): coreclr/clrjit/hostfxr/hostpolicy/Ijwhost/REFramework.NET/rftest_plugin/dinput8/System.*/Microsoft.* -> `kind/strength = infrastructure`, last in suspect order, no disable advice, retest says "do not move out (核心组件，勿移出)"; dump fault inside them -> `crash-in-reframework-core`.
- P1-2 `contact` routing on every report (reframework / mod_author / environment / test_or_mod_call / none) rendered in text/HTML/UI/ask card.
- P1-1 `actions.rs`: backup-first `disable-plugin`, `config-set`, `list`, `undo` (manifest + before_log snapshot in `<game_dir>\re_log_triage_backup\<id>\`, no deletions), CLI `action`, UI buttons for disable/undo + "我已复现，重新诊断验收" (pre-action snapshot as baseline -> resolution-confirmed).
- P2: `[nearest export, no TDB]` frame labels in Python + Rust parsers; next-step similarity merge; help/version text updated; release profile lto/strip; SHA256SUMS.txt release asset; security/signing/reproducible-build notes in README.
- Verification: cargo test 26/26, diagnose eval 15/15, parity 25/25, matrix parity 3/3, UI eval 41/41 (real 2.1 MB dump, live events, auto-discovery, infra, actions/undo, baseline retest).
- Still pending: full Markdown/HTML renderers for analyze/compare (Python `--md`/`--html`), `--stackwalk`, Linux asset + tag-driven release workflow, Windows Authenticode signing (no certificate in this environment), UI multi-file drop slots, richer config diff in diagnosis.

## Done in v0.14.0 (Rust rewrite stage 7: hardened UI + in-page summary)

- UI hardening (option A): random free port by default (`--port 0`, busy fixed port falls back to a free port), per-run 32-hex session token required for page (`?token=`) and API (`X-RLT-Token`) -> 403 otherwise, Host must be 127.0.0.1/localhost, foreign Origin -> 403, loopback only, `--idle-exit SECONDS` auto-exit (default 1800, 0 disables), `/healthz` stays open without token.
- In-page summary analysis: drop form stays visible; below it a "汇总分析 Summary analysis" panel is always present (placeholder before diagnosis) and after Diagnose renders Verdict -> 汇总分析 (facts: file/lines/session/environment/plugins/dumps/tests/crash dump/Windows events; sections: tests details, top fault groups, top error digest, signals; collapsible full evidence card or comparison summary text) -> findings -> suspects -> missing evidence -> next steps -> retest. API returns `{report, summary, summary_text, html}`.
- Verification: cargo test 17/17 (updated UI test covers token/Host/Origin 403s and summary payload); `work/auto/rust_ui_eval.py` 25/25 HTTP checks incl. random port, 403s, in-page summary facts/text, real re4-original 2.1 MB dump over HTTP, live events, A/B retest, idle auto-exit. Regression: parity 25/25, diagnose eval 15/15, matrix parity 3/3.
- Next: Markdown/HTML full renderers (analyze/compare, full matrix HTML), --stackwalk, Linux asset + release workflow, UI multi-file drop + bundle/config in diagnosis, external knowledge rules.

## Done in v0.13.0 (Rust rewrite stage 6: matrix + issue-bundle discovery)

- New `matrix.rs` + CLI `matrix`: resolves log files / run folders (sibling reframework_crash.dmp auto-attached), builds MatrixRow table, discovers issue-bundle companions (prev log delta, re2_fw_config summary, reframework_revision, probe.json / *metrics*.json sidecars), attaches Windows events (`--events`/`--events-xml`/`--event-window`), renders summary, JSON and Markdown identical to the Python reference (Markdown modulo generated-at line); self-contained simplified HTML page.
- Tests: cargo test 17/17 (matrix rows/summary/markdown + issue-bundle discovery); `work/auto/rust_matrix_eval.py` 3/3 cases identical on real bundles/runs/fixtures. Regression: Python parity 25/25, diagnose eval 15/15, UI eval 15/15 all still pass with the v0.13.0 binary.
- Next: Markdown/HTML full renderers for analyze/compare (+ full matrix HTML), --stackwalk, Linux asset, release-workflow automation, UI polish (multi-file drop, bundle companions in UI).

## Done in v0.12.0 (Rust rewrite stage 5: one-click local UI + portable Windows binary)

- New `ui` subcommand (webui.rs, pure Rust std HTTP server + base64): serves a self-contained bilingual page on 127.0.0.1 (default port 8765, `--port`, `--no-open`) with player/author mode switch, author mod-name input, drag-and-drop slots (log, optional older log, optional reframework_crash.dmp), optional live Windows event query and path sanitisation toggles, one-click Diagnose, in-page report rendering and a "Download HTML card" button. `POST /api/diagnose` -> `{report, html}`, `GET /healthz`; loopback only, size caps, JSON 400/404 errors.
- Static CRT Windows build (`rust/.cargo/config.toml`) -> single 3.4 MB `re-log-triage.exe` importing only Windows system DLLs; attached as release asset `re-log-triage-windows-x64.exe` (download and run, no Python / no VC++ redistributable).
- Verification: cargo test 15/15 (live localhost UI test); `work/auto/rust_ui_eval.py` 15/15 HTTP checks against the release binary (self-contained page, player env plugin crash with strong suspect + retest wording, author skipped plugin, real re4-original log + 2.1 MB dump upload, live Windows events path, A/B retest compare, bad input -> 400); parity 25/25 and diagnose eval 15/15 unchanged.
- Next: Markdown/HTML full renderers, matrix + config probing, stackwalk, Linux release asset, README install switch to the Rust binary.

## Done in v0.11.0 (Rust rewrite stage 4: persona diagnosis + Windows events)

- `diagnose --for player|author [--mod NAME]` with attribution (`side`, `owner`, `proof`) on every finding; player mode: cautious suspect ranking (strong = faulting module / managed event frame naming a plugin; loaded; skipped), "disable first, move it out, do not delete; confirm with retest" wording, A/B `resolution-confirmed` rule when a fault group disappears after a plugin is no longer loaded; author mode: "Your mod" framing, `author-mod-not-loaded` (skipped plugin reason e.g. Access is denied), `author-mod-not-observed`, mod-side knowledge rule for repeated call-path exceptions (check `self`/`this` argument), REFramework version/TDB change finding between runs.
- Windows events ported to Rust (`win_events.rs`): `--events` live wevtutil query and `--events-xml` export parsing for Event 1026 (.NET Runtime managed stack) / Event 1000 (Application Error faulting module), local-timezone log end matching (30s grace before, `--event-window` minutes after), warning replacement, summary rendering, JSON parity; diagnose uses them to promote failfast suspicion to `confirmed`, detect managed finalizer crashes (`GC.RunFinalizers` / `Internal_Finalize`) and cross-check Event 1000 against the dump.
- analyze/check/diagnose accept `--events`, `--events-xml`, `--event-window`.
- Verification: `cargo test` 14/14; parity harness `rust_parity.py` 25/25 (10 analyze + 1 with real Windows events + 5 compare + 9 check); `rust_diagnose_eval.py` 15/15 real cases (player/author/events/retest/healthy); HTML cards balanced/self-contained.
- Next: one-click local UI served by the Rust binary, Markdown/HTML full renderers, matrix + bundle/config discovery, stackwalk, release binaries + CLI switch.

## Done in v0.10.0 (Rust rewrite stage 3: diagnose MVP)

- New `diagnose` subcommand (diagnose.rs): evidence-driven diagnosis card with verdict, confidence (`confirmed`/`likely`/`possible`/`unknown`/`info`), ranked findings, evidence, actions, missing evidence and next steps; plain-text output, JSON report and a self-contained HTML card (`--html PATH`).
- Rule families: crash attribution by module category (plugin / REFramework core / game exe / game-folder DLL / third-party / system / unmapped), dump-log mismatch, context-RIP caveat, global unhandled exceptions, invoke errors + managed exception types, failing tests, pending tests with no clean shutdown (silent CoreCLR failfast suspicion + Windows event log action), suite DONE mismatch, skipped plugins, log-level info filtering, error-digest fallback (downgraded to info when all rftest suites pass), compare-mode test regressions / new fault groups / improvements; clean passing runs return healthy.
- Verification: `cargo test` 11 integration tests; `work/auto/rust_diagnose_eval.py` 11/11 real cases match expected top finding/confidence/health; HTML cards balanced and self-contained; parity harness still 24/24 for analyze/compare/check.
- Next: one-click local UI hosting the diagnosis (`ui`), Windows events evidence (Event 1026/1000) to upgrade failfast suspicion, Markdown/HTML report renderers, matrix + bundle/config probing, stackwalk, release binaries.

## Done in v0.9.1 (Rust rewrite stage 2)

- Rust crate 0.2.0: ported `compare` (compare.rs: metrics, fault-group deltas, per-test change classification, sidecar numeric deltas, plain-text comparison summary + JSON) and `check` (check.rs: single and compare gate conditions, `--checks`, `--before`, `--dump`, `--metrics`, `--json`, exit codes 0/1/2); CLI now supports `analyze`, `compare`, `check`.
- Verification: `cargo test` 8 integration tests; `work/auto/rust_parity.py` extended to 24 cases (10 analyze + 5 compare incl. sidecar metrics + 9 check incl. exit codes) -> 24/24 identical outputs/JSON; benchmark `work/auto/rust_bench.py` (release, median of 7): geometric-mean speedup 7.5x, median time saved 85.6% (startup 94.1 -> 6.7 ms, DD2 61k-line log 285.7 -> 60.1 ms, real 2.1 MB dump 98.1 -> 10.0 ms, compare 132.9 -> 21.8 ms, check 120.1 -> 16.9 ms).
- Next Rust stages: Markdown/HTML renderers, matrix + bundle discovery, stackwalk, Windows events, web UI, release binaries.

## Done in v0.9.0 (Rust rewrite stage 1)

- New Rust crate `rust/` (`re-log-triage-rs` 0.1.0, binary `re-log-triage`, dependencies serde/serde_json/regex/sha2): ported `analyze` for logs, crash dumps and sidecar metrics with `--summary` and `--json`.
- Modules: `models.rs`, `sanitize.rs`, `sidecar.rs` (order-preserving flatten caps), `parser.rs` (full log parser), `minidump.rs` (MiniDumpNormal exception/registers/modules/stack scan/correlation), `render.rs` (plain-text evidence card), `main.rs` (CLI).
- Verification: 6 Rust integration tests (`rust/tests/port_tests.rs`); external parity harness `work/auto/rust_parity.py` compares Rust vs Python on 10 cases (env fixture + sample dump + sidecar, rftest before/after/run, DD2 reporter log, 1923-1page-master, 1922-baseline, 1920-full, real 2.1 MB dump alone, re4-original log+dump bundle) -> 10/10 byte-identical summaries and deep-equal JSON.
- CI adds a `rust` job on ubuntu-latest and windows-latest (`cargo test`, `cargo build --release`, `--help`). Local toolchain kept inside the workspace (no system PATH changes); builds run via the WMI background helper because the sandboxed shell blocks child-process temp deletions.
- Next Rust stages: Markdown/HTML renderers, compare, matrix, check, stackwalk/Windows events, web UI, release binaries.

## Done in v0.8.1

- Web UI crash-dump upload: third drag-and-drop / file-picker slot accepts `reframework_crash.dmp` (read as ArrayBuffer, base64-encoded in chunks, sent as optional `dump: {filename, data_base64}` with `/api/analyze` and `/api/compare`; attached to the first log, in compare mode the newer log). Backend decodes with strict base64 validation, caps the dump at 16 MiB (request body cap raised to 64 MiB), parses with the in-process `parse_minidump_bytes` and runs `correlate_log_and_dump`; invalid base64, non-minidump data and non-object dump payloads return JSON 400. `dump: true/false` is returned in the response.
- `tests/test_webui.py` extended (analyze with dump, compare with dump on newer log, invalid dump uploads); 117 unit tests pass. Real smoke: 2.1 MB `re4-original\reframework_crash.dmp` uploaded over loopback produced a 4,713-char summary with `dinput8.dll + 0x4b5764`, `access violation (read, null pointer)`, `Stack scan: 48 candidate(s)` and no Markdown markers.

## Done in v0.8.0

- Local web UI (`ui` subcommand, `webui.py`, standard library only): serves a self-contained page on `127.0.0.1` (default port 8765, `--port`, `--no-open`) with two drag-and-drop / file-picker slots (one log to analyze, or an older log + current log to compare), an Analyze/Compare button, a "Sanitize user paths" toggle (on by default), a Copy-evidence-card button and a plain-text output panel.
- JSON endpoints `POST /api/analyze` (`{filename, text, sanitize}`) and `POST /api/compare` (`{before:{filename,text}, after:{filename,text}, sanitize}`) wrap `analyze_bytes` + `render_analysis_summary` / `compare_analyses` + `render_comparison_summary`; `GET /healthz` reports version. Request bodies are capped (32 MiB body, 10M characters per log), filenames are reduced to a clean basename, errors return JSON 400/404/413, responses are `no-store` + `nosniff`.
- `tests/test_webui.py` (live local server on an ephemeral port: index, health, analyze with default sanitisation, unsanitised opt-out, compare, invalid requests, limits); 114 unit tests pass. The page has no external assets and balanced HTML.

## Done in v0.7.1

- `check` subcommand: CI gate that exits 0 on pass, 1 on failure, 2 on usage errors. Single-log default checks `test-failed,test-pending,suite-mismatch,dump-mismatch`; optional `plugin-fault`, `any-dump`; compare mode (`--before`) defaults `regression,dump-mismatch` with optional `new-fault-groups` and the single checks on the checked log; `--checks` replaces defaults; `--dump`, `--metrics`, `--events`, `--events-xml`, `--event-window` and `--json` supported. Plain-text PASS/FAIL report without Markdown markers.
- `tests/test_check.py` (12 tests, never-deleted scratch dirs); 108 unit tests pass. Real runs verified: `1923-1page-pr`, `1922-pr`, `1920-full`, `1921-full` exit 0; `1923-baseline`/`1923-1page-master` exit 1 on pending; `1923-pr`/`1922-baseline` exit 1 on failed; `check 1923-1page-pr --before 1923-1page-master` exit 0 with 2 fixed/resolved; `re4-original` bundle with dump exits 0.

## Done in v0.7.0

- Issue bundle extras in `matrix` (auto-enabled, `--no-bundle` disables): `re2_framework_log.prev.txt` previous-run delta summary, `re2_fw_config.txt` settings summary (count, true count, enabled flags), `reframework_revision.txt` first line, and flattened `probe.json` / `*metrics*.json` sidecars (prefixed keys when several). Shown in Markdown/HTML details, plain-text summary and JSON.
- `tests/test_bundle.py`; 96 unit tests pass. Real check: `re4-original` bundle shows previous-log delta (`actionable groups 5 -> 6`), config `100 setting(s), 21 set to true; enabled flags: LooseFileLoader, LooseTextureLoader`; `probe-baseline` / `probe-pr1921` attach the 10-key `probe.json` sidecar; 1923 runs unchanged.

## Done in v0.6.3

- Pure-Python stack scan: the crashing thread's recorded stack memory is scanned in 8-byte steps from RSP (or the stack start) for up to 8 KiB; values inside a loaded module with a non-zero, non-page-aligned offset are listed as `StackCandidate` entries (stack offset, value, module, module offset, category), deduplicated, up to 48. Markdown/HTML tables, the plain-text summary and JSON show them with a note that they are heuristics, not a call stack. No external tool or PDBs required.
- `tests/test_dump_detail.py` (StackScanTests) covers the RSP path, the RSP-outside-stack fallback, missing stack memory and rendering; 89 unit tests pass. On the real RE4 dump: 48 candidates reported from 8,192 bytes (top: `ucrtbase.dll + 0x12a55` at RSP+0x20, `ntdll.dll + 0x3c7ba` at RSP+0x40, `dbgcore.dll + 0x22880` at RSP+0x88).

## Done in v0.6.2

- Dump deep parse: exception parameters (`ExceptionInformation[0..n)`), decoded exception kind (`access violation (read/write/execute[, null pointer])`, divide-by-zero, stack overflow, illegal instruction, fail fast, breakpoint, in-page I/O error, out of memory), data address for access violations, and the crashing thread's x64 `CONTEXT` registers (RIP, RSP, RBP, RAX–R15) from the `ThreadList` stream. A `context_note` is emitted when the context RIP differs from the exception address; on a real RE4 crash dump the context RIP was `ntdll.dll + 0xa1864` while the exception address was `dinput8.dll + 0x4b5764`.
- Log cross-check now compares the `Module:` base address with the dump module base when both name the same module (`match` adds a note; `mismatch` downgrades the cross-check to `mismatch` and adds a warning).
- Markdown/HTML Crash dump sections, plain-text summary and matrix crash column show the kind, parameters, registers and context note. `tests/test_dump_detail.py` builds synthetic dumps with an x64 context; 85 unit tests pass.

## Done in v0.6.1

- Optional `minidump-stackwalk` integration (`stackwalk.py`): `analyze ... --dump ... --stackwalk [PATH]` runs the external tool with `--json --pretty --no-interactive` (+ `--symbols-url` when given), parses the stable JSON schema defensively (all fields optional) and attaches crashing-thread frames, crash type/address, thread id and loaded-symbol counts to the Crash dump section, `--summary` and JSON. Missing binary / failure / invalid JSON are reported as clear errors; the core remains standard-library only.
- Fixtures and tests: `sample_stackwalk.json`, `tests/test_stackwalk.py` (schema parsing, sanitisation, runner argument construction via mocked subprocess, rendering, CLI validation); 76 unit tests pass.

## Done in v0.6.0

- Windows event log evidence: new `win_events.py` parses `wevtutil qe Application /f:xml` output for Event 1026 (.NET Runtime managed stack) and Event 1000 (Application Error faulting module, version, exception code, offset). `analyze`/`matrix` accept `--events` (live Windows query), `--events-xml` (offline export, repeatable) and `--event-window` (minutes after the log end; 30 s grace before it). Matching events are attached to the report, `--summary` and the matrix "Windows events" column, replace the generic abrupt-termination hint and add a concise evidence warning.
- Fixtures and tests: `windows_events_1923.xml` (two real events from the PR #1923 RE4 experiment) and `tests/test_win_events.py`; 66 unit tests; real checks on the 1923 run folders and a live `wevtutil` query.

## Done in v0.5.0

- `matrix` subcommand: summarize several logs or run folders in one Markdown/HTML/JSON/plain-text table (environment, dumps, top fault, test totals and per-suite breakdown, failing/pending tests, crash-dump fault + cross-check, signals). Folders use `re2_framework_log.txt` and auto-attach a sibling `reframework_crash.dmp`; `--label` names rows; `--no-auto-dump` disables auto-detection.
- `compare` classifies `FAIL`/`PENDING` → `SKIP` as "Now skipped (FAIL/PENDING -> SKIP)" and shows the skip detail in Markdown/HTML/summary.
- Abrupt-termination signal: unresolved pending tests + no clean shutdown line + no REFramework `Exception occurred:` block → warning that the process may have hit a silent CoreCLR failfast, pointing at the Windows Application event log.
- Fixtures and tests: `tests/test_matrix.py` (matrix build/render/CLI, skipped classification, abrupt-termination warning); local verification on the 5-run RE4 PR #1923 experiment.

## Done in v0.4.0

- Environment and plugin fingerprint: startup header (`Commit hash`, `Tag`, `Branch`, `Build date/time`, `Game name`, module base/size, game path, `TDB Version`, Windows version) and a plugin table (`loaded` / `skipped` / `present`, skip reason, required version, path).
- Error and warning digest: non-dump, non-test error/warning lines grouped by component tag and normalised signature, with counts, first/last timestamps, examples, and explicit known-noise rules for the RE4 `IntegrityCheckBypass` fallback messages; global exceptions now record the `Module:` line too.
- Crash dump support: pure-standard-library `MiniDumpNormal` parser (`minidump.py`) for exception record, module list and system info; faulting module + offset + category, non-system modules and plugins loaded at crash, log cross-check against the last `Exception occurred:` block, plugin-fault signal, and dump-only analysis (`analyze --dump ...` without a log).
- Sidecar metrics: `--metrics` for `analyze`, `--before-metrics` / `--after-metrics` for `compare`; JSON scalar flattening with leaf/depth/list caps and numeric deltas in all outputs.
- Fixtures and tests: `env_and_signals.log`, `sample_crash.dmp`, `sample_metrics.json`, `sample_metrics_after.json`, `tests/test_enrich.py`; verified on real logs (DD2 reporter, RE4 master log, 11 rftest runs) and the real 2.1 MB `reframework_crash.dmp` (174 modules).

## Done in v0.3.0

- `[rftest]` test-suite results: parse Lua and plugin suite lines (`[rftest] api: ...`, `[Plugin] [rftest] csharp: ...`), keep the last outcome per test name, track `pending:` entries until a later `PASS` (pending resolved), check final states against the last `DONE` snapshot, and render a Test suites section in Markdown/HTML plus lines in the plain-text summary.
- Test-aware `compare`: suite before/after counts, test metrics, and per-test changes (fixed, pending resolved, new failure, regressed, still failing, added, removed) in Markdown/HTML/summary/JSON; plain logs without `[rftest]` output keep the old report shape.
- Signals for test logs: a zero-dump test log no longer says "no signal", a fault block next to suite output carries a caution note, and a `DONE`/state mismatch is reported.
- Fixtures and tests: `rftest_run.log`, `rftest_before.log`, `rftest_after.log`, `tests/test_rftest.py`; verified locally against 11 real RE4 test logs (including runner `summary.json` cross-checks).

## Done in v0.2.0

- Plain-text evidence card: `analyze --summary` and `compare --summary` print text with no Markdown headings, bullets, bold markers or backticks.
- Top-frame fallback: stacks without a `[TDB: ...]` annotation (common in global crash stacks) use the first stack frame symbol as the method label instead of `unknown`.
- Block size definition stated in Markdown, HTML and README, matching the physical-line span from the `Call stack:` line to the terminating error/dump line.
- Real patterns covered by committed fixtures and tests: interleaved `[Scan.cpp]` info lines, global crash without TDB, suppression plus managed exceptions, info-only zero-dump log.
- Full-log evidence check moved into `scripts/verify_evidence_logs.py` so the README numbers can be re-verified against local copies of the original logs.

## Todo (deferred)

### 1. Issue bundle extras (done in v0.7.0)

`matrix` now auto-discovers `re2_framework_log.prev.txt`, `re2_fw_config.txt`, `reframework_revision.txt`, `probe.json` and `*metrics*.json` next to each log (disable with `--no-bundle`), pairs the previous log for a delta summary and attaches flattened sidecar metrics per row. Still deferred: a full before/after `compare` embedded per row and diffing two configs.

### 2. Optional external stack walking / symbolication

The built-in dump reader stops at module + offset. If `minidump-stackwalk` (rust-minidump) or `cdb.exe` is installed, an optional path could shell out for a real stack walk of the crashing thread; the core stays standard-library only. Deferred until module + offset proves insufficient for a real triage.

### 3. GitHub issue attachments / duplicate signature search

A separate online subcommand could fetch `re2_framework_log.txt` / `reframework_crash.dmp` attachments from an issue and search existing issues by crash signature (game, TDB version, exception code, faulting module + offset, top fault group). Keep it out of the offline core and deferred until external users or a batch triage need it.

### 4. Human-friendly frontend (done in v0.8.0)

`re-log-triage ui` serves a local-only page on `127.0.0.1` with drag-and-drop for one log (summary, top fault groups, signals), two logs (comparison), an optional `reframework_crash.dmp` (v0.8.1), a Copy-evidence-card button and a sanitize toggle. Still deferred for the UI: multiple dumps and other binary companions (use the CLI for matrix and `check`), downloading Markdown/HTML/JSON files from the page, and any non-local hosting (the UI intentionally binds to 127.0.0.1 with no authentication).

### 5. Possible later polish

- Keep more real log excerpts as regression fixtures when new REFramework log variants appear.
- A `--redact` pattern option if reports need to hide paths beyond user home directories.
