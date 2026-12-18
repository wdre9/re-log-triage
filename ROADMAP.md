# Roadmap and deferred work

This file records what was deliberately left for later. Nothing here is promised for a specific release; items move into code only when a real triage task needs them.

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

### 1. Bundle / directory mode

One issue can have several files: `re2_framework_log.txt`, `re2_framework_log.prev.txt`, `reframework_crash.dmp`, `re2_fw_config.txt`, `reframework_revision.txt`, plugin/script listings and probe JSON. Today each option is passed by hand (`--dump`, `--metrics`). A `bundle <dir>` command could auto-discover these, pair the current log with the dump and sidecar JSON, and emit one issue-ready report (plus a prev-log vs current-log comparison when both exist). Deferred until the manual flags become the bottleneck.

### 2. Optional external stack walking / symbolication

The built-in dump reader stops at module + offset. If `minidump-stackwalk` (rust-minidump) or `cdb.exe` is installed, an optional path could shell out for a real stack walk of the crashing thread; the core stays standard-library only. Deferred until module + offset proves insufficient for a real triage.

### 3. GitHub issue attachments / duplicate signature search

A separate online subcommand could fetch `re2_framework_log.txt` / `reframework_crash.dmp` attachments from an issue and search existing issues by crash signature (game, TDB version, exception code, faulting module + offset, top fault group). Keep it out of the offline core and deferred until external users or a batch triage need it.

### 4. Human-friendly frontend

Decision trigger: if after continued use the CLI is mainly driven by scripts/agents and there are still no external CLI users, add a local frontend for humans instead of more CLI flags.

Candidate shape, reusing the existing Python core:

- Drag-and-drop one log to get the summary, top fault groups and signals.
- Drop two logs (before and after) for the comparison view.
- One button to copy the plain-text evidence card.
- Toggle for path sanitisation before sharing.
- Local-only, no server or network requirement; Markdown/HTML/JSON/CLI outputs stay available for automation.

Not started. The core functions already separate parsing, comparison and rendering, so a small local UI can wrap them without changing the CLI behaviour.

### 4. Possible later polish

- Keep more real log excerpts as regression fixtures when new REFramework log variants appear.
- A `--redact` pattern option if reports need to hide paths beyond user home directories.
