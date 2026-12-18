# Roadmap and deferred work

This file records what was deliberately left for later. Nothing here is promised for a specific release; items move into code only when a real triage task needs them.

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

### 1. Optional sidecar metrics from test scripts

During the RE4 CJK glyph test, timings such as `phase_draw` averages and the frames above 2.5 ms came from a script-written `cjk_test_result.json`, not from the REFramework log. A future `--metrics file.json` option could append a metrics section and compare metrics before/after. Deferred until a real task again produces a log plus a separate metrics JSON.

### 2. Multi-log bundle

One issue can have several logs (before, after, CJK test, smoke run). Today each needs its own `analyze` or `compare` invocation. A directory-level command could produce one combined report. Deferred until this happens often enough to be worth the extra interface.

### 3. Human-friendly frontend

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
