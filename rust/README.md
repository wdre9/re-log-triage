# re-log-triage-rs (Rust rewrite)

This directory contains the Rust rewrite of `re-log-triage`, built alongside the
Python reference implementation. The Python package stays the oracle: every Rust
stage is verified against it on shared fixtures and real logs before release.

## Status: stage 3 (v0.10.0, crate 0.3.0)

Ported to Rust (dependencies: `serde`, `serde_json` with `preserve_order`, `regex`, `sha2`):

- `diagnose [LOG] [--dump PATH] [--before OLD] [--metrics PATH]... [--json PATH] [--html PATH]`
  - Evidence-driven one-shot diagnosis: prints a plain-text diagnosis card (verdict,
    confidence, ranked findings, evidence, "what to do", missing evidence, next steps),
    writes a JSON report and an optional self-contained HTML card (`--html`).
  - Rule families (stage 3): crash attribution (plugin / REFramework core / game exe /
    game-folder DLL / third-party module / system DLL / unmapped address), dump/log
    cross-check mismatch, context-RIP caveat, global unhandled exceptions, invoke errors
    with managed exception types, failing tests, pending tests with no clean shutdown
    (silent CoreCLR failfast suspicion), suite DONE mismatches, skipped plugins,
    log-level filtering, error-digest fallback, and compare-mode regressions / new fault
    groups / improvements. Passing rftest runs with only diagnostic noise are reported
    as healthy instead of being flagged.
  - Confidence levels: `confirmed`, `likely`, `possible`, `unknown`, `info`. Every finding
    carries evidence strings and concrete actions; low-confidence findings list the
    missing evidence that would confirm or rule them out.
- `analyze [LOG] [--dump PATH] [--metrics PATH]... [--summary] [--json PATH] [--no-sanitize]`
  - Full REFramework log parser, MiniDumpNormal crash-dump parser (exception
    kind/parameters, x64 registers + context note, modules/categories, stack scan
    candidates, log cross-check), sidecar metrics, plain-text evidence card + JSON.
- `compare BEFORE AFTER [--before-metrics PATH]... [--after-metrics PATH]... [--summary] [--json PATH]`
  - Metric deltas (line counts, dumps, faults, managed exceptions, session
    duration, test totals), fault-group deltas, per-test change classification,
    sidecar numeric deltas, plain-text comparison summary + JSON.
- `check LOG [--before OLD] [--dump PATH] [--metrics PATH]... [--checks a,b,c] [--json PATH]`
  - CI gate conditions `test-failed`, `test-pending`, `suite-mismatch`,
    `dump-mismatch`, `plugin-fault`, `any-dump`, plus compare-only `regression`,
    `new-fault-groups`; plain-text PASS/FAIL report, JSON output and exit codes
    0 (pass) / 1 (condition failed) / 2 (usage error).

## Verification

- `cargo test --manifest-path rust/Cargo.toml`: 11 integration tests on the shared fixtures
  (including diagnosis rules: plugin crash, failed tests/failfast suspicion, regression,
  healthy clean log).
- `work/auto/rust_diagnose_eval.py`: runs the release binary with `diagnose` on 11 real cases
  and checks the expected top finding id, confidence and health verdict (env fixture +
  sample dump, real `re4-original` log+dump, real 2.1 MB dump alone, 1923-1page-master
  failfast suspicion, 1922-baseline failing tests, 1923-1page-pr healthy, 1920-full
  healthy, rftest before failures, two compare cases, DD2 reporter log). Current result:
  **11/11 cases match** (`outputs/auto-24h/v0.10.0/`). All generated HTML cards are
  balanced and self-contained (no external URLs).
- `work/auto/rust_parity.py`: runs the Python reference and the Rust binary on 24 cases
  (10 analyze cases incl. fixtures, DD2 61k-line reporter log, three RE4 rftest logs,
  real 2.1 MB RE4 dump alone and the real `re4-original` log+dump bundle; 5 compare cases
  incl. sidecar metrics; 9 check cases incl. exit codes and compare gates). Requires
  byte-identical text output and deep-equal JSON. Current result: **24/24 identical**.
- `work/auto/rust_bench.py` (release build, median of 7 runs, 2026-12-18):

  | case | Python | Rust | speedup | time saved |
  |---|---:|---:|---:|---:|
  | `--version` startup | 94.1 ms | 6.7 ms | 14.0x | 92.9% |
  | analyze DD2 reporter log (61k lines) | 285.7 ms | 60.1 ms | 4.8x | 79.0% |
  | analyze 1923-1page-master | 115.9 ms | 16.8 ms | 6.9x | 85.6% |
  | analyze real 2.1 MB dump alone | 98.1 ms | 10.0 ms | 9.9x | 89.9% |
  | analyze re4-original log + real dump | 118.0 ms | 18.1 ms | 6.5x | 84.7% |
  | compare 1923-1page-master -> 1page-pr | 132.9 ms | 21.8 ms | 6.1x | 83.6% |
  | check 1923-1page-master (exit 1) | 120.1 ms | 16.9 ms | 7.1x | 85.9% |

  Geometric-mean speedup 7.5x; median time saved 85.6%. A large share of the gap is
  Python interpreter startup (~80-90 ms per invocation); the Rust binary starts in ~6 ms.

## Still to port (next stages)

- One-click UI: a local drag-and-drop page (Rust stdlib or tiny HTTP server) that runs
  `diagnose` and shows the HTML card directly; richer evidence inputs (remote symbol
  server, optional LLM explanation layer grounded on the report).
- Markdown and HTML report renderers (`--md`, `--html`, default output) for analyze/compare.
- `matrix` (incl. issue-bundle discovery, config probing), `--stackwalk`, Windows events
  (`--events`, `--events-xml`) feeding the diagnosis rules (e.g. Event 1026/1000 evidence
  to upgrade the failfast suspicion from `likely` to `confirmed`).
- Release binaries attached to GitHub Releases and switching the primary CLI to Rust.

## Build locally

```bash
cargo build --release --manifest-path rust/Cargo.toml
rust/target/release/re-log-triage analyze re2_framework_log.txt --summary
```
