# re-log-triage-rs (Rust rewrite)

This directory contains the Rust rewrite of `re-log-triage`, built alongside the
Python reference implementation. The Python package stays the oracle: every Rust
stage is verified against it on shared fixtures and real logs before release.

## Status: stage 2 (v0.9.1, crate 0.2.0)

Ported to Rust (dependencies: `serde`, `serde_json` with `preserve_order`, `regex`, `sha2`):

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

- `cargo test --manifest-path rust/Cargo.toml`: 8 integration tests on the shared fixtures.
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

- Markdown and HTML report renderers (`--md`, `--html`, default output) for analyze/compare.
- `matrix` (incl. issue-bundle discovery), `--stackwalk`, Windows events (`--events`,
  `--events-xml`), and the local web UI (`ui`).
- Release binaries attached to GitHub Releases and switching the primary CLI to Rust.

## Build locally

```bash
cargo build --release --manifest-path rust/Cargo.toml
rust/target/release/re-log-triage analyze re2_framework_log.txt --summary
```
