# re-log-triage-rs (Rust rewrite)

This directory contains the Rust rewrite of `re-log-triage`, built alongside the
Python reference implementation. The Python package stays the oracle for the ported
commands: every Rust stage is verified against it on shared fixtures and real logs
before release. The Rust binary is self-contained (no Python needed).

## Status: stage 4 (v0.11.0, crate 0.4.0)

Ported to Rust (dependencies: `serde`, `serde_json` with `preserve_order`, `regex`,
`sha2`, `chrono`):

- `diagnose [LOG] [--dump PATH] [--before OLD] [--for player|author] [--mod NAME]
  [--events | --events-xml PATH]... [--event-window MIN] [--metrics PATH]...
  [--json PATH] [--html PATH]` — evidence-driven diagnosis:
  - verdict + confidence (`confirmed` / `likely` / `possible` / `unknown` / `info`),
    ranked findings with attribution (`side`, `owner`, `proof`), evidence lines,
    concrete "what to do", missing evidence, next steps and a retest checklist;
  - **player persona (default)**: crash attribution by faulting category (plugin /
    REFramework core / game exe / game-folder DLL / third-party / system / unmapped),
    a **suspect ranking** (strong = faulting module / managed event stack match;
    loaded; skipped) with cautious wording ("disable first by moving it out; do not
    delete; confirm with a retest"), disabled-plugin A/B resolution rule
    (`resolution-confirmed`), failfast suspicion promoted to `confirmed` when Windows
    events are attached;
  - **author persona (`--for author --mod NAME`)**: "your mod" framing for mod-side
    findings (crash inside your plugin, invoke errors, skipped plugin with exact
    reason such as `Access is denied`, REFramework version/TDB change between runs,
    not-seen-in-log check), plus knowledge rules (e.g. repeated call-path access
    violations => check the `self`/`this` argument passed at the call site);
  - Windows event evidence: `--events` (live `wevtutil` query on Windows) or
    `--events-xml` (saved export) parsed for `.NET Runtime` 1026 (managed stack,
    finalizer detection) and `Application Error` 1000 (faulting module/offset),
    matched to the end of the log (30s before .. `--event-window` minutes after).
- `analyze [LOG] [--dump PATH] [--metrics PATH]... [--events | --events-xml ...]
  [--event-window MIN] [--summary] [--json PATH] [--no-sanitize]`
- `compare BEFORE AFTER [--before-metrics PATH]... [--after-metrics PATH]... [--summary] [--json PATH]`
- `check LOG [--before OLD] [--dump PATH] [--metrics PATH]... [--events | --events-xml ...]
  [--checks a,b,c] [--json PATH]` (exit codes 0/1/2)

## Verification

- `cargo test --manifest-path rust/Cargo.toml`: 14 integration tests on the shared
  fixtures (parser, dump, compare, check, diagnose player/author/events/retest/healthy).
- `work/auto/rust_parity.py`: Python vs Rust on 25 cases (11 analyze incl. real
  Windows events XML attached to the 1923 log, 5 compare, 9 check) -> **25/25**
  byte-identical text and deep-equal JSON.
- `work/auto/rust_diagnose_eval.py`: 15 real cases for `diagnose` (player and author
  personas, real `re4-original` bundle, real 2.1 MB dump, 1923 failfast with and
  without real Windows events, 1922 failures, healthy 1923-1page-pr / 1920-full,
  A/B retest resolution, DD2 reporter log) -> **15/15** match expected top finding,
  confidence, health and persona; HTML cards balanced and self-contained.
- Benchmark (`work/auto/rust_bench.py`, release build, median of 7 runs): analyze
  4.8x–9.9x faster than Python (DD2 61k-line log 285.7 -> 60.1 ms; real 2.1 MB dump
  98.1 -> 10.0 ms; startup 94.1 -> 6.7 ms).

## Still to port (next stages)

- One-click local UI (`ui` served by the Rust binary, drag-and-drop diagnose).
- Markdown/HTML full report renderers (`--md`, `--html`, default output) for analyze/compare.
- `matrix` (incl. issue-bundle config discovery), `--stackwalk`.
- Release binaries attached to GitHub Releases and switching the primary CLI to Rust
  (then the Python package becomes test oracle / archive only).

## Build locally

```bash
cargo build --release --manifest-path rust/Cargo.toml
rust/target/release/re-log-triage diagnose re2_framework_log.txt --summary
```
