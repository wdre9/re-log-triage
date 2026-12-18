# re-log-triage-rs (Rust rewrite)

This directory contains the Rust rewrite of `re-log-triage`, built alongside the
Python reference implementation. The Python package stays the oracle: every Rust
stage is verified against it on the shared fixtures and real logs before release.

## Status: stage 1 (v0.9.0)

Ported to Rust (standard library + `serde`, `serde_json` with `preserve_order`,
`regex`, `sha2`):

- `analyze` for logs, crash dumps and sidecar metrics:
  - REFramework log parsing: environment/header fields, plugin table, `Call stack:`
    block classification, fault groups with registers/frames/block-size stats,
    invoke errors, managed exceptions, suppressed repeats, scripts, global
    unhandled exceptions, error/warning digest with known-noise rules, `[rftest]`
    suite results (last write wins, pending resolution, `DONE` snapshot check),
    all signal warnings, sidecar metrics -> `--summary` plain-text evidence card
    and `--json`.
  - Crash dumps (`MiniDumpNormal`): exception code/address/thread/parameters,
    decoded exception kind/data address, faulting module + offset + category,
    non-system modules, plugins, x64 crashing-thread registers from `ThreadList`,
    context-RIP note, stack scan candidates (8 KiB above RSP, max 48), log
    cross-check with module-base comparison.
- CLI: `re-log-triage analyze [LOG] [--dump PATH] [--metrics PATH]... [--summary] [--json PATH] [--no-sanitize]`.

## Verification

- `cargo test --manifest-path rust/Cargo.toml` (6 integration tests on shared fixtures).
- `work/auto/rust_parity.py` (outside the repo, in the build workspace): runs the Python
  reference and the Rust binary on 4 fixtures, the DD2 reporter log, three RE4 rftest
  logs, the real 2.1 MB RE4 dump alone and the `re4-original` log+dump bundle, and
  requires byte-identical `--summary` text and deep-equal `--json`. Current result:
  **10/10 cases identical**.

## Still to port (next stages)

- Markdown and HTML report renderers (`--md`, `--html`, default output).
- `compare`, `matrix`, `check`, `--stackwalk`, Windows events (`--events`, `--events-xml`),
  and the local web UI (`ui`).
- CI builds and tests the crate on ubuntu-latest and windows-latest; tagged releases
  will attach prebuilt `re-log-triage` binaries once the CLI surface is complete.

## Build locally

```bash
cargo build --release --manifest-path rust/Cargo.toml
rust/target/release/re-log-triage analyze re2_framework_log.txt --summary
```
