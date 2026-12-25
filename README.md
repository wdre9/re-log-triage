# re-log-triage

Evidence-based, offline triage and diagnosis for REFramework logs — shipped as a single native executable (no Python needed at runtime).

![one-click UI](docs/screenshot-ui.png)

- **Download, double-click, click “一键诊断”**: it finds Steam library folders and the newest REFramework log/dump, tells you what is wrong, **who to contact** (mod author / REFramework / environment / test or mod call), and lets you copy a ready-to-paste ask card.
- **Actionable next steps**: moves a suspect plugin into a backup folder (never deletes), changes config with a backup, undoes the change, and re-diagnoses against the pre-change log snapshot to confirm the problem is gone (`resolution-confirmed`).
- **Same engine in the CLI**: `diagnose`, `analyze`, `compare`, `check`, `matrix`, `action`, plus `ui`.
- **Honest confidence**: `confirmed` only comes from cross-checked evidence (log + dump match, Windows event 1026/1000, skipped-plugin reason, failing tests); single-log guesses stay `likely` / `possible` with the missing evidence listed.

## Install

Windows x64 (single exe, static CRT, ~4 MB, no installer):

1. Download `re-log-triage-windows-x64.exe` from the [latest release](https://github.com/wdre9/re-log-triage/releases/latest) (verify against `SHA256SUMS.txt`).
2. Double-click it. A local-only page opens on `127.0.0.1` (random port, per-run session token) and scans Steam libraries automatically. Browser downloads may carry the Mark of the Web, so SmartScreen can ask for “More info → Run anyway”.
3. Optional — download without MOTW using PowerShell:

```powershell
$r = "https://github.com/wdre9/re-log-triage/releases/latest/download"
iwr "$r/re-log-triage-windows-x64.exe" -OutFile re-log-triage.exe
iwr "$r/SHA256SUMS.txt" -OutFile SHA256SUMS.txt
Get-FileHash re-log-triage.exe -Algorithm SHA256
.\re-log-triage.exe
```

Linux: download `re-log-triage-linux-x64`, `chmod +x`, run it (same CLI and UI).
The exe is not Authenticode-signed (no certificate available) — verify the SHA-256. Nothing is uploaded; the only optional network use is `--symbols-url` for symbolication.

## Quick start (CLI)

```powershell
# One-click diagnosis (newest discovered log; --scan-dir adds folders, two levels deep)
re-log-triage diagnose --auto
re-log-triage diagnose --auto --scan-dir E:\Dev\rftest-bench

# Diagnose a specific log / pair / dump
re-log-triage diagnose re2_framework_log.txt --dump reframework_crash.dmp --html card.html
re-log-triage diagnose new.log --before old.log --json report.json

# Run bundles: drop a whole folder or run ZIP (log + dump + prev log + config pair + Wine trace auto-attached),
# or attach companions next to a single log; Wine/Proton (incl. macOS GPTK) WINEDEBUG=+seh stderr traces are parsed too
re-log-triage diagnose E:\logs\run-with-crash --html card.html
re-log-triage analyze run-bundle.zip --md report.md
re-log-triage diagnose re2_framework_log.txt --auto-evidence --wine-log wine_seh.log --summary

# Reports (default stdout is Markdown; write files explicitly)
re-log-triage analyze re2_framework_log.txt --md report.md --html report.html --json report.json
re-log-triage analyze re2_framework_log.txt --summary
re-log-triage compare before.log after.log --md diff.md --html diff.html --summary

# Backup-first, undoable actions on a discovered game folder (nothing is deleted)
re-log-triage action list --game-dir <game_dir> --json
re-log-triage action disable-plugin --game-dir <game_dir> --plugin my_mod.dll
re-log-triage action config-set --game-dir <game_dir> --key VerboseLogging --value true
re-log-triage action undo --game-dir <game_dir> [--id ID]

# CI gate (exit 0 pass / 1 check failed / 2 usage)
re-log-triage check run-after.log --checks test-failed,test-pending,suite-mismatch,dump-mismatch --json check.json
re-log-triage check run-after.log --before run-before.log --checks regression,new-fault-groups,dump-mismatch
# PR review guard: a test turned into SKIP, skipped tests growing, tests disappearing, missing/stale rftest helper
re-log-triage check run-pr.log --before run-master.log --checks regression,test-weakened,skip-growth,test-count-drop,test-infra,run-incomplete

# Multi-run evidence matrix (summary / JSON / Markdown match the reference; HTML is a simplified table).
# With 2+ runs that contain tests, the first run is the baseline and an Evidence card lists red-to-green /
# regressed tests, pass-pass controls, flaky same-build runs, game/TDB coverage and notes.
re-log-triage matrix run-master run-pr --md matrix.md --html matrix.html --json matrix.json

# One command for PR evidence: compare + matrix evidence + PR check gate + paste-ready PR comment
# (first run = baseline; exit 0 = ready, 1 = a check failed, 2 = usage error)
re-log-triage pr-card run-master run-pr --label master --label pr --out evidence.md --json evidence.json
# Also post the paste-ready comment to an issue/PR (needs curl and GH_TOKEN / GITHUB_TOKEN; see docs/integrations/)
re-log-triage pr-card run-master run-pr --out evidence.md --github-comment wdre9/REFramework#1921

# Optional extras
re-log-triage analyze log.txt --dump reframework_crash.dmp --stackwalk --summary   # needs: cargo install minidump-stackwalk
re-log-triage analyze log.txt --events --summary                                   # Windows Application events 1026/1000
re-log-triage analyze log.txt --events-xml events.xml --event-window 5 --summary

# Config diff (re2_fw_config.txt) between two runs
re-log-triage compare old.log new.log --before-config old_cfg.txt --after-config new_cfg.txt --summary
re-log-triage diagnose new.log --before old.log --before-config old_cfg.txt --config new_cfg.txt
```

`re-log-triage --help` lists every option. The UI starts with auto-discovery one-click diagnosis, a summary placeholder and a collapsed manual section (log / older log / crash dump / optional config pair). Drop or select **several files at once** and they are assigned to the right slots by name/time; a pair of `re2_fw_config.txt` files (older/bak/prev → old config, the other → current config) feeds the same `config-changes` engine when the old and current logs are present. It also offers a copy-ready ask card, backup/undo buttons and “我已复现，重新诊断验收”. Windows Event 1000 records are cross-checked against the crash dump: a module/offset conflict downgrades the event finding to `possible` instead of claiming confirmed evidence.

### Language (`--lang en|zh`)

Default is English. `--lang zh` (or `RE_LOG_TRIAGE_LANG=zh`) switches explanatory text, labels, verdicts, findings, actions, next steps and error/help text to Chinese while technical terms, identifiers, enums, metric names and evidence lines stay in English (e.g. `Call stack dumps`, `plugin(s)`, `[warning]`, `possible`, `confirmed`). The same option works before or after the subcommand; JSON keys never change and the selected language applies to JSON/Markdown/HTML/summary/ask card consistently. In the UI, use `ui --lang zh` or the top-right `ZH / EN` switch (`?lang=zh|en`); the default English page contains no Chinese text.

Windows binaries carry PE version metadata (`FileVersion`, `ProductName`, `FileDescription`) and an application icon; the version matches `re-log-triage --version`.

## Evidence, test health and accuracy checks

- Diagnosis findings carry a confidence, an attribution (`side` / `owner` / `proof`) and an evidence `basis` (`observed` / `inferred` / `assumed`) plus a claim `class` (`bug` / `suspicion` / `info`). A `confirmed` finding whose basis is not `observed` is downgraded to `likely`.
- Run-level test issues (stale/missing `rftest_plugin.dll` helpers, a run cut off before `TerminateScene`, a crash in `summary.json`, `summary.json` disagreeing with parsed suites, SKIPs without a reason) are reported as warnings and `test_anomalies`; the first ones also become findings routed to `environment` instead of `tests-failed`.
- Evaluation: `scripts/eval/golden_check.py` compares 24 recorded outputs; `scripts/eval/rust_diagnose_eval.py` reports top-1, contact, healthy-negative recall, confirmed precision/recall and per-finding precision/recall, supports `--split dev|heldout`, `--thresholds FILE` (CI uses `scripts/eval/thresholds.json` for the fixture layer) and `--summary-md FILE` for release-note tables; `scripts/eval/add_case.py` appends/relabels corpus cases (label-first workflow). Local real-log corpora stay on the maintainer machine.
- v0.22 adds Wine/Proton `+seh` traces (handled-exception floods vs unwound crash events), run-folder/ZIP bundles with automatic evidence, a crash timeline ("last changes before the end"), new rules (`d3d-device-lost`, `gpu-driver-reset`, `out-of-memory`, `plugin-duplicate`, `third-party-module`, `wine-crash`, `wine-exception-flood`), a `matrix` platform column and `pr-card --github-comment`.

## When to trust which confidence

| Evidence available | Typical result |
|---|---|
| Log + crash dump module/offset match, Windows event 1026/1000, skipped-plugin reason, failing tests | `confirmed` |
| Log only with a clear call stack / exception / test pattern | `likely` |
| Silent abrupt end without dump or events, core/system/unmapped module, multiple loaded mods | `likely` / `possible` + missing evidence + retest steps |

The labels are validated on a labelled corpus (`scripts/eval/rust_diagnose_eval.py`).

| Corpus | Cases | Result |
|---|---|---|
| Committed fixture + real | 8 + 7 | all passing |
| Local labelled extension (v0.19.0) | 32 | 32/32 matched (top-1 26/26, healthy 6/6, confirmed precision 17/17) |
| Local labelled corpus (v0.21.0) | 55 (dev 31 + held-out 24) | dev 31/31, held-out 24/24 |

Held-out labels were assigned with tool output visible, so this is a fresh-log check, not a blind benchmark. Local logs are not committed and the set is still small — it guards regressions and is **not** a wild-world accuracy claim. Core components (`coreclr.dll`, `Ijwhost.dll`, `REFramework.NET.dll`, `rftest_plugin.dll`, `System.*`, ...) are always labelled infrastructure — never “move this out”.

## Repository layout

```text
rust/                  single Rust crate (binary re-log-triage, library re-log-triage-rs)
  src/                 parser, minidump, sidecar, win_events, stackwalk, render(+_md/_html),
                       diagnose, compare, check, matrix, discover, actions, webui, main
  tests/port_tests.rs  integration tests
fixtures/              small sanitized logs / dump / metrics / events used by tests and golden checks
scripts/eval/          golden_check.py, rust_diagnose_eval.py, rust_ui_eval.py, golden.json, README
docs/integrations/     rftest bench `check` hook and mod-page troubleshooting snippet
.github/workflows/     ci.yml (Rust tests + fixture eval), release.yml (Windows/Linux build + publish)
CHANGELOG.md           version history (tag = crate version since v0.16.0)
ROADMAP.md             what is deliberately deferred
```

The original Python reference implementation (0.8.1) is archived on the branch/tag `python-reference-v0.8.1` and is no longer part of `main`.

## Development

```bash
cargo test --locked --manifest-path rust/Cargo.toml
cargo build --release --locked --manifest-path rust/Cargo.toml

# Golden regression check (no Python reference needed)
python scripts/eval/golden_check.py --rust rust/target/release/re-log-triage

# Diagnosis corpus + stratified accuracy/calibration report
python scripts/eval/rust_diagnose_eval.py --fixtures-only --rust rust/target/release/re-log-triage
# Local real-log layer (skipped automatically when the bench folder is missing)
python scripts/eval/rust_diagnose_eval.py --bench-dir E:\Dev\rftest-bench --events-xml events_1923.xml
# Optional local labelled extension (machine-specific paths live outside the repo)
python scripts/eval/rust_diagnose_eval.py --bench-dir E:\Dev\rftest-bench --events-xml events_1923.xml --extra-cases extra_corpus.json
python scripts/eval/rust_ui_eval.py --bench-dir E:\Dev\rftest-bench
```

See [`scripts/eval/README.md`](scripts/eval/README.md) for details. Release automation: push a `v*` tag (or run the `release` workflow with a tag input, e.g. `v0.17.0-rc1`) — it tests/builds Windows + Linux with `--locked`, smoke-tests the binaries, creates/updates the GitHub Release and uploads both binaries + `SHA256SUMS.txt`.

## License

MIT — see [`LICENSE`](LICENSE).
