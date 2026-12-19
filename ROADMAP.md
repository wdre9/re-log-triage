# Roadmap

Guiding rule: code is added when a real triage task needs it. Historical release notes live in [`CHANGELOG.md`](CHANGELOG.md); this file only tracks what is next and what is deliberately deferred.

## Current (v0.21.0)

- Single Rust binary for Windows and Linux covers the full user workflow: auto-discovery, one-click UI, evidence-based `diagnose`, `analyze`/`compare` with Markdown + HTML + JSON, `check`, `matrix`, `pr-card`, `action` (backup-first, undoable), `--stackwalk` (external `minidump-stackwalk`), Windows events.
- UI and evidence workflow (v0.21.0): finding cards show `basis` / `class`; a banner marks test-environment findings (`test-helper-missing` / `run-incomplete`); single-mode results hint how to add an older log for comparison; diagnose lists "How to collect" steps for missing evidence; `summary.json` is cross-checked against parsed suites (`summary-mismatch`, counted in `test-infra`); `[REVTableHook] Restoring method` and skipping-font lines are parsed (`vtable_restores`, `skipped_fonts`, `font-skipped` info finding). Eval harness supports `--split dev|heldout`, `--thresholds` (CI fixtures) and per-finding precision/recall; local corpus 55 cases (dev 31 / held-out 24).
- PR-review workflow (v0.20.0): suppressed-repeat lines from REFramework PR #1921 (`caller` + `repeat N`) are parsed and grouped by RIP + caller, with `fault_occurrences` normalizing old dumps vs new suppressed logs; `rftest` results JSON is read as the contract when present; test-run anomalies (`helper-missing`, `run-incomplete`, `expected-skip`) feed warnings, `diagnose` findings routed to `environment` and new `check` rules (`test-infra`, `run-incomplete`, `test-weakened`, `skip-growth`, `test-count-drop`); `matrix` adds a first-run-baseline Evidence card (red-to-green, regressed, pass-pass controls, flaky same-build runs, coverage); `diagnose` findings carry `basis` (`observed`/`inferred`/`assumed`) and `claim_class` (`bug`/`suspicion`/`info`).
- Bilingual (`--lang en|zh`, `RE_LOG_TRIAGE_LANG`, UI `ZH / EN` switch; default English): explanations follow the language while technical terms/identifiers/evidence stay English; JSON schema unchanged.
- Evidence cross-checks: Windows Event 1000 faulting module/offset is compared with the crash dump (conflict downgrades `windows-crash-event` to `possible`); `re2_fw_config.txt` diffs are reported by `compare --before-config/--after-config`, as a `diagnose` finding (`--before-config/--config`), and in the UI when a log pair plus a config pair is supplied.
- UI (v0.19.0): auto-discovery first, collapsed manual section, summary placeholder, progress bar, toasts, "Newest" pill, verdict confidence badge; multi-file drop/select auto-assigns log, older log, `.dmp` and a config pair (older/bak/prev + current); JSON/revision files and single config files are ignored with a count.
- Python 0.8.1 reference implementation is archived on branch/tag `python-reference-v0.8.1`; `main` is Rust-only with sanitized fixtures, golden snapshots (`scripts/eval/golden.json`) and Rust-side evaluation scripts. `rust_diagnose_eval.py --extra-cases` supports local labelled corpora without committing third-party logs (32/32 local cases at v0.19.0: 8 fixture + 24 real).
- CI: Rust tests on Ubuntu + Windows, eval job (golden check + fixture diagnosis + fixture UI checks incl. en/zh). Release: `release.yml` builds/tests/smoke-tests Windows + Linux, publishes GitHub Release assets + `SHA256SUMS.txt`.

## Next

1. **Accuracy corpus**: keep growing the labelled corpus as real reports arrive (especially silent crashes, multi-mod logs, non-REF logs, mismatched-dump cases); keep any new rule tied to a case. Local extensions stay out of the repo via `--extra-cases`.
2. **Config diff in the one-click auto flow**: when a pre-action config backup exists alongside the current config in a discovered game folder, surface `config-changes` automatically without manual selection (manual config pair in the UI landed in v0.19.0).
3. **Optional UI follow-up**: collect real-player feedback on the v0.19.0 first screen and result layout before further changes.
4. **Corpus and UI follow-ups (from v0.21.0)**: label new incoming logs *before* running the tool (future held-out batches should be blind) and grow the corpus toward 60–100 cases with Linux/Proton logs, other TDB versions and real silent crashes; teach `diagnose` to classify `behaviour-change` / `latent` claims when such findings are added; collect feedback on the new evidence tags / test-run banner before any further UI polish.

## Permanently out / final decisions

- **Ask-card issue URL prefilling**: declined by the maintainer (2026-12-19). Copying the ask card is enough; do not add automatic prefilled issue/URL buttons.
- **Authenticode signing**: no certificate is available; README documents SHA-256 verification and the PowerShell `iwr` path. Out permanently.
- **Matrix full HTML parity**: the simplified self-contained HTML table is the final form; JSON/Markdown/summary remain the detailed outputs.
- **No telemetry**: tool stays offline/local-only; the only optional network call is symbolication when `--symbols-url` is passed explicitly.
- **No file deletion by actions**: `action` moves/copies into `re_log_triage_backup` and can undo; eval scripts leave scratch files under the OS temp directory rather than deleting user-visible files.
