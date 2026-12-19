# Roadmap

Guiding rule: code is added when a real triage task needs it. Historical release notes live in [`CHANGELOG.md`](CHANGELOG.md); this file only tracks what is next and what is deliberately deferred.

## Current (v0.18.0)

- Single Rust binary for Windows and Linux covers the full user workflow: auto-discovery, one-click UI, evidence-based `diagnose`, `analyze`/`compare` with Markdown + HTML + JSON, `check`, `matrix`, `action` (backup-first, undoable), `--stackwalk` (external `minidump-stackwalk`), Windows events.
- Bilingual (`--lang en|zh`, `RE_LOG_TRIAGE_LANG`, UI `ZH / EN` switch; default English): explanations follow the language while technical terms/identifiers/evidence stay English; JSON schema unchanged.
- Evidence cross-checks: Windows Event 1000 faulting module/offset is compared with the crash dump (conflict downgrades `windows-crash-event` to `possible`); `re2_fw_config.txt` diffs are reported by `compare --before-config/--after-config` and as a `diagnose` finding (`--before-config/--config`).
- UI: multi-file drop/select auto-assignment (log, older log, `.dmp`; JSON/config files ignored), plus all v0.17.x UI hardening and bilingual behaviour.
- Python 0.8.1 reference implementation is archived on branch/tag `python-reference-v0.8.1`; `main` is Rust-only with sanitized fixtures, golden snapshots (`scripts/eval/golden.json`) and Rust-side evaluation scripts.
- CI: Rust tests on Ubuntu + Windows, eval job (golden check + fixture diagnosis + fixture UI checks incl. en/zh). Release: `release.yml` builds/tests/smoke-tests Windows + Linux, publishes GitHub Release assets + `SHA256SUMS.txt`.

## Next

1. **Accuracy corpus**: grow the labelled corpus in `scripts/eval/rust_diagnose_eval.py` beyond the current 15 cases as real reports arrive (especially silent crashes, multi-mod log, non-REF logs); keep any new rule tied to a case.
2. **Ask-card issue prefill**: optional short prefill (verdict + environment + top finding) — attachments still need manual upload (first trigger: repeated user feedback that copying the card is not enough).
3. **Config diff in the UI auto flow**: when both a pre-action config backup and a current config exist, surface the same `config-changes` finding in the one-click UI (currently CLI compare/diagnose only).
4. **Optional UI polish**: clearer first-screen flow for non-technical players; show diagnosis result highlights above the fold after one-click.

## Permanently out / final decisions

- **Authenticode signing**: no certificate is available; README documents SHA-256 verification and the PowerShell `iwr` path. Out permanently.
- **Matrix full HTML parity**: the simplified self-contained HTML table is the final form; JSON/Markdown/summary remain the detailed outputs.
- **No telemetry**: tool stays offline/local-only; the only optional network call is symbolication when `--symbols-url` is passed explicitly.
- **No file deletion by actions**: `action` moves/copies into `re_log_triage_backup` and can undo; eval scripts leave scratch files under the OS temp directory rather than deleting user-visible files.
