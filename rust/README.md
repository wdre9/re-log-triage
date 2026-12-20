# re-log-triage-rs (Rust rewrite)

This directory contains the Rust implementation of `re-log-triage`, the only
implementation on `main` (the 0.8.1 Python reference is archived on branch/tag
`python-reference-v0.8.1`). The Rust binary is self-contained (no Python needed).

## Status: v0.22.0 (crate 0.22.0) — Rust-only main

- **v0.22.0**: Wine/Proton (`WINEDEBUG=+seh`, incl. macOS GPTK) trace parsing (`wine.rs`: handled-exception floods + unwound crash events with registers/backtraces; `--wine-log PATH` or auto-detected `wine_seh.log`; summary warnings, `compare` wine metrics, `wine-crash` / `wine-exception-flood` findings). Run bundles: `analyze`/`diagnose` accept a log, a run folder or a `.zip` of a run folder, `--auto-evidence` attaches sibling dump/prev log/config pair/Wine trace and picks the dump matching the log's last exception when several exist. Crash timeline (`timeline.rs`: exceptions, fault groups, scripts, errors, noise, Windows events, Wine, dump, config changes) in report JSON/text/HTML and UI cards with copy button. New rules with fixtures + controls: `d3d-device-lost`, `gpu-driver-reset` (Windows Display 4101, live `--events` also queries System 4101), `out-of-memory`, `plugin-duplicate` (`duplicate_plugins`), `third-party-module` (plugins / ReShade / DXVK only in dumps). `matrix` platform column (`wine/proton` / `windows`). `pr-card --github-comment owner/repo#N` posts the paste-ready comment via curl (token from `GH_TOKEN`/`GITHUB_TOKEN`, stdin config) + `docs/integrations/github-actions-pr-card.yml`. Corpus tooling: `scripts/eval/add_case.py`, `rust_diagnose_eval.py --summary-md`, fixture layer 13 cases. Tests: cargo test 77/77; golden 24; diagnose fixtures 13/13; local dev 36/36, held-out 24/24; UI 49/49.
- **v0.21.1**: targeted counters for REFramework issue #1902 logs: `job_restores` (`Restored descriptor ... in job func validation`), `job_restore_skips` (debug `Skipped stale restore` lines), `nt_protect_failures` (`[IntegrityCheckBypass] NtProtectVirtualMemory ... failed with ...`); shown in summary/Markdown only when non-zero and added to `compare`/`pr-card` metrics when either log has them. Fixture `job_restores.log`; golden 24 cases; cargo test 63/63.
- **v0.21.0**: UI evidence tags & test-environment banner (HTML + page JS, English page still zero-CJK) + single-mode compare hint; diagnose `missing_evidence_hints` ("How to collect") in JSON/text/HTML; `vtable_restores` (`[REVTableHook] Restoring method ...`) and `skipped_fonts` (`[REFrameworkConfig] Skipping font ...` + `font-skipped` info finding); runner `summary.json` suite counts cross-checked against parsed results (`summary-mismatch`, pending counted as fail by the runner, included in `test-infra`). Eval: `--split dev|heldout`, `--summary-json`, `--thresholds` (CI `scripts/eval/thresholds.json`), confirmed recall and per-finding precision/recall; local corpus 55 cases (dev 31 / held-out 24, both 100% on this run). Golden 23 cases; cargo test 62/62.
- **v0.20.0**: PR-review follow-ups + one-command PR evidence. Parser accepts REFramework PR #1921 suppressed repeats `(caller <hex>, repeat <n>; ...)` next to the old `(repeat; ...)` shape, groups them by RIP + caller (`caller` / `last_repeat` fields) and `compare` adds `fault_occurrences` = dumps + suppressed when suppression is present. `analyze_file` reads `reframework/data/rftest/results/*.json` as the contract (falls back to log lines; pending `FAIL` placeholders become `PENDING`), reads the runner's `summary.json` for a `crash` → `run-crashed`, and `test_anomalies` classifies `helper-missing`, `run-incomplete`, `run-crashed`, `expected-skip` and `skip-unexplained`, producing warnings and `test-helper-missing` / `run-incomplete` diagnose findings routed to `environment`. New checks: `test-infra`, `run-incomplete` (single), `test-weakened`, `skip-growth`, `test-count-drop` (compare). `matrix` adds an Evidence card (first run = baseline). New `pr-card BASELINE CANDIDATE... [--out md] [--json] [--checks]` runs compare + matrix evidence + the 6-check PR gate and renders a Markdown card with a paste-ready PR comment (exit 0 ready / 1 not ready / 2 usage). `Finding` gains `basis` (`observed`/`inferred`/`assumed`) and `claim_class` (`bug`/`suspicion`/`info`), with `confirmed` requiring `observed`. Tests: cargo test 59/59, golden 22 cases GOLDEN_OK, diagnose fixtures 8/8 + full local corpus 31/31, UI fixtures 49/49.
- **v0.19.0**: UI upgrade (auto-first layout, collapsed manual panel, progress bar, toasts, Newest pill, verdict confidence badge), optional config-pair slots in the UI + `POST /api/diagnose` `before_config`/`config_after` payload feeding the `config-changes` finding (multi-file drop auto-assigns an older/bak/prev config and the current config), `rust_diagnose_eval.py --extra-cases` for local labelled corpora (32/32 local cases incl. 17 new real logs at release time).
- **v0.18.0**: config diff (`compare --before-config/--after-config`, `diagnose --before-config/--config` → `config-changes` finding; JSON `config_changes` omitted when empty), Windows Event 1000 vs dump conflict downgrade (`windows-crash-event`: `possible/medium` + conflict evidence), UI multi-file drop/select auto-assignment.
- **v0.17.1**: `--lang en|zh` (global, env fallback, reports/UI/API), directory-input error, binary-file signal, PE version metadata + icon, matrix `*metrics*.json` only for `<log_stem>_metrics.json`.

The Python reference implementation was archived on branch/tag `python-reference-v0.8.1`
and removed from `main` in v0.17.0. Fixtures live in `../fixtures/`; golden snapshots
are consolidated in `../scripts/eval/golden.json` and verified by
`scripts/eval/golden_check.py` without Python. Only the Rust crate and Rust-only
evaluation scripts remain in the repository.

Dependencies: `serde`, `serde_json` with `preserve_order`, `regex`,
`sha2`, `chrono`, `base64`:

- **Repository cleanup (v0.17.0)**: Python source/tests/pyproject/examples removed from
  `main` (archived on `python-reference-v0.8.1`), fixtures moved to `fixtures/`, golden
  files merged into one JSON, CI reduced to Rust tests + Rust-only fixture eval, README
  and ROADMAP rewritten. No functional binary changes besides the version bump.

- **Feature completion + cleanup (v0.16.0)**:
  - `render_md.rs` / `render_html.rs`: full Markdown + HTML reports for `analyze` and
    `compare` (`--md PATH`, `--html PATH`; default stdout is Markdown), byte-identical to
    the Python reference except the version and generated-at stamp; matrix HTML remains the
    simplified self-contained table (final).
  - `stackwalk.rs`: optional external `minidump-stackwalk` integration (`analyze --dump ...
    --stackwalk [PATH] [--symbols-url URL]...`); stable JSON parsed into `StackwalkInfo`
    frames rendered in summary/Markdown/HTML/JSON; nothing is downloaded automatically.
  - `discover.rs`: extra scan dirs two levels deep, `re_log_triage_backup` pruned at every
    level; `actions.rs`: clean backup path output, plugin backup stored at
    `<backup>\<id>\plugin\<file>`.
  - Version: tag `v0.16.0` = crate `0.16.0`; `--version` prints `re-log-triage 0.16.0`;
    history mapping in `../CHANGELOG.md`.
  - Verification: `scripts/eval/` (fixture layer in CI + golden snapshots + local real-log
    layer) and `.github/workflows/release.yml` (Windows + Linux assets + SHA256SUMS).

- **One-click auto-discovery + actionable next steps (v0.15.0)**:
  - `discover.rs`: reads the Steam path from the registry and `steamapps\libraryfolders.vdf`,
    adds default library folders and `--scan-dir` / `RE_LOG_TRIAGE_SCAN_DIRS`, scans
    `steamapps\common\*` and finds `re2_framework_log.txt`, `.prev.txt`,
    `reframework_crash.dmp`, `re2_fw_config.txt`, `reframework_revision.txt`, `probe.json`;
    results are sorted by log mtime. CLI: `diagnose --auto [--scan-dir DIR]...`; UI:
    "自动发现 · 一键诊断" panel, `GET /api/discover`, `POST /api/diagnose {"auto":{"index":N}}`
    (only server-discovered folders; dump + previous log or pre-action snapshot auto-attached).
  - `ask_card` in the diagnose response + "复制给我去提问" button; page title shows the verdict.
  - `contact` routing in every report (`reframework` / `mod_author` / `environment` /
    `test_or_mod_call` / `none`) shown in text, HTML, UI and ask card.
  - Infrastructure components (`coreclr.dll`, `clrjit.dll`, `hostfxr.dll`, `hostpolicy.dll`,
    `Ijwhost.dll`, `REFramework.NET.dll`, `rftest_plugin.dll`, `dinput8.dll`, `System.*`,
    `Microsoft.*`) are `infrastructure` suspects ("核心组件，勿移出"), never disable advice;
    a dump fault inside them becomes `crash-in-reframework-core`.
  - `actions.rs` + `re-log-triage action list|disable-plugin|config-set|undo --game-dir DIR`:
    moves/copies into `<game_dir>\re_log_triage_backup\<id>\` with `manifest.json` and
    `before_log.txt`; undo restores; nothing is deleted. UI buttons "移出并备份（可撤销）",
    "撤销并还原", "我已复现，重新诊断验收" (uses the pre-action log snapshot as baseline).
  - Frames without `[TDB: ...]` are labelled `[nearest export, no TDB]` (Python + Rust);
    near-duplicate next steps merged (`actions_similar`).
  - Release build: static CRT + `lto = "thin"`, `codegen-units = 1`, `strip = true`;
    `SHA256SUMS.txt` is attached to the GitHub Release. **Signing**: the Windows exe is not
    Authenticode-signed (no certificate available); SmartScreen/antivirus may warn on first
    run — verify the SHA-256 against `SHA256SUMS.txt`. **Reproducible build (in progress)**:
    CI builds with `--locked` against the pinned `Cargo.lock` and the fixed release profile
    (`lto = "thin"`, `codegen-units = 1`, `strip = true`); byte-for-byte reproducibility
    across machines has not been verified yet.

- **UI hardening (v0.14.0)**:
  - binds a **random free port by default** (`--port 0`; a busy fixed port falls back to a
    free port automatically) and prints the full URL `http://127.0.0.1:<port>/?token=<token>`;
  - **per-run session token** (32 hex chars) is required for the page (`?token=`) and for
    `POST /api/diagnose` (`X-RLT-Token` header); missing/wrong token -> 403;
  - **Host / Origin checks**: Host must be `127.0.0.1*` or `localhost*`; a foreign `Origin`
    is refused with 403; still loopback only, no CORS headers;
  - **idle auto-exit**: `--idle-exit SECONDS` (default 1800, 0 disables) stops the server
    after the configured time without any request;
  - `/healthz` stays open (ok/version only).
- **In-page summary analysis (v0.14.0)**: the form stays visible after diagnosing; below the
  drop area the result now renders Verdict -> **汇总分析 Summary analysis** -> findings ->
  suspects -> missing evidence -> next steps -> retest. The summary area shows key facts
  (file, lines, session, environment, plugins, dumps/invoke/managed counts, test totals,
  crash dump exception/faulting module/log cross-check, Windows events), sections (tests
  with failed/pending cases, top fault groups, top error digest groups, signals) and a
  collapsible full evidence-card text (analysis summary, or comparison summary in
  `--before` mode). `POST /api/diagnose` returns `{report, summary, summary_text, html}` so
  the summary is visible without opening a separate report or the raw log file.

- `matrix PATHS... [--label TEXT]... [--summary] [--md PATH] [--html PATH] [--json PATH]
  [--events | --events-xml PATH]... [--event-window MIN] [--no-auto-dump] [--no-bundle]
  [--no-sanitize]` — multi-run evidence matrix (port of matrix.py):
  - resolves log files or run folders (folder -> `re2_framework_log.txt` or first `*log*.txt`,
    sibling `reframework_crash.dmp` auto-attached);
  - issue-bundle companions (`--no-bundle` disables): `re2_framework_log.prev.txt` delta
    line (tests, new failures/fixed, dumps, actionable groups, global exceptions, REF
    commit), `re2_fw_config.txt` summary (settings / true count / enabled flags),
    `reframework_revision.txt` first line, `probe.json` / `*metrics*.json` sidecar metrics
    (prefixed keys when several);
  - summary, JSON and Markdown outputs are verified identical to the Python reference
    (Markdown ignoring the generated-at line); HTML output is a self-contained simplified
    table page (not byte-identical to the Python full report page).

- `ui [--port 8765] [--no-open]` (or simply **run `re-log-triage.exe` with no arguments / double-click it**) — **one-click local web UI, pure Rust, no Python needed**.
  Serves a self-contained page on `http://127.0.0.1:<port>/` (standard-library HTTP server):
  choose player vs author mode (author can type the mod/plugin name), drag-and-drop a
  log, an optional older log (before/after compare + A/B retest confirmation) and an
  optional `reframework_crash.dmp`, optionally query the live Windows event log
  (1026/1000), optionally hide user names in paths, then click **Diagnose**. The page
  shows the diagnosis report (verdict, confidence, findings with attribution, evidence,
  actions, suspect ranking, missing evidence, next steps, retest checklist) and offers a
  "Download HTML card" button. API: `POST /api/diagnose` with JSON
  `{persona, mod, sanitize, events, log:{filename,text}, before:{...}, dump:{filename,data_base64}}`
  -> `{report, html}`; `GET /healthz`. Binds 127.0.0.1 only, no external assets/network,
  request body capped at 64 MiB, log <= 10 MiB, dump <= 16 MiB.
- Windows release build uses static CRT (`rust/.cargo/config.toml`), so the single
  `re-log-triage.exe` (~3.4 MB) imports only Windows system DLLs (kernel32, ntdll,
  ws2_32, bcryptprimitives) — download and run, no Python and no VC++ redistributable.
- `diagnose [LOG|RUN_DIR|ZIP] [--dump PATH] [--before OLD] [--for player|author] [--mod NAME]
  [--auto-evidence] [--wine-log PATH] [--events | --events-xml PATH]... [--event-window MIN]
  [--metrics PATH]... [--json PATH] [--html PATH]` — evidence-driven diagnosis (a folder/ZIP is a
  run bundle; `--auto-evidence` attaches sibling dump / previous log / config pair / Wine `+seh` trace):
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
- `analyze [LOG|RUN_DIR|ZIP] [--dump PATH] [--auto-evidence] [--wine-log PATH] [--metrics PATH]... [--events | --events-xml ...]
  [--event-window MIN] [--summary] [--json PATH] [--no-sanitize]`
- `compare BEFORE AFTER [--before-metrics PATH]... [--after-metrics PATH]... [--summary] [--json PATH]`
- `check LOG [--before OLD] [--dump PATH] [--metrics PATH]... [--events | --events-xml ...]
  [--checks a,b,c] [--json PATH]` (exit codes 0/1/2)

## Verification

- `cargo test --manifest-path rust/Cargo.toml --locked` at v0.22.0: 77 tests pass (21 unit + 18
  p0_p1 + 30 port + 8 v022: Wine trace, bundles/dump picking, timeline, new rules + controls,
  malformed/large inputs, GitHub comment mock POST, UI wine/timeline cards).
- Historical note (v0.16 era): 17 integration tests on the shared
  fixtures (parser, dump, compare, check, diagnose player/author/events/retest/healthy,
  matrix rows/summary/markdown/bundle discovery, and a live localhost UI test covering
  GET /, /healthz, POST /api/diagnose for player, author and dump-only requests and invalid uploads).
- `work/auto/rust_matrix_eval.py`: Python vs Rust `matrix --summary --json --md` on 3 cases
  (real `re4-original` bundle folder + 1923-1page-master / 1923-1page-pr / 1922-baseline +
  probe-baseline / probe-pr1921 with real Windows events XML; fixtures with `--no-bundle
  --no-auto-dump`; fixtures with sidecar discovery) -> **3/3 identical** (summary, JSON,
  Markdown modulo the generated-at line).
- `work/auto/rust_ui_eval.py`: starts the real release binary (`ui --port 0 --no-open
  --idle-exit 600`), parses the printed URL/token and checks **25/25** end-to-end HTTP
  assertions: random free port (not 8765), GET / and POST without token -> 403, foreign
  Origin -> 403, token page self-contained with in-page summary area, player env plugin
  crash with strong suspect + do-not-delete wording, in-page summary facts/sections and
  full evidence-card text, author skipped plugin, real `re4-original` log + 2.1 MB dump
  uploaded over HTTP, live Windows event query path, A/B retest compare with comparison
  evidence text, non-REFramework log handling, JSON 400 errors, and idle auto-exit
  (`--idle-exit 1` exits by itself with code 0).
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

- Markdown/HTML full report renderers (`--md`, `--html`, default output) for analyze/compare
  and the full matrix HTML page.
- `--stackwalk` in Rust.
- Prebuilt Linux binary asset alongside the Windows x64 executable, and switching the
  README primary install to the Rust binary (then the Python package becomes test
  oracle / archive only). Windows x64 portable binary is attached to releases.

## Build locally

```bash
cargo build --release --manifest-path rust/Cargo.toml
rust/target/release/re-log-triage diagnose re2_framework_log.txt --summary
```
