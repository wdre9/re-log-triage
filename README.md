# re-log-triage

Offline triage reports for REFramework logs. Point it at `re2_framework_log.txt` and get a compact, evidence-based report you can attach to an issue instead of pasting tens of thousands of log lines.

REFramework asks users to upload the whole log, but a single log can contain hundreds of repeated `Call stack:` dumps. `re-log-triage` separates the noise from the signal without running the game or sending anything over the network.

Status: **v0.16.0 — Rust rewrite stage 9: full Markdown/HTML renderers, `--stackwalk`, evaluation harness + golden snapshots in-repo, automated Windows/Linux release pipeline, version alignment, discover/actions fixes** (the Python package remains the reference implementation at 0.8.1 and is validated against real REFramework logs from RE4, Dragons Dogma 2, the in-game `rftest` suites, real `reframework_crash.dmp` files, real Windows Application events from a CoreCLR finalizer crash, a 5-run RE4 experiment for REFramework PR #1923 and real issue bundles).

## Rust rewrite (`rust/`)

The tool is being rewritten in Rust in `rust/` (`re-log-triage-rs`, binary `re-log-triage`), stage by stage, with the Python version kept as the test oracle. The Rust binary is self-contained: **download one executable and run it, no Python needed** (Windows x64 release asset `re-log-triage-windows-x64.exe` is attached to the GitHub Release; it is built with static CRT and imports only Windows system DLLs).

**Stage 9 (this release, crate 0.16.0): feature completion + engineering cleanup.**
- **Version alignment**: tag `v0.16.0` = Rust crate `0.16.0`; `re-log-triage --version` prints `re-log-triage 0.16.0`; history mapping is in [`CHANGELOG.md`](CHANGELOG.md).
- **`discover` fix**: `--scan-dir` / `RE_LOG_TRIAGE_SCAN_DIRS` scans two levels deep (bench layouts like `rftest-bench\runs\1923-1page-master` are now found) and prunes `re_log_triage_backup` at every level so action snapshots never leak into live evidence.
- **`actions` fix**: `action disable-plugin` prints clean backup paths (no `backup/` prefix on an absolute path), stores the moved DLL directly under `<backup>\<id>\plugin\<file>` (shorter path), and `action list --json` is covered by tests.
- **Full Markdown + HTML renderers in Rust** (`render_md.rs`, `render_html.rs`): `analyze --md/--html`, `compare --md/--html`, default stdout is Markdown like the Python CLI; byte-identical to the Python reference (version/generated-at stamp normalized) across all fixture and real parity cases.
- **`--stackwalk [PATH]` / `--symbols-url URL` in Rust** (`stackwalk.rs`): external `minidump-stackwalk` process with stable JSON parsing, frames rendered in summary/Markdown/HTML/JSON; no auto-download (`cargo install minidump-stackwalk`); verified on the real 2.1 MB dump (48 frames, frame 0 `dinput8.dll + 0x4b5764` matches the built-in dump attribution; saved-context RIP `ntdll.dll + 0xa1864` note preserved).
- **Verification harness in-repo** (`scripts/eval/`): `rust_parity.py` (fixture layer in CI + real-log layer with `--bench-dir` + golden snapshots in `scripts/eval/golden/`), `rust_diagnose_eval.py` (stratified accuracy/calibration report), `rust_matrix_eval.py`, `rust_ui_eval.py`; CI gains an `eval-fixtures` job (fixture parity + golden check + fixture diagnosis eval).
- **Release pipeline**: `.github/workflows/release.yml` builds/tests/uploads Windows + Linux binaries and `SHA256SUMS.txt` on `v*` tags (manual dispatch supports `-rc` test tags).
- **Docs**: Install now leads with the downloadable Windows exe and a PowerShell `iwr` one-liner; Python installation moved to the Development appendix; integration templates in `docs/integrations/`.

**Stage 8 (v0.15.0, crate 0.8.0): true one-click + actionable, verified next steps.**
- **P0-2 auto-discovery / true one-click**: double-clicking the binary (or `re-log-triage diagnose --auto [--scan-dir DIR]...`) reads the Steam path from the registry and `steamapps\libraryfolders.vdf`, scans `steamapps\common\*` plus extra scan folders (also `RE_LOG_TRIAGE_SCAN_DIRS`), and picks the newest `re2_framework_log.txt`/`re2_framework_log.prev.txt`/`reframework_crash.dmp`/`re2_fw_config.txt`. The UI shows a "自动发现 · 一键诊断" panel (`GET /api/discover`, `POST /api/diagnose {"auto":{"index":N}}`); the server only reads folders it discovered itself and automatically attaches the dump and the previous log (or the pre-action log snapshot) as comparison baseline. The page title and a "复制给我去提问" button (`ask_card` from the API, in-page copy + manual fallback) complete the flow.
- **P0-1 infrastructure-aware suspects**: `coreclr.dll`, `clrjit.dll`, `hostfxr.dll`, `hostpolicy.dll`, `Ijwhost.dll`, `REFramework.NET.dll`, `rftest_plugin.dll`, `System.*`/`Microsoft.*` and `dinput8.dll` are classified as `kind: infrastructure`, `strength: infrastructure` ("REFramework/runtime core component — do not move out (核心组件，勿移出)"), sorted last, never offered as "move out and disable"; a dump crash inside one of them is routed to `crash-in-reframework-core` instead of blaming a "plugin".
- **P1-2 who-to-contact routing**: every diagnosis report now carries `contact: {target, label, owner, reason}` (`reframework` / `mod_author` / `environment` / `test_or_mod_call` / `none`) derived from the ranked findings (managed finalizer crash -> REFramework; crash inside a plugin/game-folder mod -> mod author; core/system/third-party/game-exe/dump mismatch -> REFramework or environment; exceptions/invoke errors/failing tests -> test or mod call), rendered in text, HTML, the UI and the ask card.
- **P1-1 executable, undoable actions + retest**: new `re-log-triage action list|disable-plugin|config-set|undo --game-dir DIR` and `POST /api/actions` (only for discovered folders, validated plugin names). `disable-plugin` moves the DLL into `<game_dir>\re_log_triage_backup\<id>\` with a `manifest.json` and a `before_log.txt` snapshot (nothing is deleted); `config-set` backs up `re2_fw_config.txt` first; `undo` restores the file (never overwrites an existing plugin). The UI offers "移出并备份（可撤销）" on strong/loaded suspects, lists backup records with undo, and "我已复现，重新诊断验收" re-diagnoses with the pre-action log snapshot as `--before` baseline (resolved -> `resolution-confirmed`).
- **P2**: frames without a `[TDB: ...]` annotation are labelled `[nearest export, no TDB]` in both parsers (no more misleading exported-symbol names); near-duplicate next steps are merged (`actions_similar`, token Jaccard >= 0.55); `--help`/version text updated to the current feature set; release profile adds `lto = "thin"`, `codegen-units = 1`, `strip = true`; release notes publish `SHA256SUMS.txt` alongside the Windows exe. Code signing / Linux asset / release workflow are documented as remaining (no signing certificate is available in this environment). Verified: `cargo test` 26/26 (5 unit + 21 integration), diagnose eval 15/15, parity 25/25, matrix parity 3/3, UI end-to-end 41/41.

**Stage 7 (v0.14.0, crate 0.7.0): hardened UI + in-page summary analysis.** `re-log-triage ui` now binds a random free port by default (`--port 0`, auto-fallback if a fixed port is busy), requires a per-run session token for the page (`?token=`) and API (`X-RLT-Token`), validates Host/Origin, and auto-exits after `--idle-exit` seconds without requests (default 1800). The page keeps the drop form visible and adds a **汇总分析 Summary analysis** area right below it: key facts (file, lines, session, environment, plugins, dumps, tests, crash dump, Windows events), test/fault/digest/signal sections and the full evidence-card text (or comparison summary in `--before` mode) — no need to open a separate report or read the raw log; `POST /api/diagnose` returns `{report, summary, summary_text, html}`. Verified by 25/25 end-to-end UI checks including 403s without token/foreign Origin and idle auto-exit.

**Stage 6 (v0.13.0, crate 0.6.0): `matrix`.** `re-log-triage matrix PATHS... [--label]... [--summary] [--md] [--html] [--json] [--events|--events-xml] [--event-window] [--no-auto-dump] [--no-bundle]` builds the multi-run evidence table from log files or run folders (sibling dump auto-attached) and discovers issue-bundle companions (previous log delta, `re2_fw_config.txt` summary, `reframework_revision.txt`, `probe.json` / `*metrics*.json` sidecars). Summary, JSON and Markdown match the Python reference exactly (Markdown modulo generated-at timestamp; verified on real `re4-original`, 1923/1922 runs and probe bundles with real Windows events); matrix HTML is a self-contained simplified page.

**Stage 5 (v0.12.0, crate 0.5.0): one-click local UI.**
- `re-log-triage ui [--port 8765] [--no-open]` starts a pure-Rust local HTTP server on `http://127.0.0.1:8765/` serving a self-contained page (no external assets/network):
  - switch between **"我是玩家 / I'm a player"** and **"我是模组作者 / I'm a mod author"** (author optionally enters the mod/plugin name);
  - drag-and-drop (or click to pick) the log, an optional older log for before/after comparison and A/B retest confirmation, and an optional `reframework_crash.dmp`;
  - optional "query Windows event log (1026/1000)" and "hide user names" checkboxes;
  - one click on **Diagnose** shows the full report in the page (verdict, confidence, findings with attribution/evidence/actions, suspect ranking, missing evidence, next steps, retest checklist) and offers **Download HTML card**.
- JSON API: `POST /api/diagnose` (`{persona, mod, sanitize, events, log, before, dump}`) -> `{report, html}`; `GET /healthz`. Loopback-only, 64 MiB body cap, log <= 10 MiB, dump <= 16 MiB, JSON errors for bad requests.
- Verification: `cargo test` 15/15 (incl. live localhost UI test); `work/auto/rust_ui_eval.py` 15/15 HTTP checks against the real release binary, including a real 2.1 MB dump upload and the live Windows event query path; parity with Python for analyze/compare/check remains 25/25 and diagnose eval 15/15.
- Still Python-only for now (next Rust stages): Markdown/HTML full report renderers (`--md`/`--html`), `matrix` + config probing, `--stackwalk`, Linux release asset.

**Stage 4 (v0.11.0, crate 0.4.0)** turned the diagnosis engine toward two real audiences and added Windows event evidence:

- `re-log-triage diagnose [LOG] [--dump PATH] [--before OLD] [--for player|author] [--mod NAME] [--events | --events-xml PATH]... [--event-window MIN] [--metrics PATH]... [--json PATH] [--html PATH]`
  - **Player persona (default)**: cautious suspect ranking instead of absolute blame. Strong suspects come from the faulting module in the dump or a managed stack frame naming a loaded plugin; loaded plugins / Lua scripts are listed as "loaded (no direct evidence)"; skipped plugins keep their reason. Wording is "disable X first by moving it out (do not delete) and retry", never "delete X". A new `resolution-confirmed` rule closes the loop: if a fault group disappears in a newer log after a plugin was no longer loaded, that A/B retest confirms the plugin.
  - **Author persona (`--for author --mod NAME`)**: findings about the author's own mod are framed as "Your mod: ..."/"mod side, not an REFramework crash": plugin skipped while loading (`Access is denied`) with concrete fixes, invoke errors and repeated call-path access violations (knowledge rule: check the `self`/`this` argument passed at the call site), not-seen-in-log check, and REFramework commit/tag/TDB changes between two runs ("behaviour changed after an update").
  - **Windows events evidence**: `--events` (live `wevtutil` query) or `--events-xml` exports of Event 1026 (.NET Runtime managed stack) and Event 1000 (Application Error faulting module) are matched to the end of the log; the failfast suspicion is promoted from `likely` to `confirmed`, managed finalizer crashes (`GC.RunFinalizers` / `Internal_Finalize`) are detected, and Event 1000 is cross-checked against the crash dump module+offset.
  - Attribution fields (`side`, `owner`, `proof`) on every finding show whether evidence is a fact, strong suspect or hypothesis.
- Evaluation: `work/auto/rust_diagnose_eval.py` -> 15/15 real cases (player/author/events/retest/healthy); parity with the Python reference remains 25/25 (analyze incl. real Windows events XML, compare, check); `cargo test` 14/14.
- **Stage 3 (v0.10.0, crate 0.3.0)** added the first diagnosis version on top of the ported analyze/compare/check commands:

- `re-log-triage diagnose [LOG] [--dump PATH] [--before OLD] [--metrics PATH]... [--json PATH] [--html PATH]` — one-shot, evidence-based diagnosis: a verdict with confidence (`confirmed` / `likely` / `possible` / `unknown` / `info`), ranked findings, evidence lines, concrete "what to do" actions, missing evidence that would confirm or rule out a finding, and next steps. Writes a plain-text card, a JSON report and an optional self-contained HTML card.
  - Stage 3 rules: crash attribution (plugin / REFramework core / game exe / game-folder DLL / third-party module / system DLL / unmapped address), dump-log cross-check mismatch, context-RIP caveat, global unhandled exceptions, invoke errors with managed exception types, failing tests, pending tests with no clean shutdown (silent CoreCLR failfast suspicion), suite DONE mismatches, skipped plugins, log-level filtering, error-digest fallback, compare-mode regressions / new fault groups / improvements; passing rftest runs with only diagnostic noise are reported as healthy.
  - Evaluation: `work/auto/rust_diagnose_eval.py` -> 11/11 real cases match the expected top finding, confidence and health verdict (env plugin crash, real `re4-original` core crash, dump-only, 1923-1page-master failfast suspicion, 1922-baseline failing tests, 1923-1page-pr and 1920-full healthy, rftest failures, two compare cases, DD2 reporter log); `cargo test` now has 11 integration tests.
- **Stage 2 (v0.9.1, crate 0.2.0)** ported the core commands:

- `re-log-triage analyze [LOG] [--dump PATH] [--metrics PATH]... [--summary] [--json PATH] [--no-sanitize]` — full log parser, MiniDumpNormal crash-dump parser (exception kind/parameters, x64 registers + context note, modules, stack scan candidates, log cross-check), sidecar metrics, plain-text evidence card + JSON.
- `re-log-triage compare BEFORE AFTER [--before-metrics PATH]... [--after-metrics PATH]... [--summary] [--json PATH]` — metric/fault-group/test-change/sidecar deltas, plain-text comparison summary + JSON.
- `re-log-triage check LOG [--before OLD] [--dump PATH] [--metrics PATH]... [--checks a,b,c] [--json PATH]` — CI gate (single and compare checks, plain-text PASS/FAIL report, exit codes 0/1/2).
- Verified against the Python reference on 24/24 cases (byte-identical text, deep-equal JSON, identical check exit codes); `cargo test --manifest-path rust/Cargo.toml` runs 8 integration tests; CI builds and tests the crate on Ubuntu and Windows.
- Measured speedup (release build, median of 7 runs): 4.8x–14x across real logs/dumps, geometric mean 7.5x, median time saved 85.6% (`--version` 94.1 ms → 6.7 ms; DD2 61k-line log 285.7 ms → 60.1 ms; real 2.1 MB dump 98.1 ms → 10.0 ms). Full table in `rust/README.md`.
- Still in the Python reference only (next Rust stages): Markdown/HTML reports, `matrix`, `--stackwalk`, Windows events, web UI, release binaries. See `rust/README.md`.

## What it does

- Counts total, non-empty and blank lines, session time span and log-level distribution.
- **Environment and plugin fingerprint**: reads the startup header (`Commit hash`, `Tag`, `Branch`, `Build date/time`, `Commits past tag`, `Game name`, module base/size, game path, `TDB Version`, Windows version) and the `[PluginLoader]` lines: every plugin with `loaded` / `skipped` status, skip reason (for example `Access is denied.`), required version and path.
- **Error and warning digest**: every other `[error]` / `[warning]` line (outside register dumps, invoke errors, managed exceptions and test results) is grouped by component tag (`[JSON]`, `[Scan.cpp:3101]`, `[MyMod]`, `[Plugin] [X]`, or `general` for unlabelled lines) and a normalised signature (`0x...` → `0xADDR`, digit runs → `N`), with count, first/last timestamp and example. Known-benign lines (RE4's repeated `[IntegrityCheckBypass]: Could not find ...` fallback messages) are listed separately as known noise. A zero-dump log with actionable events now points at the digest instead of looking empty.
- **Crash dump correlation**: `analyze log --dump reframework_crash.dmp` (or `analyze --dump ...` without a log) parses the `MiniDumpNormal` dump with the standard library: exception code, address and thread, the decoded exception kind (for `0xc0000005`: read/write/execute, plus "null pointer" when the data address is below 0x10000, with the raw exception parameters and data address), the x64 general-purpose registers of the crashing thread's saved context (RIP, RSP, RBP, RAX–R15) with a note when that context RIP differs from the exception address (for example when it points into `ntdll.dll` exception dispatching), the faulting module with offset and category (game exe, REFramework core `dinput8.dll`, REFramework plugin, DLL in the game folder, Windows system DLL, third-party module, or unmapped), the non-system modules loaded at crash (plugins, overlays, wrappers), and a cross-check against the last `Exception occurred:` block in the log (RIP, code and, when both sides name the same module, its base address). A fault inside an REFramework plugin is called out as a signal.
- **Pure-Python stack scan**: for the crashing thread, the tool scans up to 8 KiB of its stack memory above RSP for 8-byte values that point inside a loaded module (skipping module bases, page-aligned offsets and duplicates) and lists up to 48 as candidate return addresses / pointers with stack offset, value, module, module offset and category. This needs no external tool and no PDBs; it is explicitly a heuristic candidate list, not a call stack (no frame-pointer chain or unwind information).
- **Sidecar metrics**: `--metrics probe.json` attaches scalar values written by a probe or test script (JSON only; nested dicts become dotted keys, small lists become `key[0]`, large lists are skipped, capped at 80 leaves per file). `compare` pairs them with `--before-metrics` / `--after-metrics` and shows numeric deltas next to the log metrics.
- Global unhandled exceptions also record the `Module: <base> <path>` line that REFramework prints next to the crash dump.
- Finds every `Call stack:` dump and groups it by kind, faulting RIP and method:
  - `invoke (translator)` — the dump is followed by `Exception thrown in REMethodDefinition::invoke`.
  - `global crash` — the dump belongs to a `Exception occurred:` / `Attempting to write dump` path.
  - `other` — anything else (for example a truncated log).
- Uses the first `[TDB: ...]` annotation in the stack as the method name. When a stack has no TDB annotation (common in global crash stacks), it falls back to the top frame symbol instead of showing `unknown`.
- Counts invoke error lines, suppressed duplicate lines (`VMContext: Access violation at RIP ... (repeat; ...)`), and managed exceptions (`Internal game exception ...` + `Exception name:`).
- Tracks in-game test results: `[rftest] <suite>: PASS/FAIL/SKIP/DONE` lines from the Lua suites (`[rftest] api: ...`) and the test plugin (`[Plugin] [rftest] csharp: ...`, `plugin_api`, `plugin_regression`):
  - The final state of each test is the **last** outcome logged for that test name. A `FAIL ... -- pending: ...` line is tracked as `PENDING`; when a later `PASS` for the same test arrives it becomes `PASS` and is counted as **pending resolved** instead of a failure.
  - Final suite counts are compared against the last `DONE pass=N fail=M skip=K` line (pending entries count inside `fail=` there). A mismatch is reported as a signal, so a truncated log cannot quietly look green.
  - Failures, unresolved pending tests and skipped tests are listed with their details; paths are sanitised like everything else.
  - A log with only test results (no `Call stack` dumps) is no longer treated as "zero signal"; when fault dumps and test results appear together, the report notes that a passing test may have triggered the fault on purpose.
- Shows which scripts were loaded, with timestamps.
- Warns about common log traps: info-level lines cut off early, missing `VMContext: Caught exception` lines, missing dump/suppression pairs, missing RIP lines, and `DONE`/test-state mismatches.
- Sanitises user names in paths (`C:\Users\<name>` → `C:\Users\<USER>`) by default.
- Renders Markdown, a single-file HTML report (no external assets) or JSON.
- Prints a plain-text evidence card with `--summary`: no headings, bullets, bold markers or backticks, intended for pasting into issue comments or PR descriptions (a backtick inside a .NET generic name such as ``Dictionary`2`` is printed as an apostrophe so it cannot start a code span).
- `compare` mode diffs two logs (before/after a patch): line counts, dumps, invoke errors, suppressed lines, per-fault-group changes, and test-suite results (test counts plus per-test changes: fixed, pending resolved, now skipped, new failure, regressed, still failing, added, removed), with an optional plain-text summary. A `FAIL`/`PENDING` test that becomes `SKIP` is reported as "Now skipped" together with the skip reason.
- **Multi-run evidence matrix**: `matrix` takes several logs or run folders and prints one table: run label, game / TDB version, REFramework core build, dump count and top fault, test totals with per-suite breakdown (`29/0/0/0`), failing or pending tests, crash-dump fault summary and log cross-check, and signals. A folder uses `re2_framework_log.txt` inside it; a sibling `reframework_crash.dmp` is attached automatically. `--label` names each row; Markdown, HTML, JSON and plain-text `--summary` outputs are available. Issue-bundle companions next to a log are discovered automatically (`--no-bundle` disables this): `re2_framework_log.prev.txt` is analysed as the previous run and summarized as a delta (tests pass/fail/skip/pending, new failures and fixed tests, dumps, actionable error groups, global exceptions, REF commit change); `re2_fw_config.txt` is summarized (settings count, how many are true, enabled flags); `reframework_revision.txt` contributes its first non-empty line; `probe.json` and `*metrics*.json` sidecars are flattened onto the row (keys prefixed with the file name when there are several) with the same path sanitisation as elsewhere.
- **Optional `minidump-stackwalk` integration**: `analyze log --dump reframework_crash.dmp --stackwalk [PATH]` runs rust-minidump's `minidump-stackwalk --json --pretty --no-interactive` (from PATH or an explicit path) and adds its crashing-thread frames (module, module offset, function, file/line if symbolized, trust level, crash type/address, loaded-symbol counts) to the Crash dump section, `--summary` and JSON. `--symbols-url URL` (repeatable) is forwarded for symbolication through a symbol server; without it stackwalk only unwinds with local/default info. The core stays standard-library only: nothing is invoked unless `--stackwalk` is passed, and a missing binary is reported as a clear error.
- **Local web UI (`ui`)**: `re-log-triage ui` starts a local-only page on `http://127.0.0.1:8765/` (standard library only; `--port PORT`, `--no-open`). Drop one REFramework log into the first slot and press Analyze to get the plain-text evidence card (summary, top fault groups, signals, digest, crash dump/dump scan if present in the log), or drop an older log into the second slot to get the comparison evidence card instead. An optional third slot accepts a `reframework_crash.dmp` (sent base64-encoded, up to 16 MiB): it is attached to the first log (in compare mode: the newer log) and parsed in-process for exception kind/parameters, registers, faulting module, log cross-check, stack scan candidates and optional stackwalk-free dump evidence. A "Sanitize user paths" toggle (on by default) controls masking before sharing, and "Copy evidence card" copies the plain-text result. Files are read in the browser and posted to the local Python process only; nothing is written to disk, uploaded, or fetched from the network, and the page has no external assets.
- **CI gate (`check`)**: `re-log-triage check log [--before old.log] [--dump dump] [--checks ...] [--json out.json]` prints a plain-text PASS/FAIL line per condition and exits `0` when every condition passes, `1` when any fails, `2` for usage errors. Single-log default checks: `test-failed` (any FAIL test), `test-pending` (unresolved pending tests), `suite-mismatch` (last `DONE` snapshot disagrees with parsed results) and `dump-mismatch` (attached crash dump does not match the log). Optional single checks: `plugin-fault` (crash inside an REFramework plugin) and `any-dump` (any `Call stack:` dump in the log). With `--before` the defaults become `regression` (tests whose change is `regressed` or `new_failure`) and `dump-mismatch`; extra compare checks are `new-fault-groups` plus the single checks evaluated on the checked log; a comma-separated `--checks` list replaces the defaults. `--events`/`--events-xml`/`--metrics` are accepted for the checked log.
- **Windows event log evidence**: `analyze` and `matrix` accept `--events` (query the local Windows Application log for Event 1026 `.NET Runtime` and Event 1000 `Application Error` through the built-in `wevtutil`, Windows only) or `--events-xml PATH` (apply a `wevtutil qe ... /f:xml` export offline on any platform; repeatable). Crash-like events are matched to the end of the log by application name and time (from 30 seconds before the last log line up to `--event-window` minutes after it, default 5). Event 1026 contributes the managed exception stack (for example `get_ref_count` ← `Internal_Finalize` ← `Finalize` ← `GC.RunFinalizers`); Event 1000 contributes faulting module, version, exception code and offset (for example `coreclr.dll + 0x3596cf`). This is how a silent CoreCLR crash without `reframework_crash.dmp` is explained. Matching events also replace the generic abrupt-termination hint and add a concise evidence line.
- A run whose log ends with unresolved pending tests and no clean shutdown line is flagged as an abrupt termination (for example a silent CoreCLR failfast) with a hint to check the Windows Application event log.

## Install

**Download one executable and run it — no Python, no installer.**

1. Download `re-log-triage-windows-x64.exe` from the [latest release](https://github.com/wdre9/re-log-triage/releases/latest) (also `SHA256SUMS.txt`; Linux builds `re-log-triage-linux-x64` are attached by the release workflow).
2. Double-click it. A local-only page opens in your browser (`127.0.0.1`, random port, session token) and scans Steam libraries for the newest REFramework log/dump — click **一键诊断**.
3. Browser downloads may carry the Mark of the Web, so SmartScreen can ask for “More info → Run anyway”. To avoid that prompt, download with PowerShell (no MOTW flag):

```powershell
$r = "https://github.com/wdre9/re-log-triage/releases/latest/download"
iwr "$r/re-log-triage-windows-x64.exe" -OutFile re-log-triage.exe
iwr "$r/SHA256SUMS.txt" -OutFile SHA256SUMS.txt
Get-FileHash re-log-triage.exe -Algorithm SHA256   # compare with SHA256SUMS.txt
.\re-log-triage.exe
```

The exe is not Authenticode-signed (no certificate); verify the SHA-256 above. It is built with the static CRT, so no VC++ redistributable is needed. The binary is tiny (~3.5 MB) and offline: no network calls unless you pass `--symbols-url` explicitly.

## Usage (Rust binary)

```powershell
# One-click: local UI with auto-discovery (same as double-click)
.\re-log-triage.exe
.\re-log-triage.exe ui --scan-dir E:\Dev\rftest-bench     # extra folders to scan (two levels deep)
.\re-log-triage.exe diagnose --auto --scan-dir E:\Dev\rftest-bench

# Diagnose a log (text card + JSON + HTML), optionally with a dump / older log
.\re-log-triage.exe diagnose re2_framework_log.txt --dump reframework_crash.dmp --html card.html
.\re-log-triage.exe diagnose new.log --before old.log --json report.json

# Backup-first, undoable actions on a discovered game folder (nothing is deleted)
.\re-log-triage.exe action list --game-dir "D:\SteamLibrary\steamapps\common\RESIDENT EVIL 4  BIOHAZARD RE4" --json
.\re-log-triage.exe action disable-plugin --game-dir <game_dir> --plugin my_mod.dll
.\re-log-triage.exe action config-set --game-dir <game_dir> --key VerboseLogging --value true
.\re-log-triage.exe action undo --game-dir <game_dir>        # newest active action, or --id ID

# Reports: analyze/compare default to Markdown on stdout; write files explicitly
.\re-log-triage.exe analyze re2_framework_log.txt --md report.md --html report.html --json report.json
.\re-log-triage.exe analyze re2_framework_log.txt --summary          # plain-text evidence card
.\re-log-triage.exe analyze re2_framework_log.txt --dump reframework_crash.dmp --metrics probe.json --summary
.\re-log-triage.exe analyze --dump reframework_crash.dmp --summary
.\re-log-triage.exe compare before.log after.log --md diff.md --html diff.html --summary

# Optional: real unwind frames from minidump-stackwalk (cargo install minidump-stackwalk)
.\re-log-triage.exe analyze log.txt --dump reframework_crash.dmp --stackwalk --summary
.\re-log-triage.exe analyze log.txt --dump reframework_crash.dmp --stackwalk C:\Tools\minidump-stackwalk.exe `
    --symbols-url https://msdl.microsoft.com/download/symbols/ --summary   # opt-in network

# Windows Application events (live wevtutil or saved XML export)
.\re-log-triage.exe analyze log.txt --events --summary
.\re-log-triage.exe analyze log.txt --events-xml events.xml --event-window 5 --summary

# CI gate (exit 0 pass / 1 check failed / 2 usage error)
.\re-log-triage.exe check run-after.log --checks test-failed,test-pending,suite-mismatch,dump-mismatch --json check.json
.\re-log-triage.exe check run-after.log --before run-before.log --checks regression,new-fault-groups,dump-mismatch

# Multi-run evidence matrix (summary / JSON / Markdown match Python; HTML is a simplified self-contained table)
.\re-log-triage.exe matrix run-master run-pr --md matrix.md --html matrix.html --json matrix.json
.\re-log-triage.exe matrix issue-upload-folder --summary   # picks up prev log, config, revision, probe JSON
```

The Python implementation has the same CLI (`python -m re_log_triage ...`) and the same reports; `examples/sample_report.md` / `.html` show output generated from `tests/fixtures/sample.log`.

### What the numbers mean

| Number | Definition |
|---|---|
| Total lines | Physical lines in the file, including blank lines. |
| Non-empty lines | Lines that contain at least one non-whitespace character. Kept separate from total lines on purpose — both are useful, and they are easy to confuse. |
| Call stack dumps | Number of `Call stack:` lines. |
| Invoke dump blocks | Dumps whose block ends at `Exception thrown in REMethodDefinition::invoke for ...`. |
| Global crash blocks | Dumps ending at `Attempting to write dump` or preceded by `Exception occurred:`. |
| Invoke errors | Number of `Exception thrown in REMethodDefinition::invoke for ...` lines (can exceed invoke dump blocks when duplicate dumps are suppressed). |
| Suppressed repeat lines | Number of `VMContext: Access violation at RIP ... (repeat; suppressing ...)` lines. |
| Method (TDB or top frame) | First `[TDB: ...]` annotation in the stack block; if the block has none, the top frame symbol. |
| Block size (avg/min/max lines) | Physical lines from the `Call stack:` line up to, but not including, the terminating `Exception thrown in REMethodDefinition::invoke` line or `Attempting to write dump` line. Interleaved info/scan lines and blank lines are included. For other blocks, counting stops at the next `Call stack:` line or end of file. |
| Managed exceptions | `Internal game exception thrown in REMethodDefinition::invoke` count, grouped by the following `Exception name:` line. |
| Test suites | Suites that printed at least one `[rftest] <suite>: PASS/FAIL/SKIP/DONE` line. The suite name is whatever precedes the colon (`api`, `regression`, `csharp`, `plugin_api`, `plugin_regression`, ...). |
| Passed / Failed / Skipped | Counts of the final state of each test name in the suite. A `FAIL` whose detail starts with `pending:` is counted as Pending, not Failed. |
| Pending unresolved | Tests whose last outcome is still `FAIL ... -- pending: ...` (for example the game exited before the suite could finish them). |
| Pending resolved | Tests first logged as `FAIL ... -- pending: ...` and later overwritten by a `PASS`. |
| Last DONE / Matches DONE | The last `DONE pass=N fail=M skip=K (results written)` values for the suite and whether the parsed final states agree (`passed == N`, `failed + pending == M`, `skipped == K`). |
| Environment | Values taken verbatim from the REFramework startup header lines. Missing values stay empty (`unknown` in prose). |
| Plugin status | `loaded` from `[PluginLoader] Loaded <path>`, `skipped` from `[PluginLoader] Skipping <path>: <reason>`, `present` when a plugin is only referenced by a version line or `Initializing`. Required version comes from `<name> requires version <x>`. |
| Actionable / known-noise event groups | Error/warning lines grouped by first bracket tag (skipping the outer `[Plugin]` tag) and normalised message pattern. `is_noise` is true only for signatures matching an explicit known-benign rule (currently the seven RE4 `IntegrityCheckBypass` "Could not find ..." fallback messages). |
| Crash dump exception / faulting module | `MINIDUMP_EXCEPTION_STREAM` values (`ExceptionCode`, `ExceptionAddress`, `ThreadId`, `NumberParameters`, `ExceptionInformation[0..n)`). `exception_kind` decodes common codes; for `0xc0000005`, parameter 0 selects read/write/execute (0/1/8), parameter 1 is the data address (`exception_access_address`), and an address below `0x10000` adds "null pointer". The faulting module is the module whose `[BaseOfImage, BaseOfImage + SizeOfImage)` range contains the address; offset is `address - base`. |
| Crashing-thread registers | x64 `CONTEXT` referenced by the `ThreadList` entry whose `ThreadId` equals the exception thread id (requires the AMD64 context flag). Registers are stored as `0x`-prefixed hex strings; `registers["rip"]` is compared with `ExceptionAddress` and `context_note` explains a difference (for example `ntdll.dll + 0xa1864` while the thread is inside the exception dispatcher). |
| Module base cross-check | When the log's `Module:` line names the same file as the dump faulting module and both bases are known, `module_base_check` is `match` (added to the note) or `mismatch` (the correlation becomes `mismatch` with a warning, since the same RIP in a module loaded at a different base means different launches). |
| Stack scan candidates | Crashing thread `Stack` memory from the `ThreadList` entry, scanned in 8-byte steps from RSP (or the stack start when RSP is outside the recorded stack) for at most `0x2000` bytes. A value is kept when it lies inside a module's `[BaseOfImage, BaseOfImage + SizeOfImage)`, its in-module offset is non-zero and not page-aligned, and the value was not seen before; at most 48 candidates are kept. `stack_offset` is relative to RSP or the scan start. |
| Check conditions | `test-failed`: parsed FAIL tests > 0 (PENDING is separate, as in the summary). `test-pending`: unresolved PENDING tests > 0. `suite-mismatch`: any suite with `counts_match_done is False`. `dump-mismatch`: attached dump has `log_match == "mismatch"` (no dump, `match`, `no-log-exception` and `no-dump-exception` pass, with the state shown). `plugin-fault`: dump faulting category is `plugin`. `any-dump`: `call_stack_total > 0`. Compare only: `regression`: any test change classified `regressed` or `new_failure`; `new-fault-groups`: `new_groups` non-empty. Defaults: single `test-failed,test-pending,suite-mismatch,dump-mismatch`; compare `regression,dump-mismatch`. Exit codes: 0 pass, 1 fail, 2 usage. |
| Bundle companions (matrix) | Files next to the log: `re2_framework_log.prev.txt` (never the log itself), `re2_fw_config.txt`, `reframework_revision.txt` (never the log itself), `probe.json` and any `*.json` whose name contains `metrics`. Config lines are `Key=Value`; blank, `#`/`;` comment and key-less lines are ignored, values equal to `true` (case-insensitive) are counted, and `*_Enabled` keys set to true are listed without the suffix. Previous-log deltas compare test totals, test cases (new failures = now FAIL/PENDING but previously PASS/SKIP/absent; fixed = now PASS but previously FAIL/PENDING), dump count, actionable error groups, global exceptions and the REF commit. |
| Module categories | `game_exe` (largest non-Windows `.exe`), `reframework` (`dinput8.dll` or `REFramework*.dll` outside `plugins`), `plugin` (under `reframework\plugins\`), `game_dir` (inside the game exe's folder, including subfolders), `system` (under `%SystemRoot%`), `other` (anywhere else, e.g. Steam overlay or vendor DLLs), `unmapped`. |
| Log cross-check | Compares the dump exception code/address with the last `Exception occurred:` block in the log: `match`, `mismatch`, `no-log-exception` or `no-dump-exception`. |
| Sidecar metrics | Scalar leaves flattened from a JSON file (80 leaves max, depth 5, lists longer than 8 items skipped). `compare` builds deltas only for numeric values present on either side; booleans and strings are shown in single-log reports but not turned into deltas. |
| Matrix tests column | `passed/failed/skipped/pending` totals across all suites of that run, followed by the suite name (single suite) or the number of suites; the `## Details` section lists each suite's own `pass/fail/skip/pending`. |
| Now skipped | In `compare`, a test whose status changes from `FAIL` or `PENDING` to `SKIP`; the skip detail is shown next to it. |
| Windows events | Events parsed from `wevtutil qe Application /f:xml` output (`--events-xml`) or queried live (`--events`). `is_crash_event` requires Event 1026 (.NET Runtime) with at least one stack frame or Event 1000 (Application Error) with a faulting module. Matching: application name starts with `Game name` and event time lies in `[last log line - 30s, last log line + --event-window minutes]`. |
| Stackwalk | Optional crashing-thread frames parsed from `minidump-stackwalk --json` output (`crash_info`, `crashing_thread.frames`, `threads[i].thread_id`, `modules[].loaded_symbols`). Missing fields stay empty; at most 48 frames are kept. Trust values follow rust-minidump (`context`, `cfi`, `frame_pointer`, `scan`). |

## Validation and regression

### Unit tests and real-pattern fixtures

```bash
python -m unittest discover -s tests -v
```

The test suite runs in CI on Ubuntu and Windows with Python 3.10 and 3.13. Fixtures in `tests/fixtures/` cover the patterns seen in actual REFramework logs:

- `sample.log` — mixed invoke dumps, a global crash with a TDB annotation, suppression and managed exceptions.
- `scan_interleaved.log` — info lines from module scanning interleaved between `Call stack:` and the stack frames, plus multiple TDB annotations in one stack.
- `global_no_tdb.log` — global crash stack without any `[TDB: ...]`; method falls back to the top frame.
- `suppressed.log` — one dump, two suppressed duplicate lines and three invoke errors, plus two managed exception types.
- `cjk_no_dumps.log` — info-only script log with zero call stack dumps.
- `rftest_run.log` — `[rftest]` suites with `[Plugin]` and plain prefixes, a skipped test, a `pending:` entry that is later overwritten by `PASS`, an unresolved pending entry, several `DONE` snapshots, and a user path inside a test detail.
- `rftest_before.log` / `rftest_after.log` — before/after pair covering fixed, still-failing (`PENDING` → `FAIL`), added and removed tests.
- `env_and_signals.log` — startup header, plugins loaded/skipped with a required version, event digest (including known-noise lines) and a global crash block with `Module:`; its RIP matches `sample_crash.dmp`.
- `sample_crash.dmp` — tiny synthetic `MiniDumpNormal` with six modules (game exe, `dinput8.dll`, a plugin, a game-folder DLL, a third-party overlay DLL and `ntdll.dll`); the exception sits in the plugin at `+0x1234`.
- `sample_metrics.json` / `sample_metrics_after.json` — sidecar JSON with nested objects, a small list, a skipped long list and a user path to sanitise.
- `windows_events_1923.xml` — the two real Application events from the `1923-1page-master` RE4 run: `.NET Runtime` 1026 with the four-frame managed stack (`get_ref_count` ← `Internal_Finalize` ← `Finalize` ← `GC.RunFinalizers`) and `Application Error` 1000 (`coreclr.dll 10.0.1226.42308 + 0x3596cf`, `c0000005`).
- `sample_stackwalk.json` — a `minidump-stackwalk --json` document matching `sample_crash.dmp` (three frames in `my_mod.dll` / `dinput8.dll` / `coreclr.dll`, one frame with a user path and a symbol-less module).

### Full-log evidence check

The full third-party logs used for the numbers below are issue attachments and are not committed here. If you have local copies, run:

```bash
python scripts/verify_evidence_logs.py \
  --reporter re2_framework_log.txt \
  --before before_invoke_av_log.txt \
  --after after_invoke_av_log.txt \
  --cjk cjk_test_log.txt \
  --smoke1902 re4_smoke_1902_log.txt
```

It checks the exact facts quoted in this README and skips any log not supplied:

- Reporter log (Dragons Dogma 2): 61217 total lines, 46765 non-empty, 282 Call stack dumps (281 invoke/translator + 1 global crash), top groups 151/75/28/27, 1280 managed exceptions (787 KeyNotFoundException + 493 InvalidOperationException), average invoke block 153.9 lines and median 150.
- RE4 invoke AV before: 5876 lines, 21 invoke dumps, 21 invoke errors, 21 caught exceptions.
- RE4 invoke AV after: 2452 lines, 1 invoke dump, 20 suppressed repeat lines, 21 invoke errors, 21 caught exceptions.
- RE4 CJK glyph test: 2105 lines, 0 Call stack dumps, 0 invoke errors.
- RE4 smoke log for issue 1902: 5966 lines, 21 invoke dumps, 21 invoke errors.

### In-game `rftest` runs checked locally

Eleven RE4 `Run-RFTests.ps1` logs from 2026-12-18 were used to validate v0.3.0 (full `api`/`regression`/`plugin`/`csharp` runs and `csharp`-only runs for REFramework PRs #1920–#1924). For every run with a runner `summary.json`, the parsed suite states matched it exactly; every suite's final states also matched its last `DONE` line. Examples:

- Full run (`1920-full`): 5 suites, 243 passed, 0 failed, 1 skipped (`regression`: no `System.String[,]` instance in RE4), 21 earlier `pending:` entries resolved to `PASS`. The single `Call stack` dump in the log belongs to a regression test that passes right after it.
- `csharp`-only before/after (`1923-baseline` → `1923-pr`): 27 passed + 2 pending → 28 passed + 1 failed; `compare` reports `Callback(UpdateBehavior, Pre) fires` as `Pending resolved (PENDING -> PASS)` and `finalizing a released ManagedObject ...` as `Still failing (PENDING -> FAIL)`.
- Repeated-fault probe (`probe-baseline` → `probe-pr1921`): 21 dumps → 1 dump + 20 suppressed repeat lines, with the same `api` suite state (81 passed, 1 pending) in both.

These logs are local test artifacts and are not committed; only the small synthetic fixtures above live in the repository.

### Environment, digest and crash dump checks (v0.4.0)

- Dragons Dogma 2 reporter log (61,217 lines): header fingerprint `commit d4611aef…`, `tag v1.5.9.1`, `branch master`, built `21.10.2026 04:30`, `game dd2`, `TDB 83`, Windows `10.0.22631`, 8 plugins loaded; the error digest adds 113 actionable groups (197 lines) on top of the 282 dumps and 1,280 managed exceptions, led by `[JSON] Failed to load file EnemyResistanceOverhaul\chN.json` (28) and `[Requisitions][Saves] snapshot stored ...` (24).
- RE4 master log (2,200 lines): `commit c79beac7…`, `game re4`, `TDB 71`; plugins `audit_f2b_plugin.dll` (loaded, requires 1.17.0), `FirstNatives.dll` (loaded, requires 1.4.0), `audit_bad_plugin.dll` (skipped, `Access is denied.`); digest 6 actionable groups / 11 lines and 5 known-noise groups / 7 lines.
- Real `reframework_crash.dmp` (2,120,003 bytes, 174 modules): `0xc0000005` at `0x7ffeec3d5764` (thread 24756) in `dinput8.dll + 0x4b5764` (REFramework core); 26 non-system modules including plugin `FirstNatives.dll`; parsed and rendered offline, alone and alongside a log.
- Repeated-fault probe (`probe-baseline` → `probe-pr1921`) with their `probe.json` files: sidecar deltas `errors 21 → 21`, `loop_ms 11 → 0`, `probe_ms 8 → 8` next to the 21 → 1 dump change.

### RE4 multi-run matrix checks (v0.5.0)

A five-run RE4 experiment for REFramework PR #1923 (weak `ManagedObject` finalizer) was summarized with `matrix`:

- master `csharp-api` with the PR test: 27 passed, 2 pending, no clean shutdown line → flagged as abrupt termination;
- PR `csharp-api` with the PR test: 28 passed, 1 failed (`VirtualQuery` precondition on RE4);
- PR `csharp-api` with a header-page `VirtualProtect` probe: 29 passed, 0 failed, 0 skipped;
- master `csharp-api` with the same probe: 27 passed, 2 pending, no dump and no shutdown line → flagged as abrupt termination; the Windows `.NET Runtime` event shows `get_ref_count(ManagedObject*) ← Internal_Finalize ← Finalize ← GC.RunFinalizers` (`0xc0000005`).

One additional faithful-order probe run crashed a game thread inside the protected page range (`re4.exe + 0x3acc678`), which is why the README recommends treating page-protection probes as evidence for a single run, not as a stable CI test. The run folders are local artifacts and are not committed.

### Windows event matching checks (v0.6.0)

- `analyze 1923-1page-master/re2_framework_log.txt --events-xml windows_events_1923.xml --summary` matches both real events, prints the four managed stack frames and `coreclr.dll + 0x3596cf`, and replaces the generic abrupt-termination hint with a pointer to the attached evidence.
- `analyze 1923-pr/... --events-xml windows_events_1923.xml` matches nothing: the same-day run ended at 16:51 local, about three hours before the 19:42 crash events.
- `matrix` over the four PR #1923 RE4 runs with `--events-xml windows_events_1923.xml` fills the Windows events column only for the `1923-1page-master` row; a later run 4 minutes after the crash (not in that matrix) is correctly rejected by the 30-second before-end grace.
- A live `wevtutil` query on the Windows host returned 626 recent Event 1026/1000 records, 55 of them crash-like, and parsed them with the standard library only.

## Privacy

- Everything runs locally; no network calls, no telemetry, no symbol downloads.
- User names in Windows/POSIX home paths and in stack/script paths are replaced with `<USER>` by default.
- The source path itself is sanitised in reports; the SHA-256 is included so two people can confirm they analysed the same file.
- Logs can still contain game paths, script names, Steam library paths and mod names. Read a report before posting it publicly.

### Issue bundle checks (v0.7.0)

- `matrix E:\Dev\rftest-bench\re4-original runs\probe-baseline runs\probe-pr1921 runs\1923-1page-master`: the `re4-original` row attaches `re2_framework_log.prev.txt` ("dumps 0 -> 0; actionable groups 5 -> 6; global exceptions 0 -> 0") and `re2_fw_config.txt` ("100 setting(s), 21 set to true; enabled flags: LooseFileLoader, LooseTextureLoader"); the two probe runs attach the 10-key `probe.json` sidecar; the 1923 run is unchanged (its `summary.json` / `csharp.json` are not treated as sidecars). Markdown/HTML/JSON/summary all render the extras; the plain-text summary contains no Markdown markers.

### Check gate on real runs (v0.7.1)

- RE4 rftest run folders: `1923-1page-pr`, `1922-pr`, `1920-full` and `1921-full` exit 0 with the four default checks; `1923-baseline` and `1923-1page-master` exit 1 on `test-pending` (2 unresolved pending tests); `1923-pr` and `1922-baseline` exit 1 on `test-failed`. `check 1923-1page-pr --before 1923-1page-master` exits 0 with `regression: 0 regressed or new failing tests (fixed/resolved: 2)`.
- `check re4-original\re2_framework_log.txt --dump re4-original\reframework_crash.dmp --checks test-failed,test-pending,suite-mismatch,dump-mismatch,plugin-fault` exits 0 (no test suites; dump cross-check `no-log-exception`; fault is in `dinput8.dll` core, not a plugin).

### Local UI checks (v0.8.0)

- `tests/test_webui.py` starts a real `LocalServer` on an ephemeral `127.0.0.1` port and checks: index page (self-contained, no external URLs, balanced HTML, dump slot present), `/healthz`, `/api/analyze` (default sanitisation masks a planted `C:\Users\alice\...` path, `sanitize:false` keeps it, traversal filename reduced to a basename, summary has no Markdown markers), `/api/analyze` with `sample_crash.dmp` attached (Crash dump section, `my_mod.dll + 0x1234`, log cross-check match), `/api/compare` on the `rftest_before.log` → `rftest_after.log` fixtures (names and `Test A` / `Fixed` shown) and with a dump on the newer log (plugin-fault signal shown), invalid base64 / non-minidump / non-object dump → JSON 400, invalid JSON/typed payloads → JSON 400, unknown routes → 404, and the character limit raising `ValueError`. Real smoke over a live loopback server (`work/auto/webui_real_check.py`): 2.1 MB `re4-original\reframework_crash.dmp` uploaded base64 with the matching log produced a 4,713-char summary with `dinput8.dll + 0x4b5764`, `access violation (read, null pointer)`, `Stack scan: 48 candidate(s)` and no Markdown markers.

## Limitations (v0.8.1)

- `--stackwalk` is optional and external: `minidump-stackwalk` is not bundled and the integration is validated against the documented stable JSON schema with a fixture plus a mocked runner (the binary was not installed on the test machine). Symbolication only works when symbol files or a symbol server are reachable; the built-in reader remains the zero-dependency path.

- `matrix` auto-attaches only a sibling file named exactly `reframework_crash.dmp`; other dump names need `analyze --dump`. Bundle discovery is name-based and only looks at the folder containing the log: anything named `*metrics*.json` in that folder is attached as a sidecar, and companion files are not validated beyond being readable (a broken JSON sidecar becomes a signal on the row). Previous-log deltas are one-line summaries, not a full `compare` report; use `compare` on the two logs for per-test and sidecar details. Config summarisation counts `Key=Value` lines only and does not interpret setting semantics.
- Windows event matching is name + time based: an unrelated crash of the same game exe within the window (or a crash of a process whose name does not start with `Game name`) can be missed or wrongly attached. The window is 30 seconds before to `--event-window` minutes after the last log line; widen it explicitly with `--event-window` when needed. `--events` needs Windows and `wevtutil`; `--events-xml` works everywhere. Only Event 1026 (.NET Runtime) and 1000 (Application Error) are queried; Event 1000 data fields follow the standard 15-field Application Error layout.
- The abrupt-termination signal fires only when tests are still pending/unresolved, there is no clean shutdown line, and no REFramework `Exception occurred:` block exists; a crash with a REF dump or no tests keeps its normal signals.

- `check` is a thin policy layer over the parsed evidence: defaults for compare mode only fail on regressions and dump mismatches (pre-existing failing/pending tests do not fail it unless you add `test-failed`/`test-pending` via `--checks`), `dump-mismatch` passes when there is no attached dump or no log-side exception block to compare, and the gate never runs the game or tests itself. JSON output contains the label, mode, overall `passed`, `failed_count` and each condition's name/passed/detail.
- The web UI is a local convenience layer: it binds to `127.0.0.1` with no authentication and must not be exposed to a network; it accepts text logs plus one optional `reframework_crash.dmp` (no bundle/matrix/`check`/`--stackwalk` options, no multiple dumps), shows plain-text evidence cards only (use the CLI for Markdown/HTML/JSON outputs) and keeps everything in memory (no history between page reloads). Request bodies are capped at 64 MiB, each log at 10,485,760 characters and the dump at 16 MiB; the dump is attached to the first log (compare mode: the newer log). JSON endpoints are `/api/analyze`, `/api/compare` and `GET /healthz`; `dump` is an optional `{filename, data_base64}` object.
- Text heuristics, not a debugger: it does not load PDBs, symbolise addresses, walk crash dump stacks or inspect a running game.
- Crash dump support reads the header, `SystemInfo`, `Exception`, `ThreadList`, `ModuleList` streams of a `MiniDumpNormal` dump (`reframework_crash.dmp`). It reads only the crashing thread's saved x64 `CONTEXT` and its recorded stack memory (no other threads' memory); the faulting location is module + offset, not a source line. Stack scan candidates are heuristics: data pointers on the stack also point into module ranges, there is no unwind information, and only the first 8 KiB above RSP are scanned (48 candidates max; on a real RE4 dump 87 values passed the filter in 8 KiB and the first 48 are reported). Registers may describe the exception dispatcher instead of the faulting instruction when the saved context RIP differs from the exception address (the report says so explicitly); 32-bit/ARM dumps and non-`MiniDumpNormal` dumps are untested. On a real RE4 `reframework_crash.dmp` the context RIP was `ntdll.dll + 0xa1864` while the exception address was `dinput8.dll + 0x4b5764`.
- Event digest grouping is heuristic: component = first bracket tag (the second tag when the first is `[Plugin]`), signature replaces `0x...` with `0xADDR` and digit runs with `N` (single digits inside names such as `RE4` are kept). Known-noise rules are deliberately few and explicit; a plugin's warning-level line can be benign (for example `[Requisitions][Saves] snapshot stored ...`) and is still listed as actionable.
- Sidecar metrics only flatten scalar values from JSON (not CSV/TOML, not time-series arrays); at most 80 leaves per file, depth 5, lists longer than 8 items skipped. `compare` builds numeric deltas by key name, so before/after sidecars should use the same key names.
- Only understands log lines printed by REFramework (`[REFramework] [level] ...`). Other loggers and future format changes may need parser updates.
- `Call stack:` must still be the anchor for a dump; the tool does not reconstruct call stacks from other sources.
- The top-frame fallback is a label for grouping only; in a global crash the top frame can be inside a hook library rather than the game module.
- `[rftest]` parsing relies on the current test-suite line format (`<suite>: PASS|FAIL|SKIP <name> -- <detail>` and `<suite>: DONE pass=N fail=M skip=K (results written)`). A test that never prints an outcome line cannot be counted; a failure is only classified as pending when its detail starts with `pending:`. Pending entries overwrite nothing on disk — the final state is always the last outcome line in the same log.
- The tool reports what is in the log. It does not decide whether a mod is "bad", whether a crash is caused by REFramework or the game, or whether a failing test is a real regression versus an environment-specific precondition (RE4's allocator can keep a released 16 MiB array committed, for example).
- Not affiliated with praydog or REFramework.

## Development

Rust build and tests (single crate, static CRT, `Cargo.lock` committed; CI uses `--locked`):

```bash
cargo test --locked --manifest-path rust/Cargo.toml
cargo build --release --locked --manifest-path rust/Cargo.toml
rust/target/release/re-log-triage --help
```

Verification harness (`scripts/eval/`, see [`scripts/eval/README.md`](scripts/eval/README.md)):

```bash
# Fixture layer (CI-safe, no local files needed): Python<->Rust parity incl. Markdown/HTML,
# golden snapshot check (works without Python), diagnosis eval + stratified accuracy report
python scripts/eval/rust_parity.py --fixtures-only --rust rust/target/release/re-log-triage
python scripts/eval/rust_parity.py --fixtures-only --check-golden --rust rust/target/release/re-log-triage
python scripts/eval/rust_diagnose_eval.py --fixtures-only --rust rust/target/release/re-log-triage

# Real-log layer (local, before a release; skipped automatically when the bench folder is missing)
python scripts/eval/rust_parity.py --bench-dir E:\Dev\rftest-bench --events-xml events_1923.xml
python scripts/eval/rust_diagnose_eval.py --bench-dir E:\Dev\rftest-bench --events-xml events_1923.xml
python scripts/eval/rust_matrix_eval.py --bench-dir E:\Dev\rftest-bench --events-xml events_1923.xml
python scripts/eval/rust_ui_eval.py --bench-dir E:\Dev\rftest-bench
# Maintainers only: refresh golden snapshots from the Python oracle (fixture layer)
python scripts/eval/rust_parity.py --fixtures-only --update-golden
```

Release automation: `.github/workflows/release.yml` runs on `v*` tags (and `workflow_dispatch` with a tag input for `-rc` dry runs): builds/tests Windows + Linux with `--locked`, smoke-tests the binaries, creates the GitHub Release and uploads `re-log-triage-windows-x64.exe`, `re-log-triage-linux-x64` and `SHA256SUMS.txt`.

### Python reference (appendix, development only)

End users do **not** need Python. The Python package (`re-log-triage` 0.8.1) stays in `src/` and `tests/` as the reference oracle until the Rust rewrite is fully independent (golden snapshots already allow retiring it later):

```bash
pip install .                                   # optional, development only
python -m unittest discover -s tests -v         # 117 reference tests
$env:PYTHONPATH = "src"; python -m re_log_triage analyze path\to\re2_framework_log.txt
python scripts/verify_evidence_logs.py --help
```

Project layout:

```text
src/re_log_triage/
  parser.py          log parsing, environment/plugins, event digest, fault classification
  minidump.py        offline MiniDumpNormal parser and log<->dump correlation
  sidecar.py         JSON sidecar flattening for probe/test metrics
  win_events.py      Windows Application event log (1026 / 1000) parse + matching
  stackwalk.py       optional minidump-stackwalk runner + JSON parser
  check.py           CI pass/fail conditions, exit codes and plain-text report
  webui.py           local-only drag-and-drop web UI (stdlib HTTP server)
  matrix.py          multi-run evidence matrix (table + renderers)
  compare.py         before/after metrics, group diffs, test and sidecar diffs
  render_markdown.py Markdown reports and plain-text summaries
  render_html.py     self-contained HTML reports
  sanitize.py        path sanitisation
  cli.py             command line interface
tests/
  fixtures/*.log / *.dmp / *.json
  test_triage.py
  test_real_patterns.py
  test_rftest.py
  test_enrich.py
  test_matrix.py
  test_win_events.py
  test_stackwalk.py
  test_dump_detail.py
  test_bundle.py
  test_check.py
  test_webui.py
scripts/
  verify_evidence_logs.py
examples/
  sample_report.md / .html / .json
```

Pull requests with parser fixes are welcome. For parser bugs, attach a **small, sanitised** log excerpt plus the expected and actual summary numbers.

## Roadmap

Deferred items and the planned human-friendly frontend are tracked in [`ROADMAP.md`](ROADMAP.md).

## License

MIT — see [`LICENSE`](LICENSE).
