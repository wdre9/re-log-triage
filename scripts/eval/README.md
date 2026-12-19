# Evaluation harness (`scripts/eval/`)

Rust-only quality checks. No Python reference package is needed; sanitized
fixtures live in `fixtures/` and expected Rust outputs in `golden.json`.

| Script | What it does | Needs real logs? |
|---|---|---|
| `golden_check.py` | Runs `analyze`, `compare` and `check` on every fixture case and compares summary, JSON, Markdown, HTML (and check exit code/stdout) against `golden.json`. Only the version string and generated-at timestamp are normalized. | no |
| `rust_diagnose_eval.py` | Runs `diagnose` on the labelled corpus (expected top finding, confidence, healthy, persona, contact) and prints a stratified accuracy/calibration report. Fixture cases always run; real cases run with `--bench-dir` when present; `--extra-cases FILE` appends a local labelled corpus without committing logs. | optional |
| `rust_ui_eval.py` | End-to-end HTTP checks of the local UI: token/Host/Origin, idle exit, auto-discovery with fake game folders, ask card, infrastructure suspects, backup/undo actions, baseline retest, config-pair payload/guards (v0.19.0), collapsed manual section and bilingual behaviour (`?lang=en` page with zero CJK, `?lang=zh` Chinese labels + English terms, `ui --lang zh`, API `lang=en|zh`). Fixture layer 49 checks; real-log layer adds 3 (real 2.1 MB dump + live Windows events) = 52. | optional |

## Commands

```bash
RUST=rust/target/release/re-log-triage   # .exe on Windows; or pass --rust PATH

# Golden regression (fixture layer, CI-safe)
python scripts/eval/golden_check.py --rust $RUST

# Diagnosis corpus + accuracy report
python scripts/eval/rust_diagnose_eval.py --fixtures-only --rust $RUST
python scripts/eval/rust_diagnose_eval.py --bench-dir E:\Dev\rftest-bench --events-xml E:\Dev\rftest-bench\events_1923.xml --rust $RUST --out-dir out/
# Local labelled extension (not committed because it points at local logs)
python scripts/eval/rust_diagnose_eval.py --bench-dir E:\Dev\rftest-bench --events-xml E:\Dev\rftest-bench\events_1923.xml --extra-cases extra_corpus.json --rust $RUST --out-dir out/

# UI end-to-end (fixtures only / with local bench)
python scripts/eval/rust_ui_eval.py --fixtures-only --rust $RUST
python scripts/eval/rust_ui_eval.py --bench-dir E:\Dev\rftest-bench --rust $RUST
```

## Golden snapshots

`golden.json` is a single JSON file:

```json
{"analyze": {"<case>": {"summary": "...", "json": {...}, "md": "...", "html": "..."}},
 "compare": {"<case>": {...}},
 "check":   {"<case>": {"stdout": "...", "json": {...}, "code": "0"}}}
```

Paths inside JSON are normalized to `fixtures/<name>` so the file works on Windows
and Linux. To refresh a snapshot after an intentional output change, run the Rust
binary on the fixture command listed in `golden_check.py` (`ARGS`), apply the same
normalization, and update the entry by hand. The Python oracle used to generate the
original snapshots is archived on branch `python-reference-v0.8.1` (its old
`rust_parity.py` / `rust_matrix_eval.py` live there for real-log oracle comparisons).

## Accuracy corpus

`rust_diagnose_eval.py` carries the labelled cases: expected top finding, confidence,
healthy/not, persona and contact target. The report prints top-1 finding accuracy on
non-healthy ground-truth cases, healthy-negative recall, contact routing accuracy,
`confirmed` precision, and calibration grouped by expected/actual confidence.

The committed corpus is deliberately small (8 fixture + up to 7 real cases): it guards
regressions and is **not** a statistically representative accuracy claim. Add a row
with ground truth whenever a new real triage case arrives; only then add/adjust rules.

For extra local samples, pass `--extra-cases path/to/extra_corpus.json`:

```json
{"cases": [
  {"name": "my_run_failed", "args": ["D:/logs/run/re2_framework_log.txt", "--dump", "D:/logs/run/reframework_crash.dmp"],
   "expected_top": "tests-failed", "expected_confidence": "confirmed",
   "expected_healthy": false, "expected_persona": "player", "expected_contact": "test_or_mod_call"}
]}
```

`args` are passed verbatim after `diagnose` (absolute paths recommended), and the
expectations use the same fields as the built-in cases (`expected_top: null` +
`expected_healthy: true` for a clean log). At v0.19.0 a 17-case local extension
(test-run logs, two Steam game logs including a mismatched dump, probe runs and a
61k-line DD2 log) brought the local run to 32/32 (8 fixture + 24 real): top-1
26/26, healthy-negative 6/6, contact 32/32, confirmed precision 17/17. Those
third-party logs stay on the maintainer machine.

## Notes

- Scripts never delete user files: scratch output goes to unique OS temp folders left
  in place.
- Bench/real-log files are never committed; only sanitized fixtures are.
