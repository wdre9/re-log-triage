# Evaluation harness (`scripts/eval/`)

Rust-only quality checks. No Python reference package is needed; sanitized
fixtures live in `fixtures/` and expected Rust outputs in `golden.json`.

| Script | What it does | Needs real logs? |
|---|---|---|
| `golden_check.py` | Runs `analyze`, `compare` and `check` on every fixture case and compares summary, JSON, Markdown, HTML (and check exit code/stdout) against `golden.json`. Only the version string and generated-at timestamp are normalized. | no |
| `rust_diagnose_eval.py` | Runs `diagnose` on the labelled corpus (expected top finding, confidence, healthy, persona, contact) and prints a stratified accuracy/calibration report. Fixture cases always run; real cases run with `--bench-dir` when present; `--extra-cases FILE` appends a local labelled corpus without committing logs. `--summary-md FILE` writes a Markdown headline + per-finding precision/recall table for release notes. | optional |
| `add_case.py` | Appends (or `--replace`s) one labelled case in an `--extra-cases` corpus JSON (`--log`, `--extra-arg` repeatable, `--top`/`--healthy`, `--confidence`, `--contact`, `--persona`, `--split dev|heldout`). Label-first helper: set the label before running the eval on held-out cases. | no |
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
   "expected_healthy": false, "expected_persona": "player", "expected_contact": "test_or_mod_call",
   "split": "dev"}
]}
```

`args` are passed verbatim after `diagnose` (absolute paths recommended), and the
expectations use the same fields as the built-in cases (`expected_top: null` +
`expected_healthy: true` for a clean log). `split` is `dev` (used while writing
rules) or `heldout` (new logs labelled once and only scored); fixture and built-in
cases count as `dev`. `--split dev|heldout|all` filters the run, `--summary-json`
writes metrics + per-case rows, and `--thresholds FILE` fails the run when a metric
falls below a floor (`min_cases`, `min_pass_rate`, `min_top1_accuracy`,
`min_healthy_recall`, `min_contact_accuracy`, `min_confirmed_precision`,
`min_confirmed_recall`). CI passes `scripts/eval/thresholds.json` for the fixture
layer. The report also prints confirmed recall and per-finding top-1
precision/recall.

Label-first workflow for new logs (v0.22+): add the case with its expected label
first, using `add_case.py`, before looking at any tool output on held-out data:

```bash
python scripts/eval/add_case.py extra_corpus.json --name wine_flood_case \
  --log C:/runs/a/re2_framework_log.txt --extra-arg --wine-log --extra-arg C:/runs/a/wine_seh.log \
  --top wine-crash --confidence confirmed --contact environment --split heldout
# relabel later (e.g. after a fixture was wrong): same command + --replace
```

`heldout` cases are scored once; iterate rules only on `dev` cases. At v0.21.0 the
local labelled corpus is 55 cases: dev 31 (8 fixture + 6 built-in
real + 17 older real logs) and held-out 24 (new real logs: PR #1920/#1921 runs,
evidence/probe logs, dump-only and a mismatched-dump case, RE4 TDB 71 + RE9 TDB 83
+ DD2 TDB 83; no Linux/Proton log was available locally). Both splits scored
31/31 and 24/24; the held-out labels were assigned with the tool output visible
and two ambiguous artificial mismatch pairs were excluded, so it is a fresh-log
check, not a blind benchmark. Those third-party logs stay on the maintainer
machine.

## Notes

- Scripts never delete user files: scratch output goes to unique OS temp folders left
  in place.
- Bench/real-log files are never committed; only sanitized fixtures are.
