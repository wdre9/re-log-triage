# Evaluation harness (`scripts/eval/`)

These are the quality assets for the Rust rewrite: parity against the Python
reference, normalized golden snapshots, diagnosis accuracy/calibration and the
end-to-end UI checks.

## Two layers

| Layer | Files needed | Runs in CI? | How |
|---|---|---|---|
| Fixture layer | only `tests/fixtures/` | yes (`eval-fixtures` job in `.github/workflows/ci.yml`) | `--fixtures-only` (default when `--bench-dir` is missing) |
| Real-log layer | local bench folder with real logs/dumps (not committed; third-party logs are never committed) | no | `--bench-dir <folder>` (default `E:\Dev\rftest-bench`, or env `REFTEST_BENCH_DIR`) |

Golden snapshots under `scripts/eval/golden/` are generated from the Python
oracle for the **fixture layer only** (`--update-golden`) and normalized for the
only expected differences: the version string and the generated-at timestamp.
`--check-golden` verifies the Rust binary against them without Python, so the
Python oracle can be retired from CI in a later release without losing
byte-level regression coverage.

## Commands

```bash
RUST=rust/target/release/re-log-triage   # .exe on Windows; or pass --rust PATH

# Fixture parity: Python <-> Rust (analyze/compare: summary + JSON + Markdown + HTML; check: exit code + stdout + JSON)
python scripts/eval/rust_parity.py --fixtures-only --rust $RUST
# Golden snapshots (no Python needed)
python scripts/eval/rust_parity.py --fixtures-only --check-golden --rust $RUST
# Full real-log parity (local; add --events-xml <real events export> for the 1923 events case)
python scripts/eval/rust_parity.py --bench-dir E:\Dev\rftest-bench --events-xml E:\Dev\rftest-bench\events_1923.xml --rust $RUST

# Diagnosis evaluation + stratified accuracy / calibration report (corpus lives in the CASES table)
python scripts/eval/rust_diagnose_eval.py --fixtures-only --rust $RUST
python scripts/eval/rust_diagnose_eval.py --bench-dir E:\Dev\rftest-bench --events-xml <events.xml> --rust $RUST --out-dir out/

# Matrix parity (summary + JSON + Markdown)
python scripts/eval/rust_matrix_eval.py --fixtures-only --rust $RUST
python scripts/eval/rust_matrix_eval.py --bench-dir E:\Dev\rftest-bench --events-xml <events.xml> --rust $RUST

# End-to-end UI HTTP checks (token/Host/Origin, idle exit, auto-discovery, ask card, infra, actions/undo, baseline retest)
python scripts/eval/rust_ui_eval.py --fixtures-only --rust $RUST
python scripts/eval/rust_ui_eval.py --bench-dir E:\Dev\rftest-bench --rust $RUST

# Maintainer only: regenerate golden snapshots from the Python reference (fixtures only)
python scripts/eval/rust_parity.py --fixtures-only --update-golden
```

## Accuracy corpus

`rust_diagnose_eval.py` carries the labelled cases (`CASES`): expected top
finding, confidence, healthy/not, persona and contact target, for both clean
and faulty logs. The report prints:

- top-1 finding accuracy on non-healthy cases with ground truth;
- healthy negative recall (clean logs that must stay healthy);
- `contact` routing accuracy;
- `confirmed` precision (every `confirmed` output on the set matches expectations);
- pass counts grouped by expected and by actual confidence (calibration).

The current corpus is still small (8 fixture + up to 7 real cases; enough to
guard regressions, **not** a statistically representative accuracy claim). When
a new real triage case arrives, add a row with its ground truth, add the minimal
sanitized fixture if possible, and only then add/keep the rule that handles it.

## Notes

- Scripts never delete user files: scratch output goes to unique OS temp folders
  that are left in place (zero-delete policy).
- `rust_parity.py` ignores only the version + generated-at stamp in Markdown/HTML
  and the generated-at line in matrix Markdown; everything else is compared
  byte-for-byte, JSON deep-equal.
