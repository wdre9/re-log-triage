## What changed

<!-- One or two sentences: which parser rule / diagnosis finding / renderer / CLI option. -->

- Finding or check ID(s) touched:
- New or updated fixture(s) under `fixtures/`:
- Does this change default English output? If yes, was `scripts/eval/golden.json` refreshed accordingly?

## Why

<!-- The real log pattern or triage case that motivated this change. Link an issue if one exists. Never paste third-party logs in full. -->

## Verification

- [ ] `cargo test --locked --manifest-path rust/Cargo.toml` passes (result: `__ passed`)
- [ ] `python scripts/eval/golden_check.py --rust rust/target/release/re-log-triage` -> `GOLDEN_OK`
- [ ] `python scripts/eval/rust_diagnose_eval.py --fixtures-only --rust rust/target/release/re-log-triage` -> expected count matches
- [ ] If output changed intentionally: `scripts/eval/golden.json` updated in this PR
- [ ] If diagnosis logic changed: added/adjusted a labelled case in `scripts/eval/rust_diagnose_eval.py`
- [ ] `--lang en` output contains no Chinese characters; `--lang zh` keeps technical terms in English (if user-facing text changed)

## Notes for reviewers

<!-- Trade-offs, evidence discipline (why confidence is confirmed/likely/possible), anything deliberately deferred. -->
