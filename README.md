# re-log-triage

Offline triage reports for REFramework logs. Point it at `re2_framework_log.txt` and get a compact, evidence-based report you can attach to an issue instead of pasting tens of thousands of log lines.

REFramework asks users to upload the whole log, but a single log can contain hundreds of repeated `Call stack:` dumps. `re-log-triage` separates the noise from the signal without running the game or sending anything over the network.

Status: **v0.2.0** — validated against real REFramework logs from RE4 and Dragons Dogma 2.

## What it does

- Counts total, non-empty and blank lines, session time span and log-level distribution.
- Finds every `Call stack:` dump and groups it by kind, faulting RIP and method:
  - `invoke (translator)` — the dump is followed by `Exception thrown in REMethodDefinition::invoke`.
  - `global crash` — the dump belongs to a `Exception occurred:` / `Attempting to write dump` path.
  - `other` — anything else (for example a truncated log).
- Uses the first `[TDB: ...]` annotation in the stack as the method name. When a stack has no TDB annotation (common in global crash stacks), it falls back to the top frame symbol instead of showing `unknown`.
- Counts invoke error lines, suppressed duplicate lines (`VMContext: Access violation at RIP ... (repeat; ...)`), and managed exceptions (`Internal game exception ...` + `Exception name:`).
- Shows which scripts were loaded, with timestamps.
- Warns about common log traps: info-level lines cut off early, missing `VMContext: Caught exception` lines, missing dump/suppression pairs, missing RIP lines.
- Sanitises user names in paths (`C:\Users\<name>` → `C:\Users\<USER>`) by default.
- Renders Markdown, a single-file HTML report (no external assets) or JSON.
- Prints a plain-text evidence card with `--summary`: no headings, bullets, bold markers or backticks, intended for pasting into issue comments or PR descriptions.
- `compare` mode diffs two logs (before/after a patch): line counts, dumps, invoke errors, suppressed lines and per-fault-group changes, with an optional plain-text summary.

## Install

Python 3.10 or newer, no runtime dependencies.

```bash
pip install .
```

or run directly from a checkout:

```bash
# Windows PowerShell
$env:PYTHONPATH = "src"
python -m re_log_triage analyze path\to\re2_framework_log.txt
```

## Usage

```bash
# Analyze one log (prints Markdown when no output flag is given)
re-log-triage analyze re2_framework_log.txt --md report.md --html report.html --json report.json

# Print a plain-text evidence card (can be combined with --md/--html/--json)
re-log-triage analyze re2_framework_log.txt --summary

# Compare before/after logs
re-log-triage compare before.txt after.txt --md diff.md --html diff.html
re-log-triage compare before.txt after.txt --summary

# Keep original paths in a private report
re-log-triage analyze re2_framework_log.txt --no-sanitize --html private.html
```

On Windows, `python -m re_log_triage ...` works without installing the console script.

See [`examples/sample_report.md`](examples/sample_report.md) and [`examples/sample_report.html`](examples/sample_report.html) for output generated from `tests/fixtures/sample.log`.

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

## Privacy

- Everything runs locally; no network calls, no telemetry, no symbol downloads.
- User names in Windows/POSIX home paths and in stack/script paths are replaced with `<USER>` by default.
- The source path itself is sanitised in reports; the SHA-256 is included so two people can confirm they analysed the same file.
- Logs can still contain game paths, script names, Steam library paths and mod names. Read a report before posting it publicly.

## Limitations (v0.2)

- Text heuristics, not a debugger: it does not parse crash dumps, load PDBs, symbolise addresses, or inspect a running game.
- Only understands log lines printed by REFramework (`[REFramework] [level] ...`). Other loggers and future format changes may need parser updates.
- `Call stack:` must still be the anchor for a dump; the tool does not reconstruct call stacks from other sources.
- The top-frame fallback is a label for grouping only; in a global crash the top frame can be inside a hook library rather than the game module.
- The tool reports what is in the log. It does not decide whether a mod is "bad" or whether a crash is caused by REFramework or the game.
- Not affiliated with praydog or REFramework.

## Development

```bash
python -m unittest discover -s tests -v
python scripts/verify_evidence_logs.py --help
```

Project layout:

```text
src/re_log_triage/
  parser.py          log parsing and fault classification
  compare.py         before/after metrics and group diffs
  render_markdown.py Markdown reports and plain-text summaries
  render_html.py     self-contained HTML reports
  sanitize.py        path sanitisation
  cli.py             command line interface
tests/
  fixtures/*.log
  test_triage.py
  test_real_patterns.py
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
