# re-log-triage

Offline triage reports for REFramework logs. Point it at `re2_framework_log.txt` and get a compact, evidence-based report you can attach to an issue instead of pasting tens of thousands of log lines.

REFramework asks users to upload the whole log, but a single log can contain hundreds of repeated `Call stack:` dumps. `re-log-triage` separates the noise from the signal without running the game or sending anything over the network.

Status: **v0.1.0 MVP** — validated against real REFramework logs from RE4 and Dragons Dogma 2.

## What it does

- Counts total and non-empty lines, session time span and log-level distribution.
- Finds every `Call stack:` dump and groups it by kind, faulting RIP and primary `[TDB: ...]` method:
  - `invoke (translator)` — the dump is followed by `Exception thrown in REMethodDefinition::invoke`.
  - `global crash` — the dump belongs to a `Exception occurred:` / `Attempting to write dump` path.
  - `other` — anything else (for example a truncated log).
- Counts invoke error lines, suppressed duplicate lines (`VMContext: Access violation at RIP ... (repeat; ...)`), and managed exceptions (`Internal game exception ...` + `Exception name:`).
- Shows which scripts were loaded, with timestamps.
- Warns about common log traps: info-level lines cut off early, missing `VMContext: Caught exception` lines, missing dump/suppression pairs, missing RIP lines.
- Sanitises user names in paths (`C:\Users\<name>` → `C:\Users\<USER>`) by default.
- Renders Markdown, a single-file HTML report (no external assets) or JSON.
- `compare` mode diffs two logs (before/after a patch): line counts, dumps, invoke errors, suppressed lines and per-fault-group changes.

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

# Compare before/after logs
re-log-triage compare before.txt after.txt --md diff.md --html diff.html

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
| Primary TDB | First `[TDB: ...]` annotation in the stack block. |
| Managed exceptions | `Internal game exception thrown in REMethodDefinition::invoke` count, grouped by the following `Exception name:` line. |

## Privacy

- Everything runs locally; no network calls, no telemetry, no symbol downloads.
- User names in Windows/POSIX home paths and in stack/script paths are replaced with `<USER>` by default.
- The source path itself is sanitised in reports; the SHA-256 is included so two people can confirm they analysed the same file.
- Logs can still contain game paths, script names, Steam library paths and mod names. Read a report before posting it publicly.

## Limitations (v0.1)

- Text heuristics, not a debugger: it does not parse crash dumps, load PDBs, symbolise addresses, or inspect a running game.
- Only understands log lines printed by REFramework (`[REFramework] [level] ...`). Other loggers and future format changes may need parser updates.
- `Call stack:` must still be the anchor for a dump; the tool does not reconstruct call stacks from other sources.
- The tool reports what is in the log. It does not decide whether a mod is "bad" or whether a crash is caused by REFramework or the game.
- Not affiliated with praydog or REFramework.

## Development

```bash
python -m unittest discover -s tests -v
```

Project layout:

```text
src/re_log_triage/
  parser.py          log parsing and fault classification
  compare.py         before/after metrics and group diffs
  render_markdown.py Markdown reports
  render_html.py     self-contained HTML reports
  sanitize.py        path sanitisation
  cli.py             command line interface
tests/
  fixtures/sample.log
  test_triage.py
```

Pull requests with parser fixes are welcome. For parser bugs, attach a **small, sanitised** log excerpt plus the expected and actual summary numbers.

## Roadmap

- More REFramework log variants and regression fixtures.
- Optional basic crash-dump metadata summary.
- Issue-template friendly one-paragraph summary.
- Bundled Windows executable.

## License

MIT — see [`LICENSE`](LICENSE).
