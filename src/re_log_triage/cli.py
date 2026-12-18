"""Command line interface for re-log-triage."""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
from typing import Optional

from . import __version__
from .compare import compare_analyses
from .minidump import MinidumpError
from .models import AnalysisResult, ComparisonResult
from .parser import analyze_dump_only, analyze_file
from .render_html import render_analysis_html, render_comparison_html
from .render_markdown import (
    render_analysis_markdown,
    render_analysis_summary,
    render_comparison_markdown,
    render_comparison_summary,
)
from .stackwalk import StackwalkError, run_stackwalk
from .win_events import (
    WindowsEventsError,
    attach_windows_events,
    load_event_sources,
)


def _write_text(path: str, text: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with io.open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def _write_json(path: str, payload: dict) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with io.open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.write("\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="re-log-triage",
        description=(
            "Offline triage for REFramework logs: environment and plugin fingerprint, "
            "Call stack dump groups, error/warning digest, [rftest] suite results, "
            "crash dump correlation, sidecar metrics, before/after comparison and a "
            "multi-run evidence matrix in Markdown, single-file HTML, JSON or a "
            "plain-text evidence card."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--md", metavar="PATH", help="write a Markdown report to PATH")
        p.add_argument("--html", metavar="PATH", help="write a single-file HTML report to PATH")
        p.add_argument("--json", dest="json_path", metavar="PATH", help="write machine-readable JSON to PATH")
        p.add_argument(
            "--summary",
            action="store_true",
            help="print a plain-text evidence card to stdout (no Markdown symbols)",
        )
        p.add_argument(
            "--no-sanitize",
            action="store_true",
            help="do not replace user names in paths (use for private reports only)",
        )

    def add_event_args(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--events",
            action="store_true",
            help=(
                "also query the local Windows Application event log for Event 1026 "
                "(.NET Runtime) and 1000 (Application Error) and match them to the log"
            ),
        )
        p.add_argument(
            "--events-xml",
            action="append",
            metavar="PATH",
            help="apply Windows events from a 'wevtutil qe ... /f:xml' export (repeatable, offline)",
        )
        p.add_argument(
            "--event-window",
            type=float,
            default=5.0,
            metavar="MIN",
            help=(
                "match Windows events written up to this many minutes after the end of "
                "the log (a 30s grace before the last log line is always allowed; default 5)"
            ),
        )

    p_analyze = sub.add_parser(
        "analyze", help="analyze one REFramework log (or a crash dump with --dump)"
    )
    p_analyze.add_argument(
        "log", nargs="?", help="path to re2_framework_log.txt (or similar)"
    )
    p_analyze.add_argument(
        "--dump",
        metavar="PATH",
        help="reframework_crash.dmp to correlate with the log (or to analyze alone)",
    )
    p_analyze.add_argument(
        "--metrics",
        action="append",
        metavar="PATH",
        help="JSON written by a probe/test script to include as sidecar metrics (repeatable)",
    )
    p_analyze.add_argument(
        "--stackwalk",
        nargs="?",
        const="auto",
        metavar="PATH",
        help=(
            "run minidump-stackwalk on --dump for crashing-thread frames (PATH optional; "
            "defaults to searching PATH); requires --dump"
        ),
    )
    p_analyze.add_argument(
        "--symbols-url",
        action="append",
        metavar="URL",
        help="symbol server URL passed to minidump-stackwalk (repeatable; implies network access)",
    )
    add_event_args(p_analyze)
    add_common(p_analyze)

    p_compare = sub.add_parser(
        "compare", help="compare two logs, for example before and after a patch"
    )
    p_compare.add_argument("before", help="log from before the change")
    p_compare.add_argument("after", help="log from after the change")
    p_compare.add_argument(
        "--before-metrics",
        action="append",
        metavar="PATH",
        help="JSON sidecar metrics for the before log (repeatable)",
    )
    p_compare.add_argument(
        "--after-metrics",
        action="append",
        metavar="PATH",
        help="JSON sidecar metrics for the after log (repeatable)",
    )
    add_common(p_compare)

    p_matrix = sub.add_parser(
        "matrix",
        help="summarize several logs or run folders in one evidence table",
    )
    p_matrix.add_argument(
        "paths",
        nargs="+",
        help=(
            "log files or run folders (a folder uses re2_framework_log.txt inside; a "
            "sibling reframework_crash.dmp is attached automatically)"
        ),
    )
    p_matrix.add_argument(
        "--label",
        action="append",
        metavar="TEXT",
        help="row label for each input, in the same order as the paths (repeatable)",
    )
    p_matrix.add_argument(
        "--no-auto-dump",
        action="store_true",
        help="do not attach a sibling reframework_crash.dmp automatically",
    )
    p_matrix.add_argument(
        "--no-bundle",
        action="store_true",
        help=(
            "do not discover issue-bundle companions next to each log "
            "(re2_framework_log.prev.txt, re2_fw_config.txt, reframework_revision.txt, "
            "probe.json / *metrics*.json)"
        ),
    )
    add_event_args(p_matrix)
    add_common(p_matrix)

    p_check = sub.add_parser(
        "check",
        help="CI gate: exit 0 when the log (or before/after comparison) passes the checks, 1 otherwise",
    )
    p_check.add_argument("log", help="log to check (the 'after' log when --before is given)")
    p_check.add_argument(
        "--before",
        metavar="LOG",
        help="previous log; when given, check regressions of LOG against this log",
    )
    p_check.add_argument("--dump", metavar="PATH", help="attach this crash dump to the checked log")
    p_check.add_argument(
        "--metrics",
        action="append",
        metavar="PATH",
        help="attach a JSON sidecar metrics file to the checked log (repeatable)",
    )
    p_check.add_argument(
        "--checks",
        metavar="NAMES",
        help=(
            "comma-separated checks to run (default single: test-failed,test-pending,"
            "suite-mismatch,dump-mismatch; default with --before: regression,dump-mismatch). "
            "Single checks: test-failed, test-pending, suite-mismatch, dump-mismatch, "
            "plugin-fault, any-dump. Compare extras: regression, new-fault-groups "
            "(the single checks are evaluated on the checked log)."
        ),
    )
    p_check.add_argument("--json", dest="json_path", metavar="PATH", help="write check results as JSON to PATH")
    p_check.add_argument(
        "--no-sanitize",
        action="store_true",
        help="do not replace user names in paths (use for private output only)",
    )
    add_event_args(p_check)

    p_ui = sub.add_parser(
        "ui",
        help="start a local-only web UI (127.0.0.1): drag one log to triage or two logs to compare",
    )
    p_ui.add_argument(
        "--port",
        type=int,
        default=8765,
        metavar="PORT",
        help="port on 127.0.0.1 (default 8765; 0 picks a free port)",
    )
    p_ui.add_argument(
        "--no-open",
        action="store_true",
        help="do not open the default browser automatically",
    )

    return parser


def _check_file(parser: argparse.ArgumentParser, path: str, label: str = "file") -> None:
    if not os.path.isfile(path):
        parser.error(f"{label} not found: {path}")


def _emit_analysis(args: argparse.Namespace, result: AnalysisResult) -> int:
    wrote = False
    if args.summary:
        sys.stdout.write(render_analysis_summary(result))
        wrote = True
    if args.md:
        _write_text(args.md, render_analysis_markdown(result))
        print(f"Wrote Markdown: {args.md}", file=sys.stderr)
        wrote = True
    if args.html:
        _write_text(args.html, render_analysis_html(result))
        print(f"Wrote HTML: {args.html}", file=sys.stderr)
        wrote = True
    if args.json_path:
        _write_json(args.json_path, result.to_dict())
        print(f"Wrote JSON: {args.json_path}", file=sys.stderr)
        wrote = True
    if not wrote:
        sys.stdout.write(render_analysis_markdown(result))
    return 0


def _emit_comparison(args: argparse.Namespace, cmp: ComparisonResult) -> int:
    wrote = False
    if args.summary:
        sys.stdout.write(render_comparison_summary(cmp))
        wrote = True
    if args.md:
        _write_text(args.md, render_comparison_markdown(cmp))
        print(f"Wrote Markdown: {args.md}", file=sys.stderr)
        wrote = True
    if args.html:
        _write_text(args.html, render_comparison_html(cmp))
        print(f"Wrote HTML: {args.html}", file=sys.stderr)
        wrote = True
    if args.json_path:
        _write_json(args.json_path, cmp.to_dict())
        print(f"Wrote JSON: {args.json_path}", file=sys.stderr)
        wrote = True
    if not wrote:
        sys.stdout.write(render_comparison_markdown(cmp))
    return 0


def _emit_matrix(args: argparse.Namespace, matrix) -> int:
    from .matrix import (
        render_matrix_html,
        render_matrix_markdown,
        render_matrix_summary,
    )

    wrote = False
    if args.summary:
        sys.stdout.write(render_matrix_summary(matrix))
        wrote = True
    if args.md:
        _write_text(args.md, render_matrix_markdown(matrix))
        print(f"Wrote Markdown: {args.md}", file=sys.stderr)
        wrote = True
    if args.html:
        _write_text(args.html, render_matrix_html(matrix))
        print(f"Wrote HTML: {args.html}", file=sys.stderr)
        wrote = True
    if args.json_path:
        _write_json(args.json_path, matrix.to_dict())
        print(f"Wrote JSON: {args.json_path}", file=sys.stderr)
        wrote = True
    if not wrote:
        sys.stdout.write(render_matrix_markdown(matrix))
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = _build_parser()
    args = parser.parse_args(argv)
    sanitize = not getattr(args, "no_sanitize", False)

    if args.command == "analyze":
        metrics = args.metrics or []
        if not args.log and not args.dump:
            parser.error("provide a log path, or --dump to analyze a crash dump")
        for path in metrics:
            _check_file(parser, path, "metrics file")
        if args.log:
            _check_file(parser, args.log, "log file")
        if args.dump:
            _check_file(parser, args.dump, "crash dump")
        event_xmls = args.events_xml or []
        for path in event_xmls:
            _check_file(parser, path, "events XML")
        if args.symbols_url and not args.stackwalk:
            parser.error("--symbols-url requires --stackwalk")
        if args.stackwalk and not args.dump:
            parser.error("--stackwalk requires --dump")
        try:
            if args.log:
                result = analyze_file(
                    args.log,
                    sanitize=sanitize,
                    dump_path=args.dump,
                    metrics_paths=metrics,
                )
            else:
                result = analyze_dump_only(
                    args.dump, sanitize=sanitize, metrics_paths=metrics
                )
            if args.events or event_xmls:
                events = load_event_sources(
                    args.events, event_xmls, sanitize=sanitize
                )
                attach_windows_events(
                    result, events, window_minutes=args.event_window
                )
            if args.stackwalk and result.crash_dump is not None:
                binary = None if args.stackwalk == "auto" else args.stackwalk
                result.crash_dump.stackwalk = run_stackwalk(
                    args.dump,
                    binary=binary,
                    symbols_urls=args.symbols_url,
                    sanitize=sanitize,
                )
        except (OSError, MinidumpError, WindowsEventsError, StackwalkError, ValueError) as exc:
            parser.error(str(exc))
        return _emit_analysis(args, result)

    if args.command == "compare":
        _check_file(parser, args.before, "before log")
        _check_file(parser, args.after, "after log")
        before_metrics = args.before_metrics or []
        after_metrics = args.after_metrics or []
        for path in before_metrics + after_metrics:
            _check_file(parser, path, "metrics file")
        try:
            before = analyze_file(
                args.before, sanitize=sanitize, metrics_paths=before_metrics
            )
            after = analyze_file(
                args.after, sanitize=sanitize, metrics_paths=after_metrics
            )
        except (OSError, MinidumpError, ValueError) as exc:
            parser.error(str(exc))
        cmp = compare_analyses(before, after)
        return _emit_comparison(args, cmp)

    if args.command == "matrix":
        from .matrix import build_matrix

        labels = args.label or []
        if labels and len(labels) != len(args.paths):
            parser.error("--label must be given once per input path")
        for path in args.paths:
            if not os.path.exists(path):
                parser.error(f"input not found: {path}")
        event_xmls = args.events_xml or []
        for path in event_xmls:
            _check_file(parser, path, "events XML")
        try:
            events = (
                load_event_sources(args.events, event_xmls, sanitize=sanitize)
                if (args.events or event_xmls)
                else None
            )
            matrix = build_matrix(
                args.paths,
                labels=labels or None,
                sanitize=sanitize,
                auto_dump=not args.no_auto_dump,
                events=events,
                event_window=args.event_window,
                auto_bundle=not args.no_bundle,
            )
        except (OSError, MinidumpError, WindowsEventsError, ValueError) as exc:
            parser.error(str(exc))
        return _emit_matrix(args, matrix)

    if args.command == "check":
        from .check import (
            DEFAULT_COMPARE,
            DEFAULT_SINGLE,
            evaluate_compare,
            evaluate_single,
            parse_checks,
            render_check_text,
        )

        _check_file(parser, args.log, "log file")
        if args.before:
            _check_file(parser, args.before, "before log")
        if args.dump:
            _check_file(parser, args.dump, "crash dump")
        metrics = args.metrics or []
        for path in metrics:
            _check_file(parser, path, "metrics file")
        event_xmls = args.events_xml or []
        for path in event_xmls:
            _check_file(parser, path, "events XML")
        mode = "compare" if args.before else "single"
        try:
            checks = (
                parse_checks(args.checks, mode)
                if args.checks
                else (DEFAULT_COMPARE if mode == "compare" else DEFAULT_SINGLE)
            )
        except ValueError as exc:
            parser.error(str(exc))
        try:
            after = analyze_file(
                args.log,
                sanitize=sanitize,
                dump_path=args.dump,
                metrics_paths=metrics,
            )
            if args.events or event_xmls:
                events = load_event_sources(args.events, event_xmls, sanitize=sanitize)
                attach_windows_events(after, events, window_minutes=args.event_window)
            if args.before:
                before = analyze_file(args.before, sanitize=sanitize)
                result = evaluate_compare(compare_analyses(before, after), checks)
            else:
                result = evaluate_single(after, checks)
        except (OSError, MinidumpError, WindowsEventsError, ValueError) as exc:
            parser.error(str(exc))
        sys.stdout.write(render_check_text(result))
        if args.json_path:
            _write_json(args.json_path, result.to_dict())
            print(f"Wrote JSON: {args.json_path}", file=sys.stderr)
        return 0 if result.passed else 1

    if args.command == "ui":
        from .webui import serve

        return serve(port=args.port, open_browser=not args.no_open)

    parser.error("unknown command")
    return 2
