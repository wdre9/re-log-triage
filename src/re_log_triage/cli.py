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
from .models import AnalysisResult, ComparisonResult
from .parser import analyze_file
from .render_html import render_analysis_html, render_comparison_html
from .render_markdown import (
    render_analysis_markdown,
    render_analysis_summary,
    render_comparison_markdown,
    render_comparison_summary,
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
            "Offline triage for REFramework logs: classify Call stack dumps by RIP and "
            "TDB method, track [rftest] suite results and per-test changes, count "
            "suppressed repeats and managed exceptions, and produce Markdown / "
            "single-file HTML reports."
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

    p_analyze = sub.add_parser("analyze", help="analyze one REFramework log")
    p_analyze.add_argument("log", help="path to re2_framework_log.txt (or similar)")
    add_common(p_analyze)

    p_compare = sub.add_parser(
        "compare", help="compare two logs, for example before and after a patch"
    )
    p_compare.add_argument("before", help="log from before the change")
    p_compare.add_argument("after", help="log from after the change")
    add_common(p_compare)

    return parser


def _check_file(parser: argparse.ArgumentParser, path: str) -> None:
    if not os.path.isfile(path):
        parser.error(f"log file not found: {path}")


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
        _check_file(parser, args.log)
        try:
            result = analyze_file(args.log, sanitize=sanitize)
        except OSError as exc:
            parser.error(f"cannot read {args.log}: {exc}")
        return _emit_analysis(args, result)

    if args.command == "compare":
        _check_file(parser, args.before)
        _check_file(parser, args.after)
        try:
            before = analyze_file(args.before, sanitize=sanitize)
            after = analyze_file(args.after, sanitize=sanitize)
        except OSError as exc:
            parser.error(f"cannot read log: {exc}")
        cmp = compare_analyses(before, after)
        return _emit_comparison(args, cmp)

    parser.error("unknown command")
    return 2
