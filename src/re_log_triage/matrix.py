"""Multi-run evidence matrix: one table across several logs / run folders."""

from __future__ import annotations

import html
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from . import __version__
from .models import DUMP_CATEGORY_LABELS, AnalysisResult, WindowsEvent, test_totals
from .parser import analyze_file
from .render_html import _page
from .render_markdown import clip_detail
from .win_events import attach_windows_events, describe_event


@dataclass
class MatrixRow:
    label: str
    source_name: str
    log_path: str
    dump_source: str = ""
    game: str = ""
    tdb_version: str = ""
    ref_commit: str = ""
    ref_tag: str = ""
    ref_build: str = ""
    plugins_loaded: int = 0
    dumps: int = 0
    top_fault: str = ""
    tests_passed: int = 0
    tests_failed: int = 0
    tests_skipped: int = 0
    tests_pending: int = 0
    suites: str = ""
    failing: list[str] = field(default_factory=list)
    crash_dump: str = ""
    crash_match: str = ""
    windows_event: str = ""
    warnings: list[str] = field(default_factory=list)


@dataclass
class MatrixResult:
    rows: list[MatrixRow] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"rows": [asdict(r) for r in self.rows]}


def resolve_run_input(path: str) -> tuple[str, Optional[str]]:
    """Resolve a log file or a run / issue folder into (log_path, dump_path)."""
    if os.path.isdir(path):
        log_path = os.path.join(path, "re2_framework_log.txt")
        if not os.path.isfile(log_path):
            candidates = sorted(
                name
                for name in os.listdir(path)
                if name.lower().endswith(".txt") and "log" in name.lower()
            )
            if not candidates:
                raise FileNotFoundError(f"no REFramework log found in {path}")
            log_path = os.path.join(path, candidates[0])
    else:
        log_path = path
    abs_log = os.path.abspath(log_path)
    dump_path = os.path.join(os.path.dirname(abs_log), "reframework_crash.dmp")
    return log_path, dump_path if os.path.isfile(dump_path) else None


def default_label(log_path: str) -> str:
    name = os.path.basename(log_path)
    parent = os.path.basename(os.path.dirname(os.path.abspath(log_path)))
    if name.lower() == "re2_framework_log.txt" and parent:
        return parent
    return name


def _row_from_result(
    label: str,
    log_path: str,
    dump_path: Optional[str],
    result: AnalysisResult,
) -> MatrixRow:
    env = result.environment
    totals = test_totals(result.test_suites)
    suites = "; ".join(
        f"{s.suite} {s.passed}/{s.failed}/{s.skipped}/{s.pending}"
        for s in result.test_suites
    )
    failing: list[str] = []
    for suite in result.test_suites:
        for case in suite.tests:
            if case.status == "PASS":
                continue
            detail = f" -- {clip_detail(case.detail, 160)}" if case.detail else ""
            failing.append(
                f"{suite.suite}: {case.name} [{case.status.lower()}]{detail}"
            )
    top_fault = ""
    if result.fault_groups:
        top = result.fault_groups[0]
        top_fault = f"{top.method} x{top.count}"

    crash_dump = ""
    crash_match = ""
    dump = result.crash_dump
    if dump is not None:
        crash_match = dump.log_match
        if dump.exception_address:
            if dump.faulting_module:
                where = (
                    f"{dump.faulting_module} + {dump.faulting_module_offset} "
                    f"({DUMP_CATEGORY_LABELS.get(dump.faulting_category, dump.faulting_category)})"
                )
            elif dump.faulting_category == "unmapped":
                where = "unmapped address (no module)"
            else:
                where = "unknown module"
            kind = f" ({dump.exception_kind})" if dump.exception_kind else ""
            crash_dump = (
                f"{dump.source_name}: 0x{dump.exception_code}{kind} at 0x{dump.exception_address} "
                f"in {where}; log cross-check: {dump.log_match}"
            )
        else:
            crash_dump = f"{dump.source_name}: no exception stream"

    return MatrixRow(
        label=label,
        source_name=result.meta.source_name,
        log_path=log_path,
        dump_source=os.path.basename(dump_path) if dump_path else "",
        game=env.game,
        tdb_version=env.tdb_version,
        ref_commit=env.commit[:8] if env.commit else "",
        ref_tag="" if env.tag in ("", "no_tag") else env.tag,
        ref_build=" ".join(x for x in (env.build_date, env.build_time) if x),
        plugins_loaded=sum(1 for p in env.plugins if p.status == "loaded"),
        dumps=result.call_stack_total,
        top_fault=top_fault,
        tests_passed=totals["passed"],
        tests_failed=totals["failed"],
        tests_skipped=totals["skipped"],
        tests_pending=totals["pending"],
        suites=suites,
        failing=failing,
        crash_dump=crash_dump,
        crash_match=crash_match,
        windows_event="; ".join(describe_event(e) for e in result.windows_events),
        warnings=list(result.warnings),
    )


def build_matrix(
    paths: list[str],
    labels: Optional[list[str]] = None,
    sanitize: bool = True,
    auto_dump: bool = True,
    events: Optional[list[WindowsEvent]] = None,
    event_window: float = 5.0,
) -> MatrixResult:
    rows: list[MatrixRow] = []
    for index, path in enumerate(paths):
        log_path, dump_path = resolve_run_input(path)
        result = analyze_file(
            log_path,
            sanitize=sanitize,
            dump_path=dump_path if auto_dump else None,
        )
        if events:
            attach_windows_events(result, events, window_minutes=event_window)
        label = (
            labels[index]
            if labels and index < len(labels) and labels[index]
            else default_label(log_path)
        )
        rows.append(_row_from_result(label, log_path, dump_path, result))
    return MatrixResult(rows=rows)


def _ref_text(row: MatrixRow) -> str:
    parts = [row.ref_commit or "unknown"]
    if row.ref_tag:
        parts.append(row.ref_tag)
    if row.ref_build:
        parts.append(row.ref_build)
    return " ".join(parts)


def _tests_text(row: MatrixRow) -> str:
    summary = (
        f"{row.tests_passed}/{row.tests_failed}/{row.tests_skipped}/{row.tests_pending}"
    )
    if row.suites:
        if ";" not in row.suites:
            summary += f" ({row.suites.split()[0]})"
        else:
            summary += f" ({len(row.suites.split(';'))} suites)"
    return summary


def _md(value: object) -> str:
    text = " ".join(str(value).split())
    return text.replace("|", "\\|")


def render_matrix_markdown(matrix: MatrixResult) -> str:
    out: list[str] = []
    out.append("# REFramework Run Matrix")
    out.append("")
    out.append(
        f"Generated by re-log-triage {__version__} at "
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"
    )
    out.append("")
    out.append(
        "| Run | Game / TDB | REF core | Dumps | Top fault | Tests (pass/fail/skip/pending) | Crash dump | Windows events |"
    )
    out.append("|---|---|---|---:|---|---|---|---|")
    for row in matrix.rows:
        game = f"{row.game or '?'}" + (
            f" / {row.tdb_version}" if row.tdb_version else ""
        )
        tests = _tests_text(row)
        out.append(
            f"| {_md(row.label)} | {_md(game)} | {_md(_ref_text(row))} | {row.dumps:,} | "
            f"{_md(row.top_fault or '—')} | {_md(tests or '—')} | {_md(row.crash_dump or '—')} | "
            f"{_md(row.windows_event or '—')} |"
        )
    out.append("")
    out.append("## Details")
    out.append("")
    for row in matrix.rows:
        out.append(f"### {row.label}")
        out.append("")
        out.append(f"- File: `{row.source_name}`")
        if row.suites:
            out.append(f"- Suites: {row.suites}")
        if row.failing:
            out.append(f"- Failing / pending tests ({len(row.failing):,}):")
            for item in row.failing[:12]:
                out.append(f"  - {item}")
            if len(row.failing) > 12:
                out.append(f"  - … {len(row.failing) - 12:,} more in the JSON output")
        if row.crash_dump:
            out.append(f"- Crash dump: {row.crash_dump}")
        if row.windows_event:
            out.append(f"- Windows events: {row.windows_event}")
        if row.warnings:
            out.append("- Signals:")
            for warning in row.warnings[:8]:
                out.append(f"  - {warning}")
            if len(row.warnings) > 8:
                out.append(f"  - … {len(row.warnings) - 8:,} more in the JSON output")
        if not (row.suites or row.failing or row.crash_dump or row.warnings):
            out.append("- No test suites, crash dump or signals in this log.")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def render_matrix_summary(matrix: MatrixResult) -> str:
    lines: list[str] = ["REFramework run matrix", ""]
    for row in matrix.rows:
        lines.append(f"Run: {row.label} ({row.source_name})")
        env_bits = []
        if row.game:
            env_bits.append(f"game {row.game}")
        if row.tdb_version:
            env_bits.append(f"TDB {row.tdb_version}")
        env_bits.append(f"REF core {_ref_text(row)}")
        env_bits.append(f"{row.plugins_loaded} plugin(s) loaded")
        lines.append("  " + "; ".join(env_bits))
        dump_bits = f"Dumps: {row.dumps}"
        if row.top_fault:
            dump_bits += f"; top fault: {row.top_fault}"
        lines.append("  " + dump_bits)
        if row.suites:
            lines.append(
                f"  Tests: {row.tests_passed:,} passed, {row.tests_failed:,} failed, "
                f"{row.tests_skipped:,} skipped, {row.tests_pending:,} pending "
                f"[{row.suites}]"
            )
        else:
            lines.append("  Tests: none")
        for item in row.failing[:6]:
            lines.append(f"    {item}")
        if len(row.failing) > 6:
            lines.append(f"    ... {len(row.failing) - 6:,} more in the full report")
        if row.crash_dump:
            lines.append(f"  Crash dump: {row.crash_dump}")
        if row.windows_event:
            lines.append(f"  Windows events: {row.windows_event}")
        for warning in row.warnings[:4]:
            lines.append(f"  Signal: {warning}")
        if len(row.warnings) > 4:
            lines.append(f"  ... {len(row.warnings) - 4:,} more signal(s) in the full report")
        lines.append("")
    return "\n".join(lines).rstrip().replace("`", "'") + "\n"


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _code(value: object) -> str:
    return f"<code>{_esc(value)}</code>"


def render_matrix_html(matrix: MatrixResult) -> str:
    parts: list[str] = []
    parts.append("<h2>Run matrix</h2>")
    parts.append(
        '<div class="table-wrap"><table><thead><tr><th>Run</th><th>Game / TDB</th>'
        "<th>REF core</th><th class=\"num\">Dumps</th><th>Top fault</th>"
        '<th>Tests (pass/fail/skip/pending)</th><th>Crash dump</th>'
        "<th>Windows events</th></tr></thead><tbody>"
    )
    for row in matrix.rows:
        game = f"{row.game or '?'}" + (
            f" / {row.tdb_version}" if row.tdb_version else ""
        )
        parts.append(
            f"<tr><td>{_esc(row.label)}</td><td>{_esc(game)}</td>"
            f"<td>{_esc(_ref_text(row))}</td><td class=\"num\">{row.dumps:,}</td>"
            f"<td>{_code(row.top_fault) if row.top_fault else '—'}</td>"
            f"<td>{_esc(_tests_text(row) or '—')}</td>"
            f"<td>{_esc(row.crash_dump) if row.crash_dump else '—'}</td>"
            f"<td>{_esc(row.windows_event) if row.windows_event else '—'}</td></tr>"
        )
    parts.append("</tbody></table></div>")
    parts.append("<h2>Run details</h2>")
    for row in matrix.rows:
        parts.append(
            f'<div class="panel"><b>{_esc(row.label)}</b> · {_code(row.source_name)}'
        )
        if row.suites:
            parts.append(f'<div class="small">Suites: {_esc(row.suites)}</div>')
        if row.failing or row.crash_dump or row.windows_event or row.warnings:
            parts.append("<ul>")
            for item in row.failing[:12]:
                parts.append(f"<li>{_esc(item)}</li>")
            if len(row.failing) > 12:
                parts.append(f"<li>… {len(row.failing) - 12:,} more in the JSON output</li>")
            if row.crash_dump:
                parts.append(f"<li><b>Crash dump</b>: {_esc(row.crash_dump)}</li>")
            if row.windows_event:
                parts.append(f"<li><b>Windows events</b>: {_esc(row.windows_event)}</li>")
            for warning in row.warnings[:8]:
                parts.append(f"<li><b>Signal</b>: {_esc(warning)}</li>")
            if len(row.warnings) > 8:
                parts.append(f"<li>… {len(row.warnings) - 8:,} more in the JSON output</li>")
            parts.append("</ul>")
        else:
            parts.append('<div class="small">No test suites, crash dump or signals.</div>')
        parts.append("</div>")
    return _page("REFramework run matrix", "\n".join(parts))
