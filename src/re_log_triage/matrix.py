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
from .sanitize import sanitize_text
from .sidecar import load_sidecar
from .win_events import attach_windows_events, describe_event

PREV_LOG_NAME = "re2_framework_log.prev.txt"
FW_CONFIG_NAME = "re2_fw_config.txt"
REVISION_NAME = "reframework_revision.txt"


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
    prev_log: str = ""
    prev_summary: str = ""
    config_source: str = ""
    config_summary: str = ""
    revision_source: str = ""
    revision_summary: str = ""
    sidecar_source: str = ""
    sidecar: dict[str, str] = field(default_factory=dict)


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


def discover_bundle(log_path: str) -> dict[str, Any]:
    """Find issue-bundle companion files next to a log.

    Recognised names: re2_framework_log.prev.txt, re2_fw_config.txt,
    reframework_revision.txt, probe.json and *metrics*.json sidecars.
    """
    folder = os.path.dirname(os.path.abspath(log_path))
    bundle: dict[str, Any] = {
        "prev_log": None,
        "config": None,
        "revision": None,
        "sidecars": [],
    }
    if not os.path.isdir(folder):
        return bundle
    prev = os.path.join(folder, PREV_LOG_NAME)
    if os.path.isfile(prev) and os.path.abspath(prev) != os.path.abspath(log_path):
        bundle["prev_log"] = prev
    config = os.path.join(folder, FW_CONFIG_NAME)
    if os.path.isfile(config):
        bundle["config"] = config
    revision = os.path.join(folder, REVISION_NAME)
    if os.path.isfile(revision) and os.path.abspath(revision) != os.path.abspath(log_path):
        bundle["revision"] = revision
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        names = []
    for name in names:
        lower = name.lower()
        full = os.path.join(folder, name)
        if not os.path.isfile(full):
            continue
        if lower == "probe.json" or (lower.endswith(".json") and "metrics" in lower):
            bundle["sidecars"].append(full)
    return bundle


def summarize_fw_config(path: str, sanitize: bool = True) -> str:
    """Summarise a REFramework ``re2_fw_config.txt`` (Key=Value lines)."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    settings = 0
    true_count = 0
    enabled_flags: list[str] = []
    for line in lines:
        text = line.strip()
        if not text or text.startswith(("#", ";")) or "=" not in text:
            continue
        key, value = text.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        settings += 1
        if value.lower() == "true":
            true_count += 1
        if key.lower().endswith("_enabled") and value.lower() == "true":
            enabled_flags.append(key[: -len("_enabled")])
    summary = f"{settings} setting(s), {true_count} set to true"
    if enabled_flags:
        shown = ", ".join(enabled_flags[:6])
        more = f" (+{len(enabled_flags) - 6} more)" if len(enabled_flags) > 6 else ""
        summary += f"; enabled flags: {shown}{more}"
    return sanitize_text(summary) if sanitize else summary


def summarize_revision(path: str, sanitize: bool = True) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            stripped = clip_detail(stripped, 160)
            return sanitize_text(stripped) if sanitize else stripped
    return "(empty)"


def summarize_prev_log(current: AnalysisResult, prev: AnalysisResult) -> str:
    """One-line delta between the current log and the previous log in the bundle."""
    parts: list[str] = []
    cur_env, prev_env = current.environment, prev.environment
    if cur_env.commit and prev_env.commit and cur_env.commit != prev_env.commit:
        parts.append(f"REF commit {prev_env.commit[:8]} -> {cur_env.commit[:8]}")
    if current.test_suites or prev.test_suites:
        cur_t, pre_t = test_totals(current.test_suites), test_totals(prev.test_suites)
        parts.append(
            "tests {}/{}/{}/{} -> {}/{}/{}/{}".format(
                pre_t["passed"], pre_t["failed"], pre_t["skipped"], pre_t["pending"],
                cur_t["passed"], cur_t["failed"], cur_t["skipped"], cur_t["pending"],
            )
        )
        before = {
            (c.suite, c.name): c.status
            for s in prev.test_suites for c in s.tests
        }
        after = {
            (c.suite, c.name): c.status
            for s in current.test_suites for c in s.tests
        }
        new_failures = sum(
            1
            for key, status in after.items()
            if status in ("FAIL", "PENDING")
            and before.get(key) in ("PASS", "SKIP", None)
        )
        fixed = sum(
            1
            for key, status in after.items()
            if status == "PASS" and before.get(key) in ("FAIL", "PENDING")
        )
        parts.append(f"new failures {new_failures}, fixed {fixed}")
    parts.append(f"dumps {prev.call_stack_total} -> {current.call_stack_total}")
    prev_action = sum(1 for g in prev.event_groups if not g.is_noise)
    cur_action = sum(1 for g in current.event_groups if not g.is_noise)
    parts.append(f"actionable groups {prev_action} -> {cur_action}")
    parts.append(
        f"global exceptions {len(prev.global_exceptions)} -> {len(current.global_exceptions)}"
    )
    return "; ".join(parts)


def _format_scalar(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        if value.is_integer() and abs(value) < 1e15:
            return str(int(value))
        return f"{value:.6g}"
    return str(value)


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


def _attach_bundle(
    row: MatrixRow,
    log_path: str,
    result: AnalysisResult,
    sanitize: bool,
) -> None:
    bundle = discover_bundle(log_path)
    if bundle["prev_log"]:
        row.prev_log = os.path.basename(bundle["prev_log"])
        try:
            prev = analyze_file(bundle["prev_log"], sanitize=sanitize)
            row.prev_summary = summarize_prev_log(result, prev)
        except (OSError, ValueError) as exc:
            row.prev_summary = "could not be parsed"
            row.warnings.append(f"Previous log {row.prev_log} could not be parsed: {exc}")
    if bundle["config"]:
        row.config_source = os.path.basename(bundle["config"])
        try:
            row.config_summary = summarize_fw_config(bundle["config"], sanitize=sanitize)
        except OSError as exc:
            row.config_summary = "could not be read"
            row.warnings.append(f"Config {row.config_source} could not be read: {exc}")
    if bundle["revision"]:
        row.revision_source = os.path.basename(bundle["revision"])
        try:
            row.revision_summary = summarize_revision(bundle["revision"], sanitize=sanitize)
        except OSError as exc:
            row.revision_summary = "could not be read"
            row.warnings.append(f"Revision file {row.revision_source} could not be read: {exc}")
    sources: list[str] = []
    values: dict[str, str] = {}
    many = len(bundle["sidecars"]) > 1
    for path in bundle["sidecars"]:
        try:
            metrics = load_sidecar(path, sanitize=sanitize)
        except (OSError, ValueError) as exc:
            row.warnings.append(f"Sidecar {os.path.basename(path)} could not be parsed: {exc}")
            continue
        sources.append(metrics.source)
        for key, value in metrics.values.items():
            out_key = f"{metrics.source}:{key}" if many else str(key)
            values[out_key] = _format_scalar(value)
    row.sidecar_source = ", ".join(sources)
    row.sidecar = values


def build_matrix(
    paths: list[str],
    labels: Optional[list[str]] = None,
    sanitize: bool = True,
    auto_dump: bool = True,
    events: Optional[list[WindowsEvent]] = None,
    event_window: float = 5.0,
    auto_bundle: bool = True,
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
        row = _row_from_result(label, log_path, dump_path, result)
        if auto_bundle:
            _attach_bundle(row, log_path, result, sanitize)
        rows.append(row)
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
        if row.prev_log:
            out.append(f"- Previous log (`{row.prev_log}`): {row.prev_summary}")
        if row.config_source:
            out.append(f"- Config (`{row.config_source}`): {row.config_summary}")
        if row.revision_source:
            out.append(f"- Revision (`{row.revision_source}`): {row.revision_summary}")
        if row.sidecar_source:
            items = list(row.sidecar.items())
            shown = ", ".join(f"{key}={value}" for key, value in items[:10])
            more = f" … {len(items) - 10} more key(s) in the JSON output" if len(items) > 10 else ""
            out.append(f"- Sidecar (`{row.sidecar_source}`): {shown}{more}")
        if row.warnings:
            out.append("- Signals:")
            for warning in row.warnings[:8]:
                out.append(f"  - {warning}")
            if len(row.warnings) > 8:
                out.append(f"  - … {len(row.warnings) - 8:,} more in the JSON output")
        if not (
            row.suites
            or row.failing
            or row.crash_dump
            or row.windows_event
            or row.prev_log
            or row.config_source
            or row.revision_source
            or row.sidecar_source
            or row.warnings
        ):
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
        if row.prev_log:
            lines.append(f"  Previous log ({row.prev_log}): {row.prev_summary}")
        if row.config_source:
            lines.append(f"  Config ({row.config_source}): {row.config_summary}")
        if row.revision_source:
            lines.append(f"  Revision ({row.revision_source}): {row.revision_summary}")
        if row.sidecar_source:
            items = list(row.sidecar.items())
            shown = ", ".join(f"{key}={value}" for key, value in items[:8])
            more = f" (+{len(items) - 8} more in the full report)" if len(items) > 8 else ""
            lines.append(f"  Sidecar ({row.sidecar_source}): {shown}{more}")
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
        has_bundle = bool(
            row.prev_log or row.config_source or row.revision_source or row.sidecar_source
        )
        if row.failing or row.crash_dump or row.windows_event or row.warnings or has_bundle:
            parts.append("<ul>")
            for item in row.failing[:12]:
                parts.append(f"<li>{_esc(item)}</li>")
            if len(row.failing) > 12:
                parts.append(f"<li>… {len(row.failing) - 12:,} more in the JSON output</li>")
            if row.crash_dump:
                parts.append(f"<li><b>Crash dump</b>: {_esc(row.crash_dump)}</li>")
            if row.windows_event:
                parts.append(f"<li><b>Windows events</b>: {_esc(row.windows_event)}</li>")
            if row.prev_log:
                parts.append(
                    f"<li><b>Previous log</b> ({_code(row.prev_log)}): {_esc(row.prev_summary)}</li>"
                )
            if row.config_source:
                parts.append(
                    f"<li><b>Config</b> ({_code(row.config_source)}): {_esc(row.config_summary)}</li>"
                )
            if row.revision_source:
                parts.append(
                    f"<li><b>Revision</b> ({_code(row.revision_source)}): {_esc(row.revision_summary)}</li>"
                )
            if row.sidecar_source:
                items = list(row.sidecar.items())
                shown = ", ".join(f"{key}={value}" for key, value in items[:10])
                more = f" … {len(items) - 10} more key(s) in the JSON output" if len(items) > 10 else ""
                parts.append(
                    f"<li><b>Sidecar</b> ({_code(row.sidecar_source)}): {_esc(shown + more)}</li>"
                )
            for warning in row.warnings[:8]:
                parts.append(f"<li><b>Signal</b>: {_esc(warning)}</li>")
            if len(row.warnings) > 8:
                parts.append(f"<li>… {len(row.warnings) - 8:,} more in the JSON output</li>")
            parts.append("</ul>")
        else:
            parts.append('<div class="small">No test suites, crash dump or signals.</div>')
        parts.append("</div>")
    return _page("REFramework run matrix", "\n".join(parts))
