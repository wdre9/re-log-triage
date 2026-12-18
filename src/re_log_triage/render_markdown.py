"""Markdown renderer for triage reports and comparisons."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from . import __version__
from .compare import TEST_CHANGE_LABELS, TEST_CHANGE_ORDER
from .models import (
    DUMP_CATEGORY_LABELS,
    AnalysisResult,
    ComparisonResult,
    CrashDumpInfo,
    EnvironmentInfo,
    FaultGroup,
    TestSuiteResult,
    WindowsEvent,
    test_totals,
)
from .parser import KIND_LABELS, format_hex
from .win_events import describe_event

MD_LIMIT_FRAMES = 10

BLOCK_SIZE_DEFINITION = (
    "Block size definition: physical lines from the Call stack: line up to, but not "
    "including, the terminating Exception thrown in REMethodDefinition::invoke line "
    "or the Attempting to write dump line. Interleaved info/scan lines and blank lines "
    "are included. For other blocks, counting stops at the next Call stack: line or "
    "end of file."
)


def md_code(value: object) -> str:
    """Inline code that survives backticks inside TDB names."""
    text = str(value)
    fence = "``" if "`" in text else "`"
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def md_cell(value: object) -> str:
    text = str(value).replace("|", "\\|").replace("\n", " ")
    return text


def fmt_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "unknown"
    seconds = float(seconds)
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, sec = divmod(int(round(seconds)), 60)
    if minutes < 60:
        return f"{minutes}m {sec}s (" + f"{seconds:.1f}s" + ")"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m {sec}s"


def fmt_delta(value: Optional[float], unit: str = "") -> str:
    if value is None:
        return "—"
    if value == 0:
        return "0"
    sign = "+" if value > 0 else ""
    if float(value).is_integer():
        return f"{sign}{int(value):,}{unit}"
    return f"{sign}{value:g}{unit}"


def fmt_pct(value: Optional[float]) -> str:
    if value is None:
        return "—"
    sign = "+" if value > 0 else ""
    return f"{sign}{value:.1f}%"


def clip_detail(value: str, limit: int = 400) -> str:
    """Collapse whitespace and cap a test detail for readable reports."""
    text = " ".join(str(value).split())
    if len(text) <= limit:
        return text
    return text[: limit - 3].rstrip() + "..."


def _suite_counts(suite: TestSuiteResult) -> str:
    text = (
        f"{suite.passed} passed, {suite.failed} failed, "
        f"{suite.skipped} skipped, {suite.pending} pending"
    )
    if suite.pending_resolved:
        text += f", {suite.pending_resolved} pending resolved"
    return text


def _suite_last_done(suite: TestSuiteResult) -> str:
    if not suite.done_snapshots:
        return "—"
    return f"pass={suite.done_pass} fail={suite.done_fail} skip={suite.done_skip} ({suite.done_snapshots} snapshot(s))"


def _test_status_items(result: AnalysisResult, status: str) -> list[tuple[str, object]]:
    return [
        (suite.suite, case)
        for suite in result.test_suites
        for case in suite.by_status(status)
    ]


def _render_test_suites_md(result: AnalysisResult) -> list[str]:
    totals = test_totals(result.test_suites)
    out: list[str] = []
    out.append("## Test suites")
    out.append("")
    out.append(
        f"rftest output found: {len(result.test_suites)} suite(s), "
        f"**{totals['passed']:,}** passed, **{totals['failed']:,}** failed, "
        f"{totals['skipped']:,} skipped, {totals['pending']:,} pending unresolved"
        + (
            f" ({totals['pending_resolved']:,} pending entr"
            + ("y" if totals["pending_resolved"] == 1 else "ies")
            + " later resolved to PASS)."
            if totals["pending_resolved"]
            else "."
        )
    )
    out.append("")
    out.append(
        "| Suite | Passed | Failed | Skipped | Pending | Pending resolved | Last DONE | Matches DONE |"
    )
    out.append("|---|---:|---:|---:|---:|---:|---|---|")
    for s in result.test_suites:
        match = "—" if s.counts_match_done is None else ("yes" if s.counts_match_done else "no")
        out.append(
            f"| {md_code(s.suite)} | {s.passed:,} | {s.failed:,} | {s.skipped:,} | "
            f"{s.pending:,} | {s.pending_resolved:,} | {_suite_last_done(s)} | {match} |"
        )
    out.append("")
    out.append(
        "Test states are the last outcome logged per test name (pending entries that "
        "were overwritten by a later PASS are counted as pending resolved, not as failures)."
    )
    out.append("")
    for title, status in (
        ("Failed tests", "FAIL"),
        ("Unresolved pending tests", "PENDING"),
        ("Skipped tests", "SKIP"),
    ):
        items = _test_status_items(result, status)
        if not items:
            continue
        out.append(f"**{title} ({len(items):,}):**")
        out.append("")
        for suite_name, case in items[:50]:
            detail = f" — {clip_detail(case.detail)}" if case.detail else ""
            out.append(f"- {md_code(suite_name)}: {md_code(case.name)}{detail}")
        if len(items) > 50:
            out.append(f"- … {len(items) - 50:,} more in the JSON output")
        out.append("")
    return out


def env_ref_text(env: EnvironmentInfo) -> str:
    parts = [f"commit {env.commit or 'unknown'}"]
    if env.tag:
        parts.append(f"tag {env.tag}")
    if env.branch:
        parts.append(f"branch {env.branch}")
    built = " ".join(x for x in (env.build_date, env.build_time) if x)
    if built:
        parts.append(f"built {built}")
    if env.commits_past_tag:
        parts.append(f"{env.commits_past_tag} commits past tag")
    return ", ".join(parts)


def env_game_text(env: EnvironmentInfo) -> str:
    parts = []
    if env.game:
        parts.append(f"game {env.game}")
    if env.tdb_version:
        parts.append(f"TDB {env.tdb_version}")
    if env.os_version:
        parts.append(f"OS Windows {env.os_version}")
    return ", ".join(parts)


def plugins_text(env: EnvironmentInfo) -> str:
    loaded = [p for p in env.plugins if p.status == "loaded"]
    skipped = [p for p in env.plugins if p.status == "skipped"]
    other = [p for p in env.plugins if p.status not in ("loaded", "skipped")]
    parts = [f"{len(loaded)} loaded"]
    if skipped:
        parts.append(f"{len(skipped)} skipped")
    if other:
        parts.append(f"{len(other)} referenced")
    return ", ".join(parts)


def fmt_scalar(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        if value.is_integer() and abs(value) < 1e15:
            return f"{int(value):,}"
        return f"{value:.6g}"
    if isinstance(value, int):
        return f"{value:,}"
    return clip_detail(str(value), 160)


def _dump_category(category: str) -> str:
    return DUMP_CATEGORY_LABELS.get(category, category or "unknown")


def _plain_frame(frame: str) -> str:
    """Plain-text stack frame without characters that Markdown would interpret."""
    return frame.replace("`", "'").replace("*", "")


def _render_windows_events_md(result: AnalysisResult) -> list[str]:
    out: list[str] = ["## Windows events", ""]
    out.append(
        "Matched from the Windows Application event log by time window and application name."
    )
    out.append("")
    for event in result.windows_events:
        if event.provider == ".NET Runtime" and event.event_id == 1026:
            out.append(
                f"- **{event.provider} {event.event_id}** at {md_code(event.timestamp_utc)} — "
                f"application {md_code(event.application)}, CoreCLR {md_code(event.coreclr_version)}, "
                f".NET {md_code(event.dotnet_version)}"
            )
            if event.description:
                out.append(f"  - Description: {event.description}")
            if event.stack:
                out.append(f"  - Managed stack ({len(event.stack)} frame(s)):")
                for frame in event.stack[:16]:
                    out.append(f"    - {md_code(frame)}")
                if len(event.stack) > 16:
                    out.append(f"    - … {len(event.stack) - 16} more frame(s) in the JSON output")
        elif event.provider == "Application Error" and event.event_id == 1000:
            out.append(
                f"- **{event.provider} {event.event_id}** at {md_code(event.timestamp_utc)} — "
                f"application {md_code(event.application)}, faulting module "
                f"{md_code(event.faulting_module)} {md_code(event.module_version)} + "
                f"{md_code(event.fault_offset)}, code {md_code(event.exception_code)}"
            )
            if event.application_path:
                out.append(f"  - Faulting app path: {md_code(event.application_path)}")
        else:
            suffix = f" — {clip_detail(event.summary, 200)}" if event.summary else ""
            out.append(
                f"- **{event.provider} {event.event_id}** at {md_code(event.timestamp_utc)}{suffix}"
            )
    out.append("")
    return out


def _render_windows_events_summary(result: AnalysisResult) -> list[str]:
    lines = ["", f"Windows events: {len(result.windows_events)} matched"]
    for event in result.windows_events:
        lines.append("  " + describe_event(event).replace("`", "'"))
        if event.stack:
            for frame in event.stack[:8]:
                lines.append(f"    at {_plain_frame(frame)}")
            if len(event.stack) > 8:
                lines.append(f"    ... {len(event.stack) - 8} more frame(s) in the full report")
    return lines


def _render_environment_md(result: AnalysisResult) -> list[str]:
    env = result.environment
    out: list[str] = ["## Environment", ""]
    out.append(f"- REFramework: {env_ref_text(env)}")
    game_bits = []
    if env.game:
        game_bits.append(md_code(env.game))
    if env.game_module_base:
        game_bits.append(f"module base {md_code(env.game_module_base)}")
    if env.game_module_size:
        game_bits.append(f"size {md_code(env.game_module_size)}")
    if game_bits:
        out.append("- Game: " + ", ".join(game_bits))
    if env.game_path:
        out.append(f"- Game path: {md_code(env.game_path)}")
    if env.tdb_version:
        out.append(f"- TDB version: {md_code(env.tdb_version)}")
    if env.os_version:
        out.append(f"- OS: Windows {md_code(env.os_version)}")
    if env.plugins:
        out.append(f"- Plugins: {plugins_text(env)}")
        out.append("")
        out.append("| Plugin | Status | Required version | Detail |")
        out.append("|---|---|---|---|")
        for p in env.plugins:
            detail = p.detail or (p.path if p.status == "skipped" else "")
            version = md_code(p.required_version) if p.required_version else "—"
            out.append(
                f"| {md_code(p.name)} | {p.status} | {version} | "
                f"{md_cell(md_code(detail)) if detail else '—'} |"
            )
        out.append("")
    else:
        out.append("- Plugins: none recorded")
    if result.scripts:
        out.append(f"- Scripts: {len(result.scripts):,} path(s) seen (see Scripts observed)")
    out.append("")
    return out


def _render_crash_dump_md(dump: CrashDumpInfo) -> list[str]:
    out: list[str] = ["## Crash dump", ""]
    out.append(
        f"- File: {md_code(dump.source_name)} ({dump.size_bytes:,} bytes, "
        f"SHA-256 {md_code(dump.sha256)})"
    )
    meta_bits = []
    if dump.processor_arch:
        meta_bits.append(dump.processor_arch)
    if dump.os_version:
        meta_bits.append(f"Windows {dump.os_version}")
    meta_bits.append(f"{dump.module_count:,} module(s)")
    out.append("- Dump: " + ", ".join(meta_bits))
    if dump.exception_address:
        exc = f"- Exception: {md_code('0x' + dump.exception_code)}"
        if dump.exception_kind and dump.exception_kind != dump.exception_code:
            exc += f" — {dump.exception_kind}"
        exc += f" at {md_code('0x' + dump.exception_address)}"
        if dump.exception_thread_id is not None:
            exc += f" (thread {dump.exception_thread_id})"
        if dump.exception_access_address:
            exc += f"; data address {md_code(dump.exception_access_address)}"
        out.append(exc)
        if dump.exception_parameters:
            out.append(
                "- Exception parameters: "
                + ", ".join(
                    f"#{i} {md_code(value)}"
                    for i, value in enumerate(dump.exception_parameters, start=1)
                )
            )
        if dump.faulting_module:
            out.append(
                f"- Faulting module: {md_code(dump.faulting_module)} + "
                f"{md_code(dump.faulting_module_offset)} — {_dump_category(dump.faulting_category)}"
            )
            out.append(
                f"- Faulting module path: {md_code(dump.faulting_module_path)}"
            )
        elif dump.faulting_category == "unmapped":
            out.append(
                "- Faulting module: address is not inside any loaded module "
                "(bad pointer, JIT code or unmapped memory)"
            )
    else:
        out.append("- Exception: the dump has no exception stream")
    if dump.log_note:
        out.append(f"- Log cross-check: {dump.log_note}")
    if dump.registers:
        out.append(
            "- Registers (crashing thread context): "
            + ", ".join(f"{name.upper()} {md_code(value)}" for name, value in dump.registers.items())
        )
        if dump.context_note:
            out.append(f"- Context note: {dump.context_note}")
    if dump.plugins:
        out.append(
            "- Plugins loaded at crash: "
            + ", ".join(md_code(name) for name in dump.plugins)
        )
    sw = dump.stackwalk
    if sw is not None:
        crash_bits = []
        if sw.crash_type:
            crash_bits.append(md_code(sw.crash_type))
        if sw.crash_address:
            crash_bits.append(f"at {md_code(sw.crash_address)}")
        crash_suffix = (" (" + " ".join(crash_bits) + ")") if crash_bits else ""
        out.append("")
        out.append(
            f"**Stackwalk ({md_code(sw.source)}):** {len(sw.frames)} frame(s) on the crashing "
            f"thread{crash_suffix}; symbols loaded for {sw.loaded_symbols}/{sw.module_count} module(s)."
        )
        if sw.frames:
            out.append("")
            out.append("| # | Module | Offset | Function | Trust |")
            out.append("|---:|---|---|---|---|")
            for frame in sw.frames[:16]:
                out.append(
                    f"| {frame.index} | {md_code(frame.module) if frame.module else '—'} | "
                    f"{md_code(frame.module_offset) if frame.module_offset else '—'} | "
                    f"{md_code(frame.function) if frame.function else '—'} | {frame.trust or '—'} |"
                )
            if len(sw.frames) > 16:
                out.append(f"| … | | | {len(sw.frames) - 16} more frame(s) in the JSON output | |")
    if dump.stack_candidates:
        out.append("")
        out.append(
            f"**Stack scan candidates ({len(dump.stack_candidates)}):** {dump.stack_scan_note}"
        )
        out.append("")
        out.append("| Stack offset | Value | Module | Module offset | Category |")
        out.append("|---|---|---|---|---|")
        for c in dump.stack_candidates[:16]:
            out.append(
                f"| {md_code(c.stack_offset)} | {md_code(c.value)} | {md_code(c.module)} | "
                f"{md_code(c.module_offset)} | {_dump_category(c.category)} |"
            )
        if len(dump.stack_candidates) > 16:
            out.append(
                f"| … | | | {len(dump.stack_candidates) - 16} more candidate(s) in the JSON output | |"
            )
    if dump.non_system_modules:
        out.append("")
        out.append(
            f"Non-system modules loaded at crash ({len(dump.non_system_modules):,}):"
        )
        out.append("")
        out.append("| Module | Category | Base | Size | Path |")
        out.append("|---|---|---|---:|---|")
        for m in dump.non_system_modules[:40]:
            out.append(
                f"| {md_code(m.name)} | {_dump_category(m.category)} | "
                f"{md_code(m.base)} | {m.size:,} | {md_cell(md_code(m.path))} |"
            )
        if len(dump.non_system_modules) > 40:
            out.append(
                f"| … | | | | {len(dump.non_system_modules) - 40:,} more in the JSON output |"
            )
    out.append("")
    return out


def _render_event_digest_md(result: AnalysisResult) -> list[str]:
    actionable = [g for g in result.event_groups if not g.is_noise]
    noise = [g for g in result.event_groups if g.is_noise]
    out: list[str] = ["## Error and warning digest", ""]
    out.append(
        f"{len(actionable):,} actionable group(s) "
        f"({sum(g.count for g in actionable):,} line(s)); "
        f"{len(noise):,} known-noise group(s) "
        f"({sum(g.count for g in noise):,} line(s))."
    )
    out.append("")
    out.append(
        "Errors and warnings outside register dumps, invoke errors, managed "
        "exceptions and test results, grouped by component and message pattern "
        "(addresses are replaced with 0xADDR and numbers with N)."
    )
    out.append("")
    if actionable:
        out.append(f"**Actionable groups ({len(actionable):,}):**")
        out.append("")
        out.append("| Lines | Level | Component | Example | Last seen |")
        out.append("|---:|---|---|---|---|")
        for g in actionable[:30]:
            out.append(
                f"| {g.count:,} | {g.level} | {md_code(g.component)} | "
                f"{md_cell(md_code(clip_detail(g.example, 220)))} | "
                f"{g.last_seen or 'unknown'} |"
            )
        if len(actionable) > 30:
            out.append(
                f"| … | | | {len(actionable) - 30:,} more group(s) in the JSON output | |"
            )
        out.append("")
    else:
        out.append("No actionable error or warning lines were found.")
        out.append("")
    if noise:
        out.append(
            f"**Known noise ({len(noise):,} group(s), "
            f"{sum(g.count for g in noise):,} line(s)):**"
        )
        out.append("")
        for g in noise:
            out.append(
                f"- {md_code(g.component)}: {md_code(g.signature)} × {g.count:,} ({g.level})"
            )
        out.append("")
    return out


def _render_sidecar_md(result: AnalysisResult) -> list[str]:
    out: list[str] = ["## Sidecar metrics", ""]
    for sm in result.sidecar:
        out.append(f"### {md_code(sm.source)}")
        out.append("")
        if sm.values:
            out.append("| Key | Value |")
            out.append("|---|---|")
            for key, value in sm.values.items():
                out.append(f"| {md_code(key)} | {md_cell(fmt_scalar(value))} |")
            out.append("")
        else:
            out.append("No scalar values were found in this file.")
            out.append("")
        notes = []
        if sm.truncated:
            notes.append("truncated to the first scalar entries")
        if sm.skipped:
            notes.append(f"{sm.skipped:,} large/unflattenable item(s) skipped")
        if notes:
            out.append("Note: " + "; ".join(notes) + ".")
            out.append("")
    return out


def _group_kind(kind: str) -> str:
    return KIND_LABELS.get(kind, kind)


def _register_summary(registers: dict[str, str]) -> str:
    order = ["RIP", "RSP", "RCX", "RDX", "R8", "R9", "RAX", "RBX", "RBP", "RSI", "RDI"]
    parts = [f"{k}={format_hex(registers[k]) if k.startswith('RIP') else registers[k]}" for k in order if k in registers]
    if not parts:
        return "no register lines found"
    return " ".join(md_code(p) for p in parts)


def _render_group_details(g: FaultGroup, index: int) -> list[str]:
    lines = [
        f"### {index}. {md_code(g.method)} — {g.count:,} dump(s)",
        "",
        f"- Kind: {_group_kind(g.kind)}",
        f"- Faulting RIP: {md_code(format_hex(g.rip))}",
        f"- First / last seen: {g.first_seen or 'unknown'} → {g.last_seen or 'unknown'}",
        f"- Block size: {g.avg_block_lines:g} lines on average ({g.min_block_lines}–{g.max_block_lines})",
        f"- Registers at fault: {_register_summary(g.registers)}",
    ]
    if g.sample_frames:
        lines.append("- Sample stack (first occurrence):")
        lines.append("")
        lines.append("```text")
        lines.extend(g.sample_frames[:MD_LIMIT_FRAMES])
        lines.append("```")
    lines.append("")
    return lines


def render_analysis_markdown(result: AnalysisResult) -> str:
    m = result.meta
    total = result.call_stack_total
    out: list[str] = []
    out.append("# REFramework Log Triage Report")
    out.append("")
    out.append(
        f"Generated by re-log-triage {__version__} at "
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"
    )
    out.append("")
    out.append("## Source")
    out.append("")
    out.append(f"- File: {md_code(m.source_name)}")
    out.append(f"- Size: {m.size_bytes:,} bytes")
    out.append(f"- SHA-256: {md_code(m.sha256)}")
    out.append(
        f"- Lines: {m.total_lines:,} total, {m.non_empty_lines:,} non-empty "
        f"({m.total_lines - m.non_empty_lines:,} blank)"
    )
    out.append(
        f"- Session: {m.first_timestamp or 'unknown'} → {m.last_timestamp or 'unknown'} "
        f"({fmt_duration(m.duration_seconds)})"
    )
    level_text = ", ".join(f"{k}={v:,}" for k, v in m.level_counts.items()) or "none"
    out.append(f"- Log levels: {level_text}")
    out.append("")
    if result.environment.has_data():
        out.extend(_render_environment_md(result))
    out.append("## Summary")
    out.append("")
    invoke_dumps = result.kind_counts.get("invoke", 0)
    global_dumps = result.kind_counts.get("global_crash", 0)
    other_dumps = result.kind_counts.get("other", 0)
    out.append(
        f"- Call stack dumps: **{total:,}** (invoke/translator: {invoke_dumps:,}, "
        f"global crash: {global_dumps:,}, other: {other_dumps:,})"
    )
    if result.avg_invoke_block_lines is not None:
        out.append(
            f"- Invoke dump block size: {result.avg_invoke_block_lines:g} lines on average, "
            f"median {result.median_invoke_block_lines:g}"
        )
    out.append(
        f"- Invoke errors: {result.invoke_errors:,}; suppressed repeat lines: "
        f"{result.suppressed_total:,}; managed exceptions: {result.managed_exceptions:,}"
    )
    out.append(f"- Unique fault groups: {len(result.fault_groups):,}")
    if m.info_line_count:
        out.append(
            f"- Info lines: {m.info_line_count:,} (first {m.first_info_timestamp}, "
            f"last {m.last_info_timestamp})"
        )
    if result.test_suites:
        totals = test_totals(result.test_suites)
        out.append(
            f"- Test suites: {len(result.test_suites)} suite(s) — "
            f"{totals['passed']:,} passed, {totals['failed']:,} failed, "
            f"{totals['skipped']:,} skipped, {totals['pending']:,} pending unresolved"
        )
    if result.event_groups:
        actionable = [g for g in result.event_groups if not g.is_noise]
        noise = [g for g in result.event_groups if g.is_noise]
        out.append(
            f"- Error/warning digest: {len(actionable):,} actionable group(s) "
            f"({sum(g.count for g in actionable):,} line(s)), {len(noise):,} known-noise "
            f"group(s) ({sum(g.count for g in noise):,} line(s))"
        )
    out.append("")
    if result.warnings:
        out.append("## Signals")
        out.append("")
        for warning in result.warnings:
            out.append(f"- {warning}")
        out.append("")

    if result.windows_events:
        out.extend(_render_windows_events_md(result))

    if result.crash_dump:
        out.extend(_render_crash_dump_md(result.crash_dump))

    if result.test_suites:
        out.extend(_render_test_suites_md(result))

    if result.event_groups:
        out.extend(_render_event_digest_md(result))

    if result.sidecar:
        out.extend(_render_sidecar_md(result))

    out.append("## Fault groups")
    out.append("")
    if result.fault_groups:
        out.append(
            "| Dumps | Share | Kind | Faulting RIP | Method (TDB or top frame) | Avg lines | First seen | Last seen |"
        )
        out.append("|---:|---:|---|---|---|---:|---|---|")
        for g in result.fault_groups:
            share = f"{g.count / total * 100:.1f}%" if total else "—"
            out.append(
                f"| {g.count:,} | {share} | {_group_kind(g.kind)} | "
                f"{md_code(format_hex(g.rip))} | {md_code(g.method)} | "
                f"{g.avg_block_lines:g} | {g.first_seen or 'unknown'} | "
                f"{g.last_seen or 'unknown'} |"
            )
        out.append("")
        out.append(BLOCK_SIZE_DEFINITION)
        out.append("")
    else:
        out.append("No Call stack dumps were found.")
        out.append("")

    if result.global_exceptions:
        out.append("## Global unhandled exceptions")
        out.append("")
        out.append("| Timestamp | Exception code | RIP | Method (TDB or top frame) |")
        out.append("|---|---|---|---|")
        for e in result.global_exceptions:
            out.append(
                f"| {e.timestamp or 'unknown'} | {md_code(format_hex(e.code))} | "
                f"{md_code(format_hex(e.rip))} | {md_code(e.method)} |"
            )
        out.append("")

    if result.global_exceptions or result.suppressed_repeats or result.managed_exception_types:
        out.append("## Managed exceptions and suppression")
        out.append("")
        if result.managed_exception_types:
            out.append("Managed exceptions by type:")
            out.append("")
            for name, count in result.managed_exception_types.items():
                out.append(f"- {md_code(name)}: {count:,}")
            out.append("")
        if result.global_exceptions:
            out.append(
                "- Global unhandled exceptions: "
                + ", ".join(
                    f"{md_code(format_hex(e.code))} at {md_code(format_hex(e.rip))} "
                    f"({e.timestamp})"
                    for e in result.global_exceptions
                )
            )
            out.append("")
        if result.suppressed_repeats:
            out.append("Suppressed duplicate dumps by RIP:")
            out.append("")
            out.append("| Suppressed lines | Faulting RIP | First seen | Last seen |")
            out.append("|---:|---|---|---|")
            for s in result.suppressed_repeats:
                out.append(
                    f"| {s.count:,} | {md_code(format_hex(s.rip))} | "
                    f"{s.first_seen or 'unknown'} | {s.last_seen or 'unknown'} |"
                )
            out.append("")

    if result.invoke_error_methods:
        out.append("## Invoke error methods")
        out.append("")
        out.append("| Invoke errors | Method |")
        out.append("|---:|---|")
        for name, count in list(result.invoke_error_methods.items())[:25]:
            out.append(f"| {count:,} | {md_code(name)} |")
        if len(result.invoke_error_methods) > 25:
            out.append(f"| … | {len(result.invoke_error_methods) - 25} more method(s) |")
        out.append("")

    if result.scripts:
        out.append("## Scripts observed")
        out.append("")
        out.append("| Loads | First seen | Last seen | Path |")
        out.append("|---:|---|---|---|")
        for s in result.scripts:
            out.append(
                f"| {s.loads} | {s.first_seen or 'unknown'} | {s.last_seen or 'unknown'} | "
                f"{md_cell(md_code(s.path))} |"
            )
        out.append("")

    if result.fault_groups:
        out.append("## Fault details")
        out.append("")
        for i, g in enumerate(result.fault_groups, 1):
            out.extend(_render_group_details(g, i))

    return "\n".join(out).rstrip() + "\n"


def render_comparison_markdown(cmp: ComparisonResult) -> str:
    b, a = cmp.before, cmp.after
    out: list[str] = []
    out.append("# REFramework Log Comparison")
    out.append("")
    out.append(
        f"Generated by re-log-triage {__version__} at "
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"
    )
    out.append("")
    out.append("## Files")
    out.append("")
    out.append(
        f"- Before: {md_code(b.meta.source_name)} — {b.meta.total_lines:,} lines, "
        f"{b.meta.first_timestamp or '?'} → {b.meta.last_timestamp or '?'}"
    )
    out.append(
        f"- After: {md_code(a.meta.source_name)} — {a.meta.total_lines:,} lines, "
        f"{a.meta.first_timestamp or '?'} → {a.meta.last_timestamp or '?'}"
    )
    for label, res in (("Before", b), ("After", a)):
        if res.environment.has_data():
            env = res.environment
            bits = [x for x in (env_ref_text(env), env_game_text(env)) if x]
            out.append(f"- {label} environment: " + "; ".join(bits))
    out.append("")
    out.append("## Metrics")
    out.append("")
    out.append("| Metric | Before | After | Delta | Change |")
    out.append("|---|---:|---:|---:|---:|")
    for row in cmp.metrics:
        bv = "—" if row.before is None else (f"{row.before:,.0f}" if float(row.before).is_integer() else f"{row.before:g}")
        av = "—" if row.after is None else (f"{row.after:,.0f}" if float(row.after).is_integer() else f"{row.after:g}")
        unit = row.unit
        if unit and (row.before is not None or row.after is not None):
            bv += f" {unit}"
            av += f" {unit}"
        out.append(
            f"| {row.label} | {bv} | {av} | {fmt_delta(row.delta, (' ' + unit) if unit else '')} | "
            f"{fmt_pct(row.delta_pct)} |"
        )
    out.append("")
    if cmp.sidecar_deltas:
        out.append("## Sidecar metrics: before vs after")
        out.append("")
        out.append("| Metric | Before | After | Delta | Change |")
        out.append("|---|---:|---:|---:|---:|")
        for row in cmp.sidecar_deltas:
            bv = "—" if row.before is None else fmt_scalar(row.before)
            av = "—" if row.after is None else fmt_scalar(row.after)
            out.append(
                f"| {md_code(row.label)} | {bv} | {av} | {fmt_delta(row.delta)} | "
                f"{fmt_pct(row.delta_pct)} |"
            )
        out.append("")
    if b.test_suites or a.test_suites:
        out.append("## Test results: before vs after")
        out.append("")
        bmap = {s.suite: s for s in b.test_suites}
        amap = {s.suite: s for s in a.test_suites}
        suite_names = list(bmap.keys()) + [n for n in amap.keys() if n not in bmap]
        out.append("| Suite | Before | After |")
        out.append("|---|---|---|")
        for name in suite_names:
            bs = bmap.get(name)
            as_ = amap.get(name)
            out.append(
                f"| {md_code(name)} | {_suite_counts(bs) if bs else '—'} | "
                f"{_suite_counts(as_) if as_ else '—'} |"
            )
        out.append("")
        if cmp.test_changes:
            out.append("### Test changes")
            out.append("")
            for change in TEST_CHANGE_ORDER:
                items = [c for c in cmp.test_changes if c.change == change]
                if not items:
                    continue
                out.append(f"**{TEST_CHANGE_LABELS[change]} ({len(items):,}):**")
                out.append("")
                for c in items:
                    line = f"- {md_code(c.suite)}: {md_code(c.name)}"
                    if c.change in ("still_failing", "skipped"):
                        line += f" ({c.before} → {c.after})"
                        if c.after_detail:
                            line += f" — {clip_detail(c.after_detail)}"
                    out.append(line)
                out.append("")
        else:
            out.append("No per-test status changes.")
            out.append("")
    out.append("## Fault groups: before vs after")
    out.append("")
    if cmp.groups:
        out.append("| Kind | Faulting RIP | Method (TDB or top frame) | Before | After | Delta |")
        out.append("|---|---|---|---:|---:|---:|")
        for g in cmp.groups:
            out.append(
                f"| {_group_kind(g.kind)} | {md_code(format_hex(g.rip))} | {md_code(g.method)} | "
                f"{g.before:,} | {g.after:,} | {fmt_delta(g.delta)} |"
            )
        out.append("")
    else:
        out.append("No fault groups in either log.")
        out.append("")
    if cmp.new_groups or cmp.removed_groups:
        out.append("### New or disappeared groups")
        out.append("")
        for g in cmp.new_groups:
            out.append(f"- New after: {md_code(g.method)} ({_group_kind(g.kind)}, {md_code(format_hex(g.rip))}) × {g.after:,}")
        for g in cmp.removed_groups:
            out.append(f"- Only before: {md_code(g.method)} ({_group_kind(g.kind)}, {md_code(format_hex(g.rip))}) × {g.before:,}")
        out.append("")
    if b.warnings or a.warnings:
        out.append("## Signals")
        out.append("")
        for label, res in (("Before", b), ("After", a)):
            for w in res.warnings:
                out.append(f"- {label}: {w}")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def _summary_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "unknown"
    seconds = float(seconds)
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, sec = divmod(int(round(seconds)), 60)
    if minutes < 60:
        return f"{minutes}m {sec}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m {sec}s"


def _render_crash_dump_summary(dump: CrashDumpInfo) -> list[str]:
    lines = ["", "Crash dump:"]
    lines.append(
        f"  File: {dump.source_name} ({dump.size_bytes:,} bytes, SHA-256 {dump.sha256})"
    )
    bits = []
    if dump.processor_arch:
        bits.append(dump.processor_arch)
    if dump.os_version:
        bits.append(f"Windows {dump.os_version}")
    bits.append(f"{dump.module_count:,} module(s)")
    lines.append("  Dump: " + ", ".join(bits))
    if dump.exception_address:
        exc = f"  Exception: 0x{dump.exception_code}"
        if dump.exception_kind:
            exc += f" — {dump.exception_kind}"
        exc += f" at 0x{dump.exception_address}"
        if dump.exception_thread_id is not None:
            exc += f" (thread {dump.exception_thread_id})"
        if dump.exception_access_address:
            exc += f", data address {dump.exception_access_address}"
        lines.append(exc)
        if dump.exception_parameters:
            lines.append(
                "  Exception parameters: "
                + ", ".join(
                    f"param {i} {value}"
                    for i, value in enumerate(dump.exception_parameters, start=1)
                )
            )
        if dump.faulting_module:
            lines.append(
                f"  Faulting module: {dump.faulting_module} + {dump.faulting_module_offset} "
                f"({_dump_category(dump.faulting_category)})"
            )
            lines.append(f"  Faulting module path: {dump.faulting_module_path}")
        elif dump.faulting_category == "unmapped":
            lines.append("  Faulting module: address is not inside any loaded module")
    else:
        lines.append("  Exception: the dump has no exception stream")
    if dump.log_note:
        lines.append(f"  Log cross-check: {dump.log_note}")
    if dump.registers:
        key_regs = ["rip", "rsp", "rbp", "rax", "rcx", "rdx", "rsi", "rdi"]
        shown = [f"{name.upper()} {dump.registers[name]}" for name in key_regs if name in dump.registers]
        more = len(dump.registers) - len(shown)
        lines.append(
            "  Registers: " + " ".join(shown) + (f" (+{more} in the full report)" if more > 0 else "")
        )
        if dump.context_note:
            lines.append(f"  Context note: {dump.context_note}")
    if dump.plugins:
        lines.append("  Plugins loaded at crash: " + ", ".join(dump.plugins))
    sw = dump.stackwalk
    if sw is not None:
        bits = [f"{len(sw.frames)} frame(s)"]
        if sw.crash_type:
            bits.append(sw.crash_type)
        if sw.crash_address:
            bits.append(f"at {sw.crash_address}")
        lines.append(
            f"  Stackwalk: {', '.join(bits)} ({sw.loaded_symbols}/{sw.module_count} module(s) with symbols)"
        )
        for frame in sw.frames[:8]:
            label = frame.function or f"{frame.module or '?'} + {frame.module_offset or '?'}"
            label = _plain_frame(label)
            mod = f" [{frame.module} + {frame.module_offset}]" if frame.function and frame.module else ""
            lines.append(f"    frame {frame.index}: {label}{mod} ({frame.trust or '?'})")
        if len(sw.frames) > 8:
            lines.append(f"    ... {len(sw.frames) - 8} more frame(s) in the full report")
    if dump.stack_candidates:
        lines.append(
            f"  Stack scan: {len(dump.stack_candidates)} candidate(s) from stack memory "
            f"({dump.stack_scan_note})"
        )
        for c in dump.stack_candidates[:6]:
            lines.append(
                f"    {c.stack_offset} from RSP: {c.module} + {c.module_offset} "
                f"({_dump_category(c.category)})"
            )
        if len(dump.stack_candidates) > 6:
            lines.append(
                f"    ... {len(dump.stack_candidates) - 6} more candidate(s) in the full report"
            )
    if dump.non_system_modules:
        grouped: dict[str, list[str]] = {}
        for module in dump.non_system_modules:
            grouped.setdefault(module.category, []).append(module.name)
        parts = []
        for category, names in grouped.items():
            text = f"{_dump_category(category)} {len(names)}: " + ", ".join(names[:8])
            if len(names) > 8:
                text += " ..."
            parts.append(text)
        lines.append("  Non-system modules: " + "; ".join(parts))
    return lines


def _render_event_digest_summary(result: AnalysisResult) -> list[str]:
    actionable = [g for g in result.event_groups if not g.is_noise]
    noise = [g for g in result.event_groups if g.is_noise]
    lines = [
        "",
        f"Error/warning digest: {len(actionable):,} actionable group(s), "
        f"{sum(g.count for g in actionable):,} line(s); {len(noise):,} known-noise "
        f"group(s), {sum(g.count for g in noise):,} line(s)",
    ]
    if actionable:
        lines.append("  Top actionable groups:")
        for g in actionable[:8]:
            lines.append(
                f"    {g.count}x [{g.level}] {g.component}: "
                f"{clip_detail(g.signature, 120)} (last {g.last_seen or 'unknown'})"
            )
        if len(actionable) > 8:
            lines.append(f"    ... {len(actionable) - 8:,} more in the full report")
    if noise:
        summary = "; ".join(
            f"{g.component}: {clip_detail(g.signature, 70)} x{g.count}"
            for g in noise[:4]
        )
        if len(noise) > 4:
            summary += f"; ... {len(noise) - 4:,} more"
        lines.append("  Known noise: " + summary)
    return lines


def _render_sidecar_summary(result: AnalysisResult) -> list[str]:
    lines = ["", "Sidecar metrics:"]
    for sm in result.sidecar:
        lines.append(f"  {sm.source}:")
        items = list(sm.values.items())
        for key, value in items[:30]:
            lines.append(f"    {key}: {fmt_scalar(value)}")
        if len(items) > 30:
            lines.append(f"    ... {len(items) - 30:,} more in the full report")
        if sm.truncated or sm.skipped:
            lines.append(f"    (truncated={sm.truncated}, skipped={sm.skipped})")
    return lines


def render_analysis_summary(result: AnalysisResult) -> str:
    """Return a plain-text evidence card without Markdown symbols.

    The text is meant to be pasted into issue comments or PR descriptions
    without introducing headings, bullets, bold markers, or backticks.
    """
    m = result.meta
    total = result.call_stack_total
    lines: list[str] = []
    lines.append("REFramework log triage summary")
    lines.append("")
    lines.append(f"File: {m.source_name}")
    lines.append(f"SHA-256: {m.sha256}")
    lines.append(
        f"Lines: {m.total_lines:,} total, {m.non_empty_lines:,} non-empty, "
        f"{m.total_lines - m.non_empty_lines:,} blank"
    )
    if m.first_timestamp or m.last_timestamp:
        lines.append(
            f"Session: {m.first_timestamp or 'unknown'} to {m.last_timestamp or 'unknown'} "
            f"({_summary_duration(m.duration_seconds)})"
        )
    env = result.environment
    if env.has_data():
        env_bits = env_ref_text(env)
        game_bits = env_game_text(env)
        if game_bits:
            env_bits += "; " + game_bits
        lines.append(f"Environment: {env_bits}")
        if env.game_path:
            lines.append(f"  Game path: {env.game_path}")
        loaded = [p for p in env.plugins if p.status == "loaded"]
        skipped = [p for p in env.plugins if p.status == "skipped"]
        other = [p for p in env.plugins if p.status not in ("loaded", "skipped")]
        if env.plugins:
            plugin_line = f"Plugins: {len(loaded)} loaded"
            if loaded:
                names = ", ".join(p.name for p in loaded[:10])
                if len(loaded) > 10:
                    names += f", ... {len(loaded) - 10} more"
                plugin_line += f" ({names})"
            plugin_line += f", {len(skipped)} skipped"
            if other:
                plugin_line += f", {len(other)} referenced"
            lines.append(plugin_line)
            for p in skipped[:10]:
                lines.append(f"  skipped {p.name}: {p.detail or 'no reason logged'}")
        else:
            lines.append("Plugins: none recorded")
    lines.append(
        f"Call stack dumps: {total:,} total "
        f"({result.kind_counts.get('invoke', 0):,} invoke/translator, "
        f"{result.kind_counts.get('global_crash', 0):,} global crash, "
        f"{result.kind_counts.get('other', 0):,} other)"
    )
    if result.avg_invoke_block_lines is not None:
        lines.append(
            f"Invoke dump block size: {result.avg_invoke_block_lines:g} lines average, "
            f"{result.median_invoke_block_lines:g} median"
        )
    exc = f"managed exceptions: {result.managed_exceptions:,}"
    if result.managed_exception_types:
        top_types = list(result.managed_exception_types.items())[:5]
        exc += " (" + ", ".join(f"{name} {count:,}" for name, count in top_types) + ")"
    lines.append(
        f"Invoke errors: {result.invoke_errors:,}; suppressed repeat lines: "
        f"{result.suppressed_total:,}; {exc}"
    )
    lines.append(f"Unique fault groups: {len(result.fault_groups):,}")
    if result.test_suites:
        totals = test_totals(result.test_suites)
        lines.append(
            f"Test suites: {len(result.test_suites)} suite(s), {totals['passed']:,} passed, "
            f"{totals['failed']:,} failed, {totals['skipped']:,} skipped, "
            f"{totals['pending']:,} pending unresolved"
        )
        for s in result.test_suites:
            lines.append(f"  {s.suite}: {_suite_counts(s)}")
        for label, status in (
            ("Failed tests", "FAIL"),
            ("Unresolved pending tests", "PENDING"),
            ("Skipped tests", "SKIP"),
        ):
            items = _test_status_items(result, status)
            if not items:
                continue
            lines.append(f"  {label} ({len(items):,}):")
            for suite_name, case in items[:20]:
                detail = f" -- {clip_detail(case.detail)}" if case.detail else ""
                lines.append(f"    {suite_name}: {case.name}{detail}")
            if len(items) > 20:
                lines.append(f"    ... {len(items) - 20:,} more in the full report")
    if result.crash_dump:
        lines.extend(_render_crash_dump_summary(result.crash_dump))
    if result.windows_events:
        lines.extend(_render_windows_events_summary(result))
    if result.event_groups:
        lines.extend(_render_event_digest_summary(result))
    if result.sidecar:
        lines.extend(_render_sidecar_summary(result))
    if result.fault_groups:
        lines.append("")
        lines.append("Fault groups:")
        for g in result.fault_groups[:12]:
            noun = "dump" if g.count == 1 else "dumps"
            lines.append(
                f"  {g.count:,} {noun}: {_group_kind(g.kind)}, RIP "
                f"{format_hex(g.rip)}, method {g.method}"
            )
        if len(result.fault_groups) > 12:
            lines.append(f"  ... {len(result.fault_groups) - 12} more group(s) in the full report")
    if result.global_exceptions:
        lines.append("")
        lines.append("Global unhandled exceptions:")
        for e in result.global_exceptions[:5]:
            lines.append(
                f"  {e.timestamp or 'unknown'}: {format_hex(e.code)} at RIP "
                f"{format_hex(e.rip)}, method {e.method}"
            )
    if result.warnings:
        lines.append("")
        lines.append("Signals:")
        for warning in result.warnings:
            lines.append(f"  {warning}")
    lines.append("")
    lines.append(BLOCK_SIZE_DEFINITION)
    # Backticks appear inside .NET generic names (Dictionary`2); a lone backtick
    # would start a code span when the card is pasted into Markdown.
    return "\n".join(lines).rstrip().replace("`", "'") + "\n"


def render_comparison_summary(cmp: ComparisonResult) -> str:
    """Return a plain-text before/after summary without Markdown symbols."""
    b, a = cmp.before, cmp.after
    lines: list[str] = []
    lines.append("REFramework log comparison summary")
    lines.append("")
    lines.append(
        f"Before: {b.meta.source_name} ({b.meta.total_lines:,} total lines, "
        f"{b.meta.non_empty_lines:,} non-empty)"
    )
    lines.append(
        f"After: {a.meta.source_name} ({a.meta.total_lines:,} total lines, "
        f"{a.meta.non_empty_lines:,} non-empty)"
    )
    lines.append("")
    lines.append("Metrics:")
    for row in cmp.metrics:
        unit = row.unit
        bv = "n/a" if row.before is None else f"{row.before:,.0f}" if float(row.before).is_integer() else f"{row.before:g}"
        av = "n/a" if row.after is None else f"{row.after:,.0f}" if float(row.after).is_integer() else f"{row.after:g}"
        if unit:
            bv += f" {unit}"
            av += f" {unit}"
        change = ""
        if row.delta is not None:
            change = f" ({fmt_delta(row.delta, (' ' + unit) if unit else '')}"
            if row.delta_pct is not None:
                change += f", {fmt_pct(row.delta_pct)}"
            change += ")"
        lines.append(f"  {row.label}: {bv} to {av}{change}")
    if cmp.sidecar_deltas:
        lines.append("")
        lines.append("Sidecar metrics:")
        for row in cmp.sidecar_deltas:
            bv = "n/a" if row.before is None else fmt_scalar(row.before)
            av = "n/a" if row.after is None else fmt_scalar(row.after)
            change = ""
            if row.delta is not None:
                change = f" ({fmt_delta(row.delta)}"
                if row.delta_pct is not None:
                    change += f", {fmt_pct(row.delta_pct)}"
                change += ")"
            lines.append(f"  {row.label}: {bv} to {av}{change}")
    if b.test_suites or a.test_suites:
        lines.append("")
        lines.append("Test suites:")
        bmap = {s.suite: s for s in b.test_suites}
        amap = {s.suite: s for s in a.test_suites}
        for name in list(bmap.keys()) + [n for n in amap.keys() if n not in bmap]:
            bs = bmap.get(name)
            as_ = amap.get(name)
            lines.append(
                f"  {name}: {_suite_counts(bs) if bs else 'not present'}"
                f" -> {_suite_counts(as_) if as_ else 'not present'}"
            )
        if cmp.test_changes:
            lines.append("Test changes:")
            for change in TEST_CHANGE_ORDER:
                items = [c for c in cmp.test_changes if c.change == change]
                for c in items:
                    line = f"  {TEST_CHANGE_LABELS[change]}: {c.suite}: {c.name}"
                    if c.change == "still_failing":
                        line += f" ({c.before} -> {c.after})"
                    elif c.change == "skipped":
                        line += f" ({c.before} -> {c.after})"
                        if c.after_detail:
                            line += f" -- {clip_detail(c.after_detail, 120)}"
                    lines.append(line)
        else:
            lines.append("Test changes: none")
    if cmp.groups:
        lines.append("")
        lines.append("Fault group changes:")
        for g in cmp.groups:
            lines.append(
                f"  {g.before:,} to {g.after:,} ({fmt_delta(g.delta)}): "
                f"{g.method}, {_group_kind(g.kind)}, RIP {format_hex(g.rip)}"
            )
    if cmp.new_groups:
        lines.append("")
        lines.append("New groups after the change:")
        for g in cmp.new_groups:
            noun = "dump" if g.after == 1 else "dumps"
            lines.append(f"  {g.after:,} {noun}: {g.method}, RIP {format_hex(g.rip)}")
    if cmp.removed_groups:
        lines.append("")
        lines.append("Groups only present before the change:")
        for g in cmp.removed_groups:
            noun = "dump" if g.before == 1 else "dumps"
            lines.append(f"  {g.before:,} {noun}: {g.method}, RIP {format_hex(g.rip)}")
    if b.warnings or a.warnings:
        lines.append("")
        lines.append("Signals:")
        for label, res in (("Before", b), ("After", a)):
            for warning in res.warnings:
                lines.append(f"  {label}: {warning}")
    lines.append("")
    lines.append(BLOCK_SIZE_DEFINITION)
    return "\n".join(lines).rstrip().replace("`", "'") + "\n"
