"""Parse REFramework logs into structured triage data.

The parser only relies on text patterns printed by REFramework itself. It does
not run the game, load symbols, or make network requests.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import statistics
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from .minidump import correlate_log_and_dump, parse_minidump_file
from .models import (
    AnalysisResult,
    EnvironmentInfo,
    FaultGroup,
    GlobalException,
    LogEventGroup,
    LogMeta,
    PluginInfo,
    ScriptRun,
    SuppressedRepeat,
    TestCase,
    TestSuiteResult,
    test_totals,
)
from .sanitize import sanitize_text
from .sidecar import load_sidecar

LOG_RE = re.compile(
    r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\]\s+"
    r"\[REFramework\]\s+\[([A-Za-z]+)\]\s?(.*)$"
)
REGISTER_RE = re.compile(
    r"^(RIP \(exception record\)|RIP|RSP|RBP|RAX|RBX|RCX|RDX|RSI|RDI|"
    r"R8|R9|R10|R11|R12|R13|R14|R15|EFLAGS|CS|DS|ES|FS|GS|SS):\s*"
    r"([0-9A-Fa-f]+)\s*$"
)
TDB_IN_STACK_RE = re.compile(r"\[TDB: ([^\]]+)\]")
INVOKE_PREFIX = "Exception thrown in REMethodDefinition::invoke for "
INTERNAL_INVOKE_PREFIX = (
    "Internal game exception thrown in REMethodDefinition::invoke for "
)
SUPPRESSED_RE = re.compile(
    r"^VMContext: Access violation at RIP ([0-9A-Fa-f]+)\s+"
    r"\(repeat; suppressing duplicate register/callstack dump\)"
)
SCRIPT_RE = re.compile(r"^\[ScriptState\] Running script (.+)$")
EXCEPTION_NAME_RE = re.compile(r"^Exception name:\s*(.+)$")
EXCEPTION_CODE_RE = re.compile(r"^Exception occurred:\s*([0-9A-Fa-f]+)")
# In-game test suites print results through REFramework's logger, either from a
# Lua suite ("[rftest] api: ...") or from the test plugin ("[Plugin] [rftest]
# csharp: ...").
RFTEST_EVENT_RE = re.compile(
    r"^(?:\[Plugin\]\s+)?\[rftest\]\s+(\S+):\s+(PASS|FAIL|SKIP|DONE)\s+(.*)$"
)
RFTEST_DONE_RE = re.compile(r"^pass=(\d+)\s+fail=(\d+)\s+skip=(\d+)\b")

# Environment / header lines printed at startup.
HEADER_FIELD_RE = re.compile(
    r"^(Commit hash|Tag|Branch|Build date|Build time|Commits past tag|Game name|"
    r"Game Module Addr|Game Module Size|Current game path):\s?(.*)$"
)
HEADER_FIELD_KEYS = {
    "Commit hash": "commit",
    "Tag": "tag",
    "Branch": "branch",
    "Build date": "build_date",
    "Build time": "build_time",
    "Commits past tag": "commits_past_tag",
    "Game name": "game",
    "Game Module Addr": "game_module_base",
    "Game Module Size": "game_module_size",
    "Current game path": "game_path",
}
TDB_VERSION_RE = re.compile(r"^\[VM::update_pointers\] TDB Version:\s*(.+)$")
OS_MAJOR_RE = re.compile(r"^Major Version:\s*(\S+)")
OS_MINOR_RE = re.compile(r"^Minor Version:\s*(\S+)")
OS_BUILD_RE = re.compile(r"^Build Number:\s*(\S+)")
PLUGIN_LOADED_RE = re.compile(r"^\[PluginLoader\] Loaded (.+)$")
PLUGIN_SKIPPING_RE = re.compile(r"^\[PluginLoader\] Skipping\s+(.+)$")
PLUGIN_REQUIRES_RE = re.compile(r"^\[PluginLoader\] (\S+) requires version (.+)$")
PLUGIN_INIT_RE = re.compile(r"^\[PluginLoader\] Initializing (.+?)\.\.\.$")
MODULE_LINE_RE = re.compile(r"^Module:\s*([0-9A-Fa-f]+)\s+(.+)$")

# Error/warning digest helpers.
REGISTER_LIKE_RE = re.compile(r"^[A-Za-z0-9 ()]{1,24}:\s*(?:0x)?[0-9A-Fa-f]+\s*$")
PURE_NUMBER_RE = re.compile(r"^\d+$")
TAG_PREFIX_RE = re.compile(r"^\[([^\[\]]+)\]\s*")
HEX_TOKEN_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
DIGIT_RUN_RE = re.compile(r"\d+")
HEX_SENTINEL = "\x00HEX\x00"
EVENT_STRUCTURAL_PREFIXES = (
    "Call stack:",
    "Attempting to write dump",
    "Exception occurred:",
    "Exception name:",
    "Module: ",
    "VMContext:",
)
# Lines that appear in every RE4 launch and do not indicate a problem.
NOISE_RULES = [
    re.compile(
        r"^\[IntegrityCheckBypass\]: Could not find (?:sussy_constant usage!|"
        r"sussy_result_[2-4]!|conditional_jmp, trying fallback\.|"
        r"unique_instruction!|stack destroyer!)$"
    ),
]

KIND_LABELS = {
    "invoke": "invoke (translator)",
    "global_crash": "global unhandled exception",
    "other": "other / unclassified",
}


@dataclass
class _Line:
    raw: str
    ts: Optional[str]
    dt: Optional[datetime]
    level: Optional[str]
    msg: str


def _parse_ts(value: str) -> Optional[datetime]:
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _split_lines(text: str) -> list[str]:
    return text.splitlines()


def _parse_records(raw_lines: list[str]) -> list[_Line]:
    records: list[_Line] = []
    for raw in raw_lines:
        m = LOG_RE.match(raw)
        if m:
            ts = m.group(1)
            records.append(
                _Line(
                    raw=raw,
                    ts=ts,
                    dt=_parse_ts(ts),
                    level=m.group(2),
                    msg=m.group(3).strip(),
                )
            )
        else:
            records.append(_Line(raw=raw, ts=None, dt=None, level=None, msg=""))
    return records


def _strip_tdb(symbol: str) -> str:
    return re.sub(r"\s*\[TDB: [^\]]+\]\s*$", "", symbol).strip()


def _extract_frames(stack_lines: list[str], limit: int = 12) -> list[str]:
    """Extract ``symbol (module + 0xoffset)`` frames from a stack dump.

    Frames without a ``[TDB: ...]`` annotation come from the nearest export /
    stack scan and are labelled ``[nearest export, no TDB]`` so they are not
    mistaken for a verified method name.
    """
    frames: list[str] = []
    symbol: Optional[tuple[str, bool]] = None
    for line in stack_lines:
        if not line.strip():
            continue
        if line.startswith("  "):  # module + offset line
            if symbol:
                sym, had_tdb = symbol
                module = line.strip()
                label = sym if had_tdb else f"{sym} [nearest export, no TDB]"
                frames.append(f"{label} ({module})")
                symbol = None
                if len(frames) >= limit:
                    break
        elif line.startswith(" "):  # symbol line (one leading space in REF logs)
            raw = line.strip()
            had_tdb = bool(re.search(r"\s*\[TDB: [^\]]+\]\s*$", raw))
            symbol = (_strip_tdb(raw), had_tdb)
    return frames


def _register_block_before(records: list[_Line], index: int) -> dict[str, str]:
    """Collect register lines immediately preceding a ``Call stack:`` line."""
    registers: dict[str, str] = {}
    k = index - 1
    while k >= 0 and index - k <= 80:
        rec = records[k]
        if rec.ts is None:
            k -= 1
            continue
        m = REGISTER_RE.match(rec.msg.strip())
        if not m:
            break
        name, value = m.group(1), m.group(2)
        if name not in registers:
            registers[name] = value
        k -= 1
    return registers


def _rip_from_registers(registers: dict[str, str]) -> str:
    value = registers.get("RIP") or registers.get("RIP (exception record)")
    return value.lower() if value else "unknown"


def _hex_id(value: str) -> str:
    if not value or value == "unknown":
        return "unknown"
    return value if value.lower().startswith("0x") else "0x" + value


def format_hex(value: str) -> str:
    return _hex_id(value)


def _record_rftest(
    msg: str,
    suites: dict[str, dict],
    cases: dict[str, dict[tuple[str, str], dict]],
    sanitize: bool,
) -> None:
    """Track one ``[rftest]`` outcome line: last write per test name wins."""
    m = RFTEST_EVENT_RE.match(msg)
    if not m:
        return
    suite = m.group(1)
    kind = m.group(2)
    rest = m.group(3).strip()
    if sanitize:
        suite = sanitize_text(suite)
    state = suites.get(suite)
    if state is None:
        state = {
            "done_pass": None,
            "done_fail": None,
            "done_skip": None,
            "done_snapshots": 0,
            "pending_resolved": 0,
        }
        suites[suite] = state
        cases[suite] = {}

    if kind == "DONE":
        dm = RFTEST_DONE_RE.match(rest)
        if not dm:
            return
        state["done_pass"] = int(dm.group(1))
        state["done_fail"] = int(dm.group(2))
        state["done_skip"] = int(dm.group(3))
        state["done_snapshots"] += 1
        return

    if " -- " in rest:
        name, detail = rest.split(" -- ", 1)
    else:
        name, detail = rest, ""
    name = name.strip()
    detail = detail.strip()
    if sanitize:
        name = sanitize_text(name)
        detail = sanitize_text(detail)
    # Suites that need several frames first log a placeholder FAIL with a
    # "pending:" reason and overwrite it with the real result later.
    status = "PENDING" if kind == "FAIL" and detail.startswith("pending:") else kind
    entry = cases[suite].get((suite, name))
    if entry is None:
        cases[suite][(suite, name)] = {
            "suite": suite,
            "name": name,
            "status": status,
            "detail": detail,
        }
        return
    if entry["status"] == "PENDING" and status == "PASS":
        state["pending_resolved"] += 1
    entry["status"] = status
    entry["detail"] = detail


def _plugin_entry(plugins: dict[str, PluginInfo], name: str, sanitize: bool) -> PluginInfo:
    display = sanitize_text(name) if sanitize else name
    key = name.lower()
    if key.endswith(".dll"):
        key = key[:-4]
    info = plugins.get(key)
    if info is None:
        info = PluginInfo(name=display)
        plugins[key] = info
    elif "." in display.lower() and "." not in info.name.lower():
        info.name = display
    return info


def _record_environment(
    msg: str,
    env_state: dict[str, str],
    plugins: dict[str, PluginInfo],
    os_parts: dict[str, str],
    sanitize: bool,
) -> None:
    m = HEADER_FIELD_RE.match(msg)
    if m:
        key = HEADER_FIELD_KEYS[m.group(1)]
        value = m.group(2).strip()
        if value and not env_state.get(key):
            if sanitize and key == "game_path":
                value = sanitize_text(value)
            env_state[key] = value
        return
    m = TDB_VERSION_RE.match(msg)
    if m:
        env_state.setdefault("tdb_version", m.group(1).strip())
        return
    m = PLUGIN_LOADED_RE.match(msg)
    if m:
        path = m.group(1).strip()
        info = _plugin_entry(plugins, re.split(r"[\\/]", path)[-1], sanitize)
        info.path = sanitize_text(path) if sanitize else path
        info.status = "loaded"
        return
    m = PLUGIN_SKIPPING_RE.match(msg)
    if m:
        rest = m.group(1).strip()
        if ": " in rest:
            path, reason = rest.rsplit(": ", 1)
        else:
            path, reason = rest, ""
        path = path.strip()
        reason = reason.strip()
        info = _plugin_entry(plugins, re.split(r"[\\/]", path)[-1], sanitize)
        info.path = sanitize_text(path) if sanitize else path
        info.status = "skipped"
        info.detail = sanitize_text(reason) if sanitize else reason
        return
    m = PLUGIN_REQUIRES_RE.match(msg)
    if m:
        _plugin_entry(plugins, m.group(1), sanitize).required_version = (
            m.group(2).strip()
        )
        return
    m = PLUGIN_INIT_RE.match(msg)
    if m:
        _plugin_entry(plugins, m.group(1).strip(), sanitize)
        return
    m = OS_MAJOR_RE.match(msg)
    if m:
        os_parts.setdefault("major", m.group(1))
        return
    m = OS_MINOR_RE.match(msg)
    if m:
        os_parts.setdefault("minor", m.group(1))
        return
    m = OS_BUILD_RE.match(msg)
    if m:
        os_parts.setdefault("build", m.group(1))


def _normalize_numbers(text: str) -> str:
    """Replace digit runs with N while keeping short names like RE4 or DD2."""

    def repl(match: re.Match) -> str:
        value = match.group(0)
        if len(value) == 1:
            start, end = match.start(), match.end()
            before = text[start - 1] if start > 0 else ""
            after = text[end] if end < len(text) else ""
            if before.isalpha() or after.isalpha():
                return value
        return "N"

    return DIGIT_RUN_RE.sub(repl, text)


def _event_component_body(msg: str) -> tuple[str, str]:
    tags: list[str] = []
    rest = msg
    while len(tags) < 3:
        m = TAG_PREFIX_RE.match(rest)
        if not m:
            break
        tag = re.sub(r":\d+$", "", m.group(1).strip())
        if not tag:
            break
        tags.append(tag)
        rest = rest[m.end() :].lstrip(" :-").strip()
    if tags:
        if tags[0].lower() == "plugin" and len(tags) > 1:
            return tags[1], rest or msg
        return tags[0], rest or msg
    return "general", msg


def _record_event(
    msg: str,
    level: str,
    ts: str,
    groups: dict[tuple[str, str, str], dict],
    sanitize: bool,
) -> None:
    """Group one non-structural error/warning line into the digest."""
    lvl = "warning" if level.startswith("warn") else "error"
    if not msg or PURE_NUMBER_RE.match(msg) or REGISTER_LIKE_RE.match(msg):
        return
    if msg.startswith(EVENT_STRUCTURAL_PREFIXES):
        return
    if msg.startswith("[PluginLoader] ") and (
        PLUGIN_LOADED_RE.match(msg)
        or PLUGIN_SKIPPING_RE.match(msg)
        or PLUGIN_REQUIRES_RE.match(msg)
        or PLUGIN_INIT_RE.match(msg)
    ):
        return
    is_noise = any(rx.match(msg) for rx in NOISE_RULES)
    component, body = _event_component_body(msg)
    normalized = HEX_TOKEN_RE.sub(HEX_SENTINEL, body)
    normalized = _normalize_numbers(normalized)
    signature = " ".join(normalized.split()).replace(HEX_SENTINEL, "0xADDR")[:160]
    signature = signature or "(empty)"
    example = " ".join(msg.split())[:300]
    if sanitize:
        component = sanitize_text(component)
        signature = sanitize_text(signature)
        example = sanitize_text(example)
    key = (component.lower(), signature, lvl)
    state = groups.get(key)
    if state is None:
        groups[key] = {
            "component": component,
            "signature": signature,
            "level": lvl,
            "count": 1,
            "example": example,
            "first": ts,
            "last": ts,
            "is_noise": is_noise,
        }
    else:
        state["count"] += 1
        state["last"] = ts


def _analyze_block(
    records: list[_Line],
    index: int,
    sanitize: bool,
) -> tuple[str, str, str, list[str], dict[str, str], int]:
    """Return kind, rip, method, sample frames, registers, line span."""
    # A stack block can contain interleaved timestamped info lines before the
    # frames (for example [Scan.cpp] module symbol scans). The block ends at
    # the invoke error line, the dump-writing line, or the next Call stack.
    j = index + 1
    kind = "other"
    while j < len(records):
        rec = records[j]
        if rec.ts is not None:
            msg = rec.msg.strip()
            if msg == "Call stack:":
                break
            if msg.startswith(INVOKE_PREFIX):
                kind = "invoke"
                break
            if "Attempting to write dump" in msg:
                kind = "global_crash"
                break
            if msg.startswith(INTERNAL_INVOKE_PREFIX):
                break
        j += 1

    if kind == "other":
        lookback = [
            r.msg for r in records[max(0, index - 60) : index] if r.ts is not None
        ]
        if any(m.startswith("Exception occurred:") for m in lookback[-45:]):
            kind = "global_crash"

    stack_raw = [r.raw for r in records[index + 1 : j]]
    block_text = "\n".join(stack_raw)
    tdb_names = TDB_IN_STACK_RE.findall(block_text)
    frames = _extract_frames(stack_raw)
    if sanitize:
        frames = [sanitize_text(f) for f in frames]
    if tdb_names:
        method = tdb_names[0].strip()
    elif frames:
        # Global crash and other stacks often have no [TDB: ...] annotation.
        # Use the top frame symbol so the group is still identifiable.
        method = frames[0].split(" (", 1)[0].strip() or "unknown"
    else:
        method = "unknown"
    registers = _register_block_before(records, index)
    rip = _rip_from_registers(registers)
    return kind, rip, method, frames, registers, j - index


def analyze_bytes(
    data: bytes,
    source_name: str = "<memory>",
    source_path: str = "",
    sanitize: bool = True,
) -> AnalysisResult:
    text = data.decode("utf-8-sig", errors="replace")
    raw_lines = _split_lines(text)
    records = _parse_records(raw_lines)

    ref_records = [r for r in records if r.ts is not None]
    levels = Counter(r.level for r in ref_records if r.level)
    info_records = [r for r in ref_records if r.level == "info"]
    timed = [r for r in ref_records if r.dt is not None]

    first = timed[0] if timed else None
    last = timed[-1] if timed else None
    duration = None
    if first and last and first.dt and last.dt:
        duration = round((last.dt - first.dt).total_seconds(), 3)

    meta = LogMeta(
        source_path=sanitize_text(source_path) if sanitize else source_path,
        source_name=source_name,
        sha256=_sha256(data),
        size_bytes=len(data),
        total_lines=len(raw_lines),
        non_empty_lines=sum(1 for line in raw_lines if line.strip()),
        reframework_lines=len(ref_records),
        first_timestamp=first.ts if first else None,
        last_timestamp=last.ts if last else None,
        duration_seconds=duration,
        level_counts=dict(sorted(levels.items())),
        first_info_timestamp=info_records[0].ts if info_records else None,
        last_info_timestamp=info_records[-1].ts if info_records else None,
        info_line_count=len(info_records),
    )

    result = AnalysisResult(meta=meta)
    warnings: list[str] = []

    if not ref_records:
        warnings.append(
            "No [REFramework] log lines were found. This file does not look like a "
            "REFramework log, or the log is empty."
        )

    call_stack_indices = [
        i for i, r in enumerate(records) if r.ts is not None and r.msg.strip() == "Call stack:"
    ]

    group_state: dict[tuple[str, str, str], dict] = {}
    invoke_spans: list[int] = []

    for i in call_stack_indices:
        kind, rip, method, frames, registers, span = _analyze_block(
            records, i, sanitize
        )
        key = (kind, rip, method)
        state = group_state.get(key)
        ts = records[i].ts
        if state is None:
            state = {
                "kind": kind,
                "rip": rip,
                "method": method,
                "count": 0,
                "first": ts,
                "last": ts,
                "frames": frames,
                "registers": registers,
                "spans": [],
            }
            group_state[key] = state
        state["count"] += 1
        state["last"] = ts
        state["spans"].append(span)
        if kind == "invoke":
            invoke_spans.append(span)

    groups: list[FaultGroup] = []
    for key, state in sorted(
        group_state.items(), key=lambda kv: (-kv[1]["count"], kv[0][1], kv[0][2])
    ):
        spans = state["spans"]
        groups.append(
            FaultGroup(
                kind=state["kind"],
                rip=state["rip"],
                method=state["method"],
                count=state["count"],
                first_seen=state["first"],
                last_seen=state["last"],
                sample_frames=state["frames"],
                registers=state["registers"],
                avg_block_lines=round(sum(spans) / len(spans), 1) if spans else 0.0,
                min_block_lines=min(spans) if spans else 0,
                max_block_lines=max(spans) if spans else 0,
            )
        )

    result.call_stack_total = len(call_stack_indices)
    result.kind_counts = dict(Counter(g.kind for g in groups for _ in range(g.count)))
    result.fault_groups = groups
    if invoke_spans:
        result.avg_invoke_block_lines = round(sum(invoke_spans) / len(invoke_spans), 1)
        result.median_invoke_block_lines = round(statistics.median(invoke_spans), 1)

    # Non-dump signals in time order.
    invoke_error_methods: Counter[str] = Counter()
    managed_types: Counter[str] = Counter()
    suppressed: dict[str, dict] = {}
    scripts: dict[str, dict] = {}
    global_events: list[dict] = []
    rftest_suites: dict[str, dict] = {}
    rftest_cases: dict[str, dict[tuple[str, str], dict]] = {}
    env_state: dict[str, str] = {}
    plugins: dict[str, PluginInfo] = {}
    os_parts: dict[str, str] = {}
    event_groups: dict[tuple[str, str, str], dict] = {}

    for idx, rec in enumerate(records):
        if rec.ts is None:
            continue
        msg = rec.msg.strip()

        if msg.startswith(INVOKE_PREFIX):
            result.invoke_errors += 1
            invoke_error_methods[msg[len(INVOKE_PREFIX) :].strip()] += 1

        elif msg.startswith(INTERNAL_INVOKE_PREFIX):
            result.managed_exceptions += 1
            etype = "unknown"
            for nxt in records[idx + 1 : idx + 3]:
                if nxt.ts is None:
                    continue
                m = EXCEPTION_NAME_RE.match(nxt.msg.strip())
                if m:
                    etype = m.group(1).strip()
                    break
            managed_types[etype] += 1

        elif msg.startswith("VMContext: Caught exception"):
            result.vmcontext_caught += 1

        elif msg.startswith("[rftest] ") or msg.startswith("[Plugin] [rftest] "):
            _record_rftest(msg, rftest_suites, rftest_cases, sanitize)

        else:
            m = SUPPRESSED_RE.match(msg)
            if m:
                rip = m.group(1).lower()
                st = suppressed.setdefault(
                    rip, {"rip": rip, "count": 0, "first": rec.ts, "last": rec.ts}
                )
                st["count"] += 1
                st["last"] = rec.ts

            m = SCRIPT_RE.match(msg)
            if m:
                path = m.group(1).strip()
                if sanitize:
                    path = sanitize_text(path)
                st = scripts.setdefault(
                    path, {"path": path, "count": 0, "first": rec.ts, "last": rec.ts}
                )
                st["count"] += 1
                st["last"] = rec.ts

            m = EXCEPTION_CODE_RE.match(msg)
            if m:
                # Find the RIP and primary TDB method from the nearest crash dump.
                event_rip = "unknown"
                for nxt in records[idx + 1 : idx + 6]:
                    rm = REGISTER_RE.match((nxt.msg or "").strip())
                    if rm and rm.group(1) == "RIP":
                        event_rip = rm.group(2).lower()
                        break
                method = "unknown"
                for g in groups:
                    if g.kind == "global_crash" and g.rip == event_rip:
                        method = g.method
                        break
                module_base = ""
                module_path = ""
                for nxt in records[idx + 1 : idx + 800]:
                    if nxt.ts is None:
                        continue
                    nmsg = nxt.msg.strip()
                    if EXCEPTION_CODE_RE.match(nmsg):
                        break
                    mm = MODULE_LINE_RE.match(nmsg)
                    if mm:
                        module_base = mm.group(1).lower()
                        module_path = mm.group(2).strip()
                        if sanitize:
                            module_path = sanitize_text(module_path)
                        break
                global_events.append(
                    {
                        "timestamp": rec.ts,
                        "code": m.group(1).lower(),
                        "rip": event_rip,
                        "method": method,
                        "module_base": module_base,
                        "module_path": module_path,
                    }
                )

            if rec.level in ("error", "warning", "warn"):
                _record_event(msg, rec.level, rec.ts, event_groups, sanitize)
            _record_environment(msg, env_state, plugins, os_parts, sanitize)

    result.invoke_error_methods = dict(
        sorted(invoke_error_methods.items(), key=lambda kv: (-kv[1], kv[0]))
    )
    result.managed_exception_types = dict(
        sorted(managed_types.items(), key=lambda kv: (-kv[1], kv[0]))
    )
    result.suppressed_repeats = [
        SuppressedRepeat(
            rip=s["rip"], count=s["count"], first_seen=s["first"], last_seen=s["last"]
        )
        for s in sorted(suppressed.values(), key=lambda s: (-s["count"], s["rip"]))
    ]
    result.suppressed_total = sum(s["count"] for s in suppressed.values())
    result.scripts = [
        ScriptRun(
            path=s["path"],
            first_seen=s["first"],
            last_seen=s["last"],
            loads=s["count"],
        )
        for s in sorted(scripts.values(), key=lambda s: (s["first"] or "", s["path"]))
    ]
    result.global_exceptions = [
        GlobalException(
            timestamp=e["timestamp"],
            code=e["code"],
            rip=e["rip"],
            method=e["method"],
            module_base=e["module_base"],
            module_path=e["module_path"],
        )
        for e in sorted(global_events, key=lambda e: e["timestamp"] or "")
    ]

    built_events = [
        LogEventGroup(
            component=state["component"],
            signature=state["signature"],
            level=state["level"],
            count=state["count"],
            example=state["example"],
            first_seen=state["first"],
            last_seen=state["last"],
            is_noise=state["is_noise"],
        )
        for state in event_groups.values()
    ]
    built_events.sort(
        key=lambda g: (g.is_noise, -g.count, g.component.lower(), g.signature)
    )
    result.event_groups = built_events
    os_version = ""
    if os_parts.get("major") and os_parts.get("build"):
        os_version = f"{os_parts['major']}.{os_parts.get('minor', '0')}.{os_parts['build']}"
    elif os_parts.get("major"):
        os_version = os_parts["major"]
    result.environment = EnvironmentInfo(
        commit=env_state.get("commit", ""),
        tag=env_state.get("tag", ""),
        branch=env_state.get("branch", ""),
        build_date=env_state.get("build_date", ""),
        build_time=env_state.get("build_time", ""),
        commits_past_tag=env_state.get("commits_past_tag", ""),
        game=env_state.get("game", ""),
        game_module_base=env_state.get("game_module_base", ""),
        game_module_size=env_state.get("game_module_size", ""),
        game_path=env_state.get("game_path", ""),
        tdb_version=env_state.get("tdb_version", ""),
        os_version=os_version,
        plugins=list(plugins.values()),
    )

    built_suites: list[TestSuiteResult] = []
    for suite, state in rftest_suites.items():
        items = list(rftest_cases[suite].values())
        status_counts = Counter(item["status"] for item in items)
        passed = status_counts.get("PASS", 0)
        failed = status_counts.get("FAIL", 0)
        skipped = status_counts.get("SKIP", 0)
        pending = status_counts.get("PENDING", 0)
        match: Optional[bool] = None
        if state["done_snapshots"]:
            match = (
                state["done_pass"] == passed
                and state["done_fail"] == failed + pending
                and state["done_skip"] == skipped
            )
        built_suites.append(
            TestSuiteResult(
                suite=suite,
                passed=passed,
                failed=failed,
                skipped=skipped,
                pending=pending,
                pending_resolved=state["pending_resolved"],
                done_pass=state["done_pass"],
                done_fail=state["done_fail"],
                done_skip=state["done_skip"],
                done_snapshots=state["done_snapshots"],
                counts_match_done=match,
                tests=[
                    TestCase(
                        suite=item["suite"],
                        name=item["name"],
                        status=item["status"],
                        detail=item["detail"],
                    )
                    for item in items
                ],
            )
        )
    result.test_suites = built_suites

    # Signals that help humans read the report.
    actionable_events = [g for g in result.event_groups if not g.is_noise]
    if result.call_stack_total == 0 and result.invoke_errors == 0:
        if result.test_suites:
            totals = test_totals(result.test_suites)
            warnings.append(
                "No Call stack dumps or invoke errors were found in this log, but "
                f"rftest suite results are present ({len(result.test_suites)} suite(s): "
                f"{totals['passed']:,} passed, {totals['failed']:,} failed, "
                f"{totals['skipped']:,} skipped, {totals['pending']:,} pending unresolved)."
            )
        elif actionable_events:
            event_lines = sum(g.count for g in actionable_events)
            warnings.append(
                "No Call stack dumps or invoke errors were found in this log, but "
                f"{len(actionable_events):,} error/warning group(s) "
                f"({event_lines:,} line(s)) are listed in the error digest."
            )
        else:
            warnings.append("No Call stack dumps or invoke errors were found in this log.")
    elif result.test_suites:
        warnings.append(
            "This log also contains rftest suite results; Call stack dumps in a test "
            "run may be triggered on purpose by one of the tests."
        )

    for suite in result.test_suites:
        if suite.counts_match_done is False:
            warnings.append(
                f"Suite '{suite.suite}': the last DONE line reports pass={suite.done_pass} "
                f"fail={suite.done_fail} skip={suite.done_skip}, but the parsed test lines "
                f"give {suite.passed} passed, {suite.failed} failed, {suite.pending} pending "
                f"and {suite.skipped} skipped. The log may be truncated, or a test was "
                "renamed between writes."
            )

    if result.invoke_errors and result.vmcontext_caught == 0:
        detail = ""
        if meta.last_info_timestamp:
            detail = f" The last [info] line is at {meta.last_info_timestamp}."
        warnings.append(
            f"{result.invoke_errors} invoke error line(s) were found, but no "
            "\"VMContext: Caught exception\" info lines are present. The translator's "
            "info messages were probably filtered by the log level." + detail
        )

    if info_records and last and last.dt and info_records[-1].dt:
        gap = (last.dt - info_records[-1].dt).total_seconds()
        if gap > 10:
            warnings.append(
                f"[info] lines stop at {info_records[-1].ts}, {gap:.1f}s before the end "
                f"of the log ({last.ts}). Info-level messages after that point may be "
                "missing because of the configured log level."
            )

    unsuppressed = result.invoke_errors - result.suppressed_total
    if unsuppressed > result.kind_counts.get("invoke", 0):
        warnings.append(
            f"{result.invoke_errors} invoke error line(s) exist, but only "
            f"{result.kind_counts.get('invoke', 0)} invoke dump block(s) and "
            f"{result.suppressed_total} suppression line(s) were found. The log may be "
            "truncated or partially filtered."
        )

    unknown_rip = sum(g.count for g in groups if g.rip == "unknown")
    if unknown_rip:
        warnings.append(
            f"{unknown_rip} dump(s) had no RIP register line before the Call stack; "
            "their faulting address is unknown."
        )

    unresolved_pending = sum(s.pending for s in result.test_suites)
    clean_shutdown = any(
        "The game shuts down" in line or "shuts down (TerminateScene)" in line
        for line in raw_lines
    )
    if (
        unresolved_pending
        and not clean_shutdown
        and not result.global_exceptions
        and result.kind_counts.get("global_crash", 0) == 0
    ):
        warnings.append(
            f"{unresolved_pending} test(s) are still pending/unresolved and the log has "
            "no clean shutdown line; the process may have been terminated abruptly (for "
            "example a silent CoreCLR failfast). Check the Windows Application event log "
            "(.NET Runtime / Application Error) for an unhandled exception stack."
        )

    result.warnings = warnings
    return result


def enrich_analysis(
    result: AnalysisResult,
    sanitize: bool = True,
    dump_path: Optional[str] = None,
    metrics_paths: Optional[list[str]] = None,
) -> AnalysisResult:
    """Attach an optional crash dump and sidecar metrics to an analysis."""
    if dump_path:
        dump = parse_minidump_file(dump_path, sanitize=sanitize)
        result.crash_dump = dump
        correlate_log_and_dump(result, dump)
    for metrics_path in metrics_paths or []:
        result.sidecar.append(load_sidecar(metrics_path, sanitize=sanitize))
    return result


def analyze_file(
    path: str,
    sanitize: bool = True,
    dump_path: Optional[str] = None,
    metrics_paths: Optional[list[str]] = None,
) -> AnalysisResult:
    with io.open(path, "rb") as f:
        data = f.read()
    result = analyze_bytes(
        data,
        source_name=os.path.basename(path),
        source_path=os.path.abspath(path),
        sanitize=sanitize,
    )
    return enrich_analysis(
        result, sanitize=sanitize, dump_path=dump_path, metrics_paths=metrics_paths
    )


def analyze_dump_only(
    dump_path: str,
    sanitize: bool = True,
    metrics_paths: Optional[list[str]] = None,
) -> AnalysisResult:
    """Analyze a crash dump without a log."""
    dump = parse_minidump_file(
        dump_path, sanitize=sanitize, source_name=os.path.basename(dump_path)
    )
    abs_path = os.path.abspath(dump_path)
    meta = LogMeta(
        source_path=sanitize_text(abs_path) if sanitize else abs_path,
        source_name=os.path.basename(dump_path),
        sha256=dump.sha256,
        size_bytes=dump.size_bytes,
        total_lines=0,
        non_empty_lines=0,
        reframework_lines=0,
    )
    result = AnalysisResult(meta=meta, crash_dump=dump)
    result.warnings.append(
        "No log was supplied; this report covers the crash dump only."
    )
    for metrics_path in metrics_paths or []:
        result.sidecar.append(load_sidecar(metrics_path, sanitize=sanitize))
    return result
