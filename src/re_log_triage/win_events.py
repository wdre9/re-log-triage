"""Match Windows Application event log entries (.NET Runtime 1026 / Application Error 1000).

REFramework writes ``reframework_crash.dmp`` only when its own VEH handles the fault.
A managed crash (CoreCLR finalizer failfast, unhandled .NET exception) can terminate
the game without a REF dump; in that case the Windows Application event log still
holds the managed stack (Event 1026, provider .NET Runtime) and the faulting module
plus offset (Event 1000, provider Application Error).

This module parses ``wevtutil qe ... /f:xml`` output with the standard library only.
Events can be queried live on Windows (``query_windows_events``) or loaded from a
saved XML export (``load_events_xml``) so parsing and tests work on every platform.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Optional

from .models import AnalysisResult, WindowsEvent
from .sanitize import sanitize_text


class WindowsEventsError(ValueError):
    """Raised when Windows events cannot be read or parsed."""


_EVENT_FRAGMENT_RE = re.compile(r"<Event\b.*?</Event>", re.DOTALL)
_XML_DECL_RE = re.compile(r"<\?xml[^>]*\?>", re.DOTALL)
_TIMESTAMP_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z?$"
)
_FAULT_OFFSET_RE = re.compile(r"^[0-9A-Fa-f]+$")


def parse_utc_timestamp(value: str) -> Optional[datetime]:
    """Parse an event SystemTime string such as 2026-12-18T11:42:04.4081738Z."""
    m = _TIMESTAMP_RE.match((value or "").strip())
    if not m:
        return None
    year, month, day, hour, minute, second, frac = m.groups()
    micro = int((frac or "0")[:6].ljust(6, "0"))
    return datetime(
        int(year), int(month), int(day), int(hour), int(minute), int(second),
        micro, tzinfo=timezone.utc,
    )


def parse_log_end_utc(last_timestamp: Optional[str]) -> Optional[datetime]:
    """Convert REFramework's local-naive log timestamp (YYYY-MM-DD HH:MM:SS.mmm) to UTC."""
    if not last_timestamp:
        return None
    text = last_timestamp.strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            naive = datetime.strptime(text, fmt)
            break
        except ValueError:
            naive = None
    if naive is None:
        return None
    return naive.astimezone().astimezone(timezone.utc)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(element: ET.Element, name: str) -> Optional[ET.Element]:
    for child in element:
        if _local(child.tag) == name:
            return child
    return None


def _children(element: ET.Element, name: str) -> list[ET.Element]:
    return [child for child in element if _local(child.tag) == name]


def _parse_event(element: ET.Element, sanitize: bool) -> Optional[WindowsEvent]:
    system = _child(element, "System")
    if system is None:
        return None
    provider_el = _child(system, "Provider")
    provider = provider_el.attrib.get("Name", "") if provider_el is not None else ""
    event_id_el = _child(system, "EventID")
    time_el = _child(system, "TimeCreated")
    try:
        event_id = int((event_id_el.text or "0").strip()) if event_id_el is not None else 0
    except ValueError:
        return None
    timestamp = time_el.attrib.get("SystemTime", "") if time_el is not None else ""
    data_el = _child(element, "EventData")
    data: list[str] = []
    if data_el is not None:
        for item in _children(data_el, "Data"):
            data.append(item.text or "")
    event = WindowsEvent(provider=provider, event_id=event_id, timestamp_utc=timestamp)

    def clean(value: str) -> str:
        value = value.strip()
        return sanitize_text(value) if sanitize else value

    if provider == ".NET Runtime" and event_id == 1026:
        text = "\n".join(data)
        in_stack = False
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if in_stack:
                if line.startswith("at "):
                    event.stack.append(clean(line[3:].strip()))
                continue
            if line.startswith("Application:"):
                event.application = clean(line.split(":", 1)[1])
            elif line.startswith("CoreCLR Version:"):
                event.coreclr_version = line.split(":", 1)[1].strip()
            elif line.startswith(".NET Version:"):
                event.dotnet_version = line.split(":", 1)[1].strip()
            elif line.startswith("Description:"):
                event.description = clean(line.split(":", 1)[1])
            elif line.rstrip(":") == "Stack":
                in_stack = True
        top = event.stack[0] if event.stack else "unknown frame"
        event.summary = (
            f"application {event.application or '?'} terminated due to an unhandled "
            f"exception; {len(event.stack)} managed stack frame(s); top: {top}"
        )
    elif provider == "Application Error" and event_id == 1000 and len(data) >= 8:
        event.application = clean(data[0])
        event.faulting_module = clean(data[3])
        event.module_version = data[4].strip()
        event.exception_code = data[6].strip().lower()
        offset = data[7].strip()
        if _FAULT_OFFSET_RE.match(offset):
            event.fault_offset = f"0x{int(offset, 16):x}"
        else:
            event.fault_offset = clean(offset)
        if len(data) > 10:
            event.application_path = clean(data[10])
        event.summary = (
            f"{event.application or '?'} faulting module {event.faulting_module or '?'} "
            f"+ {event.fault_offset or '?'} ({event.exception_code or '?'})"
        )
    else:
        first_line = next((line.strip() for line in "\n".join(data).splitlines() if line.strip()), "")
        event.summary = clean(first_line)[:160]
    return event


def parse_events_xml(xml_text: str, sanitize: bool = True) -> list[WindowsEvent]:
    """Parse <Event> fragments or a wrapped Events document; returns events sorted by time."""
    if not xml_text or not xml_text.strip():
        return []
    cleaned = _XML_DECL_RE.sub("", xml_text).strip()
    chunks = _EVENT_FRAGMENT_RE.findall(cleaned)
    events: list[WindowsEvent] = []
    if chunks:
        for chunk in chunks:
            try:
                element = ET.fromstring(chunk)
            except ET.ParseError:
                continue
            event = _parse_event(element, sanitize)
            if event is not None:
                events.append(event)
    else:
        try:
            root = ET.fromstring(cleaned)
        except ET.ParseError as exc:
            raise WindowsEventsError(f"not valid event XML: {exc}") from exc
        for element in root.iter():
            if _local(element.tag) == "Event":
                event = _parse_event(element, sanitize)
                if event is not None:
                    events.append(event)
    events.sort(key=lambda e: e.timestamp_utc)
    return events


def load_events_xml(path: str, sanitize: bool = True) -> list[WindowsEvent]:
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
            text = f.read()
    except OSError as exc:
        raise WindowsEventsError(f"cannot read events XML {path}: {exc}") from exc
    return parse_events_xml(text, sanitize=sanitize)


def query_windows_events(sanitize: bool = True) -> list[WindowsEvent]:
    """Query the local Windows Application log for Event 1026 / 1000 via wevtutil."""
    if os.name != "nt":
        raise WindowsEventsError(
            "--events (live query) is only available on Windows; export events with "
            "'wevtutil qe Application /f:xml' and pass --events-xml instead"
        )
    wevtutil = shutil.which("wevtutil")
    if not wevtutil:
        raise WindowsEventsError(
            "wevtutil was not found on PATH; export events and pass --events-xml instead"
        )
    query = "*[System[(EventID=1026 or EventID=1000)]]"
    try:
        proc = subprocess.run(
            [wevtutil, "qe", "Application", f"/q:{query}", "/f:xml", "/rd:true", "/c:1000"],
            capture_output=True,
            timeout=40,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise WindowsEventsError(f"wevtutil query failed: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()[:200]
        raise WindowsEventsError(f"wevtutil query failed (exit {proc.returncode}): {detail}")
    text = proc.stdout.decode("utf-8", errors="replace")
    return parse_events_xml(text, sanitize=sanitize)


def load_event_sources(
    use_live: bool,
    xml_paths: Optional[list[str]] = None,
    sanitize: bool = True,
) -> list[WindowsEvent]:
    """Collect events from the live log (when requested) and/or XML exports."""
    events: list[WindowsEvent] = []
    if use_live:
        events.extend(query_windows_events(sanitize=sanitize))
    for path in xml_paths or []:
        events.extend(load_events_xml(path, sanitize=sanitize))
    unique: dict[tuple, WindowsEvent] = {}
    for event in events:
        key = (event.provider, event.event_id, event.timestamp_utc, event.application, event.faulting_module)
        unique.setdefault(key, event)
    return sorted(unique.values(), key=lambda e: e.timestamp_utc)


def is_crash_event(event: WindowsEvent) -> bool:
    return (
        event.provider == ".NET Runtime" and event.event_id == 1026 and bool(event.stack)
    ) or (
        event.provider == "Application Error"
        and event.event_id == 1000
        and bool(event.faulting_module)
    )


def describe_event(event: WindowsEvent) -> str:
    """Short one-line description used in summaries, warnings and matrix cells."""
    if event.provider == ".NET Runtime" and event.event_id == 1026:
        top = (event.stack[0] if event.stack else "unknown frame").replace("*", "").replace("`", "'")
        return (
            f".NET Runtime 1026 at {event.timestamp_utc}: application {event.application or '?'}, "
            f"unhandled exception, {len(event.stack)} stack frame(s); top: {top}"
        )
    if event.provider == "Application Error" and event.event_id == 1000:
        return (
            f"Application Error 1000 at {event.timestamp_utc}: application "
            f"{event.application or '?'}, faulting module {event.faulting_module or '?'} "
            f"+ {event.fault_offset or '?'} ({event.exception_code or '?'})"
        )
    return f"{event.provider} {event.event_id} at {event.timestamp_utc}: {event.summary}"


def select_matching_events(
    events: list[WindowsEvent],
    end_utc: datetime,
    game: str = "",
    window_minutes: float = 5.0,
    grace_before_seconds: float = 30.0,
) -> list[WindowsEvent]:
    """Keep crash-like events for the same game written around the end of the log.

    A crash event is written just after the game stops logging, so the window is
    asymmetric: from grace_before_seconds before the last log line up to
    window_minutes after it. This keeps a much later run from matching an older event.
    """
    delta = timedelta(minutes=window_minutes)
    grace = timedelta(seconds=grace_before_seconds)
    game_prefix = (game or "").strip().lower()
    matched: list[WindowsEvent] = []
    for event in events:
        if not is_crash_event(event):
            continue
        event_dt = parse_utc_timestamp(event.timestamp_utc)
        if event_dt is None or event_dt > end_utc + delta or event_dt < end_utc - grace:
            continue
        app = (event.application or "").lower()
        if game_prefix:
            if not app.startswith(game_prefix):
                continue
        elif not app:
            continue
        matched.append(event)
    return sorted(matched, key=lambda e: e.timestamp_utc)


def attach_windows_events(
    result: AnalysisResult,
    events: list[WindowsEvent],
    window_minutes: float = 5.0,
    reference_utc: Optional[datetime] = None,
    grace_before_seconds: float = 30.0,
) -> list[WindowsEvent]:
    """Match events against the end of the analyzed log and update result + warnings."""
    end_utc = reference_utc or parse_log_end_utc(result.meta.last_timestamp)
    if end_utc is None:
        result.windows_events = []
        return []
    matched = select_matching_events(
        events,
        end_utc,
        game=result.environment.game,
        window_minutes=window_minutes,
        grace_before_seconds=grace_before_seconds,
    )
    result.windows_events = matched
    if not matched:
        return matched
    # Replace the generic event-log hint with a pointer to the attached evidence.
    for index, warning in enumerate(list(result.warnings)):
        if "Check the Windows Application event log" in warning:
            result.warnings[index] = warning.replace(
                "Check the Windows Application event log (.NET Runtime / Application Error) "
                "for an unhandled exception stack.",
                "Matching Windows event evidence is attached (see Windows events).",
            )
    for event in matched:
        if is_crash_event(event):
            result.warnings.append("Windows event evidence: " + describe_event(event))
    return matched
