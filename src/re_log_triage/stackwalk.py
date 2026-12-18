"""Optional integration with rust-minidump's ``minidump-stackwalk``.

The built-in dump reader only reports the exception module + offset. When a
``minidump-stackwalk`` binary is available (for example ``cargo install
minidump-stackwalk``), it can walk the crashing thread and optionally symbolicate
frames through a symbol server. The core tool stays standard-library only: this
module is used only when the user passes ``--stackwalk``.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Optional

from .models import StackFrame, StackwalkInfo
from .sanitize import sanitize_text

MAX_FRAMES = 48


class StackwalkError(ValueError):
    """Raised when minidump-stackwalk is missing or fails."""


def find_stackwalk_binary(explicit: Optional[str] = None) -> Optional[str]:
    if explicit and explicit not in ("auto", "yes"):
        if os.path.isfile(explicit):
            return explicit
        found = shutil.which(explicit)
        if not found:
            raise StackwalkError(f"minidump-stackwalk not found: {explicit}")
        return found
    for name in ("minidump-stackwalk", "minidump-stackwalk.exe"):
        found = shutil.which(name)
        if found:
            return found
    if explicit:
        raise StackwalkError(
            "minidump-stackwalk was not found on PATH; install it with "
            "'cargo install minidump-stackwalk' or pass --stackwalk PATH"
        )
    return None


def parse_stackwalk_json(
    payload: dict,
    sanitize: bool = True,
    binary: str = "",
) -> StackwalkInfo:
    """Parse the stable JSON output of minidump-stackwalk (all fields optional)."""

    def clean(value: object) -> str:
        text = "" if value is None else str(value)
        if sanitize and text:
            text = sanitize_text(text)
        return text

    info = StackwalkInfo(
        source="minidump-stackwalk",
        binary=clean(binary) if binary else "",
    )
    if not isinstance(payload, dict):
        raise StackwalkError("minidump-stackwalk JSON root is not an object")
    crash_info = payload.get("crash_info")
    if isinstance(crash_info, dict):
        info.crash_type = clean(crash_info.get("type"))
        info.crash_address = clean(crash_info.get("address"))
    threads = payload.get("threads")
    crashing = payload.get("crashing_thread")
    if isinstance(crashing, dict):
        tid = None
        threads_index = crashing.get("threads_index")
        if isinstance(threads, list) and isinstance(threads_index, int) and 0 <= threads_index < len(threads):
            candidate = threads[threads_index]
            if isinstance(candidate, dict) and isinstance(candidate.get("thread_id"), int):
                tid = candidate["thread_id"]
        if tid is None and isinstance(crash_info, dict) and isinstance(crash_info.get("crashing_thread"), int):
            tid = crash_info["crashing_thread"]
        info.crashing_thread_id = tid
        frames = crashing.get("frames")
        if isinstance(frames, list):
            for pos, raw in enumerate(frames[:MAX_FRAMES]):
                if not isinstance(raw, dict):
                    continue
                line = raw.get("line")
                info.frames.append(
                    StackFrame(
                        index=int(raw.get("frame", pos)) if isinstance(raw.get("frame"), int) else pos,
                        module=clean(raw.get("module")),
                        module_offset=clean(raw.get("module_offset") or raw.get("offset")),
                        function=clean(raw.get("function")),
                        file=clean(raw.get("file")),
                        line=line if isinstance(line, int) else None,
                        trust=clean(raw.get("trust")),
                    )
                )
    modules = payload.get("modules")
    if isinstance(modules, list):
        info.module_count = len(modules)
        info.loaded_symbols = sum(
            1 for m in modules if isinstance(m, dict) and m.get("loaded_symbols")
        )
    return info


def run_stackwalk(
    dump_path: str,
    binary: Optional[str] = None,
    symbols_urls: Optional[list[str]] = None,
    timeout: int = 90,
    sanitize: bool = True,
) -> StackwalkInfo:
    exe = find_stackwalk_binary(binary)
    if not exe:
        raise StackwalkError(
            "minidump-stackwalk was not found on PATH; install it with "
            "'cargo install minidump-stackwalk' or pass --stackwalk PATH"
        )
    args = [exe, "--json", "--pretty", "--no-interactive", dump_path]
    for url in symbols_urls or []:
        args += ["--symbols-url", url]
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise StackwalkError(f"minidump-stackwalk failed to start: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()[:300]
        raise StackwalkError(
            f"minidump-stackwalk exited with {proc.returncode}: {detail}"
        )
    text = proc.stdout.decode("utf-8", errors="replace").strip()
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise StackwalkError(f"minidump-stackwalk returned invalid JSON: {exc}") from exc
    return parse_stackwalk_json(payload, sanitize=sanitize, binary=exe)


def stackwalk_text(info: StackwalkInfo) -> str:
    """One-line plain-text description used in summaries and matrix cells."""
    if not info.frames:
        return "minidump-stackwalk: no frames"
    top = info.frames[0]
    label = top.function or f"{top.module or '?'} + {top.module_offset or '?'}"
    return f"minidump-stackwalk: {len(info.frames)} frame(s), top {label} [{top.trust or '?'}]"
