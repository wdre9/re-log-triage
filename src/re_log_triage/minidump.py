"""Offline parser for REFramework crash dumps (Windows minidump, MiniDumpNormal).

REFramework writes ``reframework_crash.dmp`` with MiniDumpWriteDump(MiniDumpNormal):
it contains the exception record, the module list and thread contexts, but no
full process memory. This module reads the exception and module streams with the
standard library only and maps the faulting address to a module + offset.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import struct
from typing import Optional

from .models import AnalysisResult, CrashDumpInfo, DumpModule
from .sanitize import sanitize_text

MDMP_SIGNATURE = 0x504D444D
STREAM_MODULE_LIST = 4
STREAM_EXCEPTION = 6
STREAM_SYSTEM_INFO = 7

ARCH_LABELS = {0: "x86", 9: "x64", 12: "ARM64"}
CATEGORY_ORDER = {
    "game_exe": 0,
    "reframework": 1,
    "plugin": 2,
    "game_dir": 3,
    "other": 4,
    "unmapped": 5,
    "system": 6,
}
_WINDOWS_PATH_RE = re.compile(r"^[a-z]:\\(?:windows|winnt)\\")
_MODULE_STRIDE = 108  # sizeof(MINIDUMP_MODULE) on 64-bit builds


class MinidumpError(ValueError):
    """The file is not a readable Windows minidump."""


def _read_utf16_string(data: bytes, rva: int, limit: int = 4096) -> str:
    if rva <= 0 or rva + 4 > len(data):
        return ""
    (length,) = struct.unpack_from("<I", data, rva)
    length = min(length, limit)
    raw = data[rva + 4 : rva + 4 + length]
    return raw.decode("utf-16le", errors="replace").rstrip("\x00")


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path)[-1]


def _dirname_lower(path: str) -> str:
    parts = re.split(r"[\\/]", path)
    return "\\".join(parts[:-1]).lower()


def _is_system(path: str) -> bool:
    return bool(_WINDOWS_PATH_RE.match(path.lower()))


def _classify(path: str, game_exe: str, game_dir: str) -> str:
    lower = path.lower()
    base = _basename(lower)
    if _is_system(path):
        return "system"
    if "\\reframework\\plugins\\" in lower:
        return "plugin"
    if base == "dinput8.dll" or (
        base.startswith("reframework") and base.endswith(".dll")
    ):
        return "reframework"
    if game_exe and base == game_exe:
        return "game_exe"
    if game_dir and (
        _dirname_lower(path) == game_dir or lower.startswith(game_dir + "\\")
    ):
        return "game_dir"
    return "other"


def parse_minidump_bytes(
    data: bytes,
    source_name: str = "<memory>",
    sanitize: bool = True,
) -> CrashDumpInfo:
    if len(data) < 32:
        raise MinidumpError("file is too small to be a minidump")
    sig, _version, nstreams, dir_rva, _checksum, _timestamp, _flags = struct.unpack_from(
        "<IIIIIIQ", data, 0
    )
    if sig != MDMP_SIGNATURE:
        raise MinidumpError("not a Windows minidump (missing MDMP signature)")
    if nstreams > 4096 or dir_rva + nstreams * 12 > len(data):
        raise MinidumpError("minidump stream directory is out of range")

    streams: dict[int, tuple[int, int]] = {}
    for i in range(nstreams):
        stype, size, rva = struct.unpack_from("<III", data, dir_rva + i * 12)
        if size and rva and rva + size <= len(data):
            streams[stype] = (rva, size)

    dump = CrashDumpInfo(
        source_name=sanitize_text(source_name) if sanitize else source_name,
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
    )

    if STREAM_SYSTEM_INFO in streams:
        rva, size = streams[STREAM_SYSTEM_INFO]
        if size >= 32:
            arch, _level, _rev, _ncpu, _ptype, major, minor, build, _plat = (
                struct.unpack_from("<HHHBBIIII", data, rva)
            )
            dump.processor_arch = ARCH_LABELS.get(arch, f"arch {arch}")
            if major or minor or build:
                dump.os_version = f"{major}.{minor}.{build}"

    exception_addr: Optional[int] = None
    if STREAM_EXCEPTION in streams:
        rva, size = streams[STREAM_EXCEPTION]
        if size >= 32:
            tid, _align, code, _eflags, _erec, eaddr, _nparams, _unalign = (
                struct.unpack_from("<IIIIQQII", data, rva)
            )
            dump.exception_thread_id = tid
            dump.exception_code = f"{code:08x}"
            dump.exception_address = f"{eaddr:x}"
            exception_addr = eaddr

    raw_modules: list[tuple[int, int, str]] = []
    if STREAM_MODULE_LIST in streams:
        rva, size = streams[STREAM_MODULE_LIST]
        if size >= 4:
            (count,) = struct.unpack_from("<I", data, rva)
            for i in range(min(count, 10000)):
                off = rva + 4 + i * _MODULE_STRIDE
                if off + _MODULE_STRIDE > len(data):
                    break
                base, image_size, _cksum, _tstamp, name_rva = struct.unpack_from(
                    "<QIIII", data, off
                )
                name = _read_utf16_string(data, name_rva)
                if name:
                    raw_modules.append((base, image_size, name))
    dump.module_count = len(raw_modules)

    exe_candidates = [
        (size, name)
        for _base, size, name in raw_modules
        if name.lower().endswith(".exe") and not _is_system(name)
    ]
    game_exe = ""
    game_dir = ""
    if exe_candidates:
        _size, game_exe_path = max(exe_candidates)
        game_exe = _basename(game_exe_path.lower())
        game_dir = _dirname_lower(game_exe_path)

    categories: dict[int, str] = {}
    interesting: list[DumpModule] = []
    plugins: set[str] = set()
    for index, (base, image_size, full_path) in enumerate(raw_modules):
        category = _classify(full_path, game_exe, game_dir)
        categories[base] = category
        if category == "system":
            continue
        name = _basename(full_path)
        if category == "plugin":
            plugins.add(name)
        interesting.append(
            DumpModule(
                name=name,
                path=sanitize_text(full_path) if sanitize else full_path,
                base=f"0x{base:x}",
                size=image_size,
                category=category,
            )
        )
    interesting.sort(key=lambda m: (CATEGORY_ORDER.get(m.category, 9), m.name.lower()))
    dump.non_system_modules = interesting
    dump.plugins = sorted(plugins, key=str.lower)

    if exception_addr is not None:
        fault = None
        for base, image_size, full_path in raw_modules:
            if base <= exception_addr < base + image_size:
                fault = (base, image_size, full_path)
                break
        if fault is None:
            dump.faulting_category = "unmapped"
        else:
            base, _image_size, full_path = fault
            dump.faulting_module = _basename(full_path)
            dump.faulting_module_path = (
                sanitize_text(full_path) if sanitize else full_path
            )
            dump.faulting_module_base = f"0x{base:x}"
            dump.faulting_module_offset = f"0x{exception_addr - base:x}"
            dump.faulting_category = categories.get(base, "other")
    return dump


def parse_minidump_file(
    path: str,
    sanitize: bool = True,
    source_name: Optional[str] = None,
) -> CrashDumpInfo:
    with io.open(path, "rb") as f:
        data = f.read()
    return parse_minidump_bytes(
        data,
        source_name=source_name or os.path.basename(path),
        sanitize=sanitize,
    )


def correlate_log_and_dump(result: AnalysisResult, dump: CrashDumpInfo) -> None:
    """Compare the dump exception with the last 'Exception occurred' block."""
    if not dump.exception_address:
        dump.log_match = "no-dump-exception"
        dump.log_note = "The dump has no exception stream to compare."
        return
    if not result.global_exceptions:
        dump.log_match = "no-log-exception"
        dump.log_note = (
            "The log has no 'Exception occurred:' block to compare with the dump."
        )
        return
    last = result.global_exceptions[-1]
    log_rip = (last.rip or "").lower().removeprefix("0x")
    dump_rip = dump.exception_address.lower()
    code_match = (not last.code) or last.code.lower() == dump.exception_code.lower()
    if log_rip == dump_rip and code_match:
        dump.log_match = "match"
        note = (
            f"The dump exception ({dump.exception_code} at 0x{dump_rip}) matches "
            "the last 'Exception occurred' block in the log"
        )
        if dump.faulting_module and last.module_path:
            log_mod = _basename(last.module_path)
            if log_mod.lower() == dump.faulting_module.lower():
                note += f" (same module {dump.faulting_module})"
            else:
                note += (
                    f"; note: the log's Module line names {log_mod}, while the dump "
                    f"maps the address to {dump.faulting_module}"
                )
        dump.log_note = note + "."
    else:
        dump.log_match = "mismatch"
        reasons = []
        if log_rip != dump_rip:
            reasons.append(
                f"log RIP {last.rip or 'unknown'} vs dump 0x{dump_rip}"
            )
        if not code_match:
            reasons.append(f"log code {last.code} vs dump {dump.exception_code}")
        dump.log_note = (
            "The dump does not match the last 'Exception occurred' block in the log ("
            + "; ".join(reasons)
            + "); they may come from different runs."
        )
        result.warnings.append(
            f"Crash dump {dump.source_name} does not match the last exception in the "
            f"log: {'; '.join(reasons)}. The dump may be from a different run."
        )
    if dump.faulting_category == "plugin" and dump.faulting_module:
        result.warnings.append(
            f"The crash dump exception is inside REFramework plugin "
            f"{dump.faulting_module} (+{dump.faulting_module_offset})."
        )
