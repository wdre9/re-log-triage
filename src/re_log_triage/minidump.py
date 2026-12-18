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

from .models import AnalysisResult, CrashDumpInfo, DumpModule, StackCandidate
from .sanitize import sanitize_text

MDMP_SIGNATURE = 0x504D444D
STREAM_THREAD_LIST = 3
STREAM_MODULE_LIST = 4
STREAM_EXCEPTION = 6
STREAM_SYSTEM_INFO = 7

# Offsets of the general purpose registers in an x64 CONTEXT structure.
_X64_CONTEXT_FLAG = 0x00100000
_X64_CONTEXT_MIN_SIZE = 0x100
_X64_REGISTER_OFFSETS = {
    "rax": 0x78, "rcx": 0x80, "rdx": 0x88, "rbx": 0x90,
    "rsp": 0x98, "rbp": 0xA0, "rsi": 0xA8, "rdi": 0xB0,
    "r8": 0xB8, "r9": 0xC0, "r10": 0xC8, "r11": 0xD0,
    "r12": 0xD8, "r13": 0xE0, "r14": 0xE8, "r15": 0xF0,
    "rip": 0xF8,
}
_REGISTER_ORDER = [
    "rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]
EXCEPTION_CODE_LABELS = {
    "c0000005": "access violation",
    "c0000094": "integer divide by zero",
    "c00000fd": "stack overflow",
    "c0000409": "stack buffer overrun / fail fast",
    "c000001d": "illegal instruction",
    "80000003": "breakpoint",
    "c0000006": "in-page I/O error",
    "c0000017": "out of memory",
}
_ACCESS_OPERATIONS = {0: "read", 1: "write", 8: "execute"}
_LOW_ADDRESS_THRESHOLD = 0x10000
STACK_SCAN_BYTES = 0x2000  # 8 KiB above RSP
STACK_SCAN_MAX_CANDIDATES = 48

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
            tid, _align, code, _eflags, _erec, eaddr, nparams, _unalign = (
                struct.unpack_from("<IIIIQQII", data, rva)
            )
            dump.exception_thread_id = tid
            dump.exception_code = f"{code:08x}"
            dump.exception_address = f"{eaddr:x}"
            exception_addr = eaddr
            params: list[int] = []
            for i in range(min(nparams, 15)):
                off = rva + 40 + i * 8
                if off + 8 > rva + size or off + 8 > len(data):
                    break
                (value,) = struct.unpack_from("<Q", data, off)
                params.append(value)
            dump.exception_parameters = [f"0x{value:x}" for value in params]
            _apply_exception_kind(dump, dump.exception_code, params)

    # Crashing-thread x64 context (registers) and stack memory location.
    crash_stack: Optional[tuple[int, int, int]] = None
    if STREAM_THREAD_LIST in streams and dump.exception_thread_id:
        rva, size = streams[STREAM_THREAD_LIST]
        if size >= 4:
            (thread_count,) = struct.unpack_from("<I", data, rva)
            for i in range(min(thread_count, 4096)):
                off = rva + 4 + i * 48
                if off + 48 > rva + size or off + 48 > len(data):
                    break
                thread_id, _suspend, _prio_class, _prio = struct.unpack_from(
                    "<IIII", data, off
                )
                if thread_id != dump.exception_thread_id:
                    continue
                stack_start, stack_size, stack_rva, ctx_size, ctx_rva = (
                    struct.unpack_from("<QIIII", data, off + 24)
                )
                if stack_start and stack_size and stack_rva:
                    crash_stack = (stack_start, stack_size, stack_rva)
                if (
                    ctx_rva
                    and ctx_size >= _X64_CONTEXT_MIN_SIZE
                    and ctx_rva + ctx_size <= len(data)
                ):
                    (flags,) = struct.unpack_from("<I", data, ctx_rva + 0x30)
                    if flags & _X64_CONTEXT_FLAG:
                        regs: dict[str, str] = {}
                        for name in _REGISTER_ORDER:
                            reg_off = ctx_rva + _X64_REGISTER_OFFSETS[name]
                            if reg_off + 8 > ctx_rva + ctx_size:
                                continue
                            (value,) = struct.unpack_from("<Q", data, reg_off)
                            regs[name] = f"0x{value:x}"
                        dump.registers = regs
                break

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
    ctx_rip = dump.registers.get("rip")
    if ctx_rip and dump.exception_address:
        try:
            rip_int = int(ctx_rip, 16)
            exc_int = int(dump.exception_address, 16)
        except ValueError:
            rip_int = exc_int = -1
        if rip_int >= 0 and rip_int != exc_int:
            location = ""
            for base, image_size, full_path in raw_modules:
                if base <= rip_int < base + image_size:
                    location = f" ({_basename(full_path)} + 0x{rip_int - base:x})"
                    break
            dump.context_note = (
                f"The saved thread context RIP {ctx_rip}{location} differs from the "
                f"exception address {dump.exception_address}; the registers may reflect "
                "exception dispatching rather than the faulting instruction."
            )
    if crash_stack is not None:
        _scan_stack(data, dump, crash_stack, raw_modules, categories)
    return dump


def _scan_stack(
    data: bytes,
    dump: CrashDumpInfo,
    crash_stack: tuple[int, int, int],
    raw_modules: list[tuple[int, int, str]],
    categories: dict[int, str],
) -> None:
    """Scan stack words above RSP for values pointing inside a loaded module.

    This is a heuristic candidate list (return addresses and stale pointers),
    not a call stack: there is no frame-pointer chain or unwind information.
    """
    stack_start, stack_size, stack_rva = crash_stack
    if stack_rva + stack_size > len(data):
        size = max(0, len(data) - stack_rva)
        if size < 8:
            return
        stack_size = size
    rsp: Optional[int] = None
    raw_rsp = dump.registers.get("rsp")
    if raw_rsp:
        try:
            value = int(raw_rsp, 16)
        except ValueError:
            value = -1
        if stack_start <= value < stack_start + stack_size:
            rsp = value
    scan_start = rsp if rsp is not None else stack_start
    scan_end = min(stack_start + stack_size, scan_start + STACK_SCAN_BYTES)
    first = stack_start + ((scan_start - stack_start + 7) // 8) * 8
    seen: set[int] = set()
    candidates: list[StackCandidate] = []
    for addr in range(first, scan_end, 8):
        (value,) = struct.unpack_from("<Q", data, stack_rva + (addr - stack_start))
        if not value or value in seen:
            continue
        for base, image_size, full_path in raw_modules:
            if base <= value < base + image_size:
                offset = value - base
                # Page-aligned offsets are usually base pointers or data, not return addresses.
                if offset and offset % 0x1000:
                    seen.add(value)
                    candidates.append(
                        StackCandidate(
                            stack_offset=f"+0x{addr - scan_start:x}",
                            value=f"0x{value:x}",
                            module=_basename(full_path),
                            module_offset=f"0x{offset:x}",
                            category=categories.get(base, "other"),
                        )
                    )
                break
        if len(candidates) >= STACK_SCAN_MAX_CANDIDATES:
            break
    dump.stack_candidates = candidates
    if candidates:
        base_label = "RSP" if rsp is not None else "the stack start (RSP unavailable)"
        dump.stack_scan_note = (
            f"Scanned {scan_end - scan_start:,} byte(s) of the crashing thread's stack from "
            f"{base_label} for 8-byte values pointing inside a loaded module (skipping "
            "page-aligned offsets and duplicates). These are candidate return addresses or "
            "pointers, not a call stack."
        )


def _apply_exception_kind(
    dump: CrashDumpInfo, code: str, params: list[int]
) -> None:
    """Turn the exception code and its parameters into a readable kind."""
    code = (code or "").lower()
    label = EXCEPTION_CODE_LABELS.get(code, "")
    if code == "c0000005" and len(params) >= 2:
        operation = _ACCESS_OPERATIONS.get(params[0])
        address = params[1]
        dump.exception_access_address = f"0x{address:x}"
        if operation:
            dump.exception_operation = operation
        parts = []
        if operation:
            parts.append(operation)
        if address < _LOW_ADDRESS_THRESHOLD:
            parts.append("null pointer")
        detail = ", ".join(parts) if parts else f"operation {params[0]}"
        dump.exception_kind = f"access violation ({detail})"
        return
    dump.exception_kind = label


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
        base_conflict = False
        if dump.faulting_module and last.module_path:
            log_mod = _basename(last.module_path)
            if log_mod.lower() == dump.faulting_module.lower():
                detail = f"same module {dump.faulting_module}"
                if last.module_base and dump.faulting_module_base:
                    try:
                        log_base = int(last.module_base, 16)
                        dump_base = int(dump.faulting_module_base, 16)
                    except ValueError:
                        log_base = dump_base = -1
                    if log_base >= 0 and dump_base >= 0:
                        if log_base == dump_base:
                            dump.module_base_check = "match"
                            detail += ", module base matches"
                        else:
                            dump.module_base_check = "mismatch"
                            base_conflict = True
                            note += (
                                f" ({detail}); but the log Module: base {last.module_base} "
                                f"differs from the dump module base {dump.faulting_module_base}"
                            )
                if not base_conflict:
                    note += f" ({detail})"
            else:
                note += (
                    f"; note: the log's Module line names {log_mod}, while the dump "
                    f"maps the address to {dump.faulting_module}"
                )
        if base_conflict:
            dump.log_match = "mismatch"
            dump.log_note = note + "."
            result.warnings.append(
                f"Crash dump {dump.source_name}: log Module: base {last.module_base} "
                f"differs from dump module base {dump.faulting_module_base} for "
                f"{dump.faulting_module} although RIP and exception code match; the dump "
                "and log likely come from different launches."
            )
        else:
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
