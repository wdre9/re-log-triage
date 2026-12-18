import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from re_log_triage.minidump import (  # noqa: E402
    correlate_log_and_dump,
    parse_minidump_bytes,
)
from re_log_triage.parser import analyze_bytes  # noqa: E402
from re_log_triage.render_html import render_analysis_html  # noqa: E402
from re_log_triage.render_markdown import (  # noqa: E402
    render_analysis_markdown,
    render_analysis_summary,
)

ENV_LOG = ROOT / "tests" / "fixtures" / "env_and_signals.log"
RIP = 0x7FF100001234
MODULE_BASE = 0x7FF100000000
MODULE_SIZE = 0x10000


GAME_BASE = 0x7FF700000000


def stack_blob(items, size=0x100):
    buf = bytearray(size)
    for offset, value in items:
        struct.pack_into("<Q", buf, offset, value)
    return bytes(buf)


def build_dump(code=0xC0000005, params=(0, 0, 0), address=RIP, registers=None, tid=4321, stack_bytes=None):
    """Build a minimal 64-bit MiniDumpNormal with exception params and an x64 context."""
    buf = bytearray(32)  # header placeholder
    streams = []

    def add(data):
        while len(buf) % 4:
            buf.append(0)
        rva = len(buf)
        buf.extend(data)
        return rva

    # SystemInfo
    streams.append((7, add(struct.pack("<HHHBBIIII", 9, 6, 0, 0, 0, 10, 0, 22631, 2)), 32))

    # Thread context (x64 CONTEXT)
    context = bytearray(0x4D0)
    struct.pack_into("<I", context, 0x30, 0x0010005F)  # CONTEXT_AMD64 | CONTEXT_ALL
    offsets = {"rax": 0x78, "rcx": 0x80, "rdx": 0x88, "rbx": 0x90, "rsp": 0x98,
               "rbp": 0xA0, "rsi": 0xA8, "rdi": 0xB0, "r8": 0xB8, "r9": 0xC0,
               "r10": 0xC8, "r11": 0xD0, "r12": 0xD8, "r13": 0xE0, "r14": 0xE8,
               "r15": 0xF0, "rip": 0xF8}
    ctx_regs = {"rip": address, "rsp": 0x14FF20, "rbp": 0x14FF60, "rax": 0x1234,
                "rcx": 0x5678, "rdx": 0x9ABC}
    ctx_regs.update(registers or {})
    for name, off in offsets.items():
        if name in ctx_regs:
            struct.pack_into("<Q", context, off, ctx_regs[name])
    ctx_rva = add(bytes(context))
    thread = struct.pack("<IIIIQ", tid, 1, 0x20, 0, 0x1000)
    if stack_bytes:
        stack_rva = add(stack_bytes)
        thread += struct.pack("<QII", 0x2000, len(stack_bytes), stack_rva)
    else:
        thread += struct.pack("<QII", 0x2000, 0, 0)
    thread += struct.pack("<II", len(context), ctx_rva)
    assert len(thread) == 48
    streams.append((3, add(struct.pack("<I", 1) + thread), 4 + 48))

    # Module list: game.exe + plugin my_mod.dll (the fixture log names the plugin).
    names = []
    entries = []
    for base, size, name in [
        (GAME_BASE, 0xE405000, r"C:\Games\TestGame\game.exe"),
        (MODULE_BASE, MODULE_SIZE, r"C:\Games\TestGame\reframework\plugins\my_mod.dll"),
    ]:
        raw = name.encode("utf-16le")
        name_rva = add(struct.pack("<I", len(raw)) + raw + b"\x00\x00")
        entry = struct.pack("<QIIII", base, size, 0, 0, name_rva)
        entries.append(entry + bytes(108 - len(entry)))
    streams.append((4, add(struct.pack("<I", len(entries)) + b"".join(entries)), 4 + 108 * len(entries)))

    # Exception stream: MINIDUMP_EXCEPTION_INFORMATION + parameters.
    exc = struct.pack("<IIIIQQII", tid, 0, code, 0, 0, address, len(params), 0)
    for i in range(15):
        exc += struct.pack("<Q", params[i] if i < len(params) else 0)
    streams.append((6, add(exc), len(exc)))

    streams.sort()
    dir_rva = add(b"".join(struct.pack("<III", st, size, rva) for st, rva, size in streams))
    struct.pack_into("<IIIIIIQ", buf, 0, 0x504D444D, 0xA793, len(streams), dir_rva, 0, 0, 0)
    return bytes(buf)


def correlate_with_log(dump, log_text=None):
    text = log_text if log_text is not None else ENV_LOG.read_text(encoding="utf-8")
    result = analyze_bytes(text.encode("utf-8"), source_name="env_and_signals.log")
    result.crash_dump = dump
    correlate_log_and_dump(result, dump)
    return result


class DumpDetailTests(unittest.TestCase):
    def test_read_violation_null_pointer_and_registers(self):
        d = parse_minidump_bytes(build_dump())
        self.assertEqual(d.exception_code, "c0000005")
        self.assertEqual(d.exception_kind, "access violation (read, null pointer)")
        self.assertEqual(d.exception_operation, "read")
        self.assertEqual(d.exception_access_address, "0x0")
        self.assertEqual(d.exception_parameters, ["0x0", "0x0", "0x0"])
        self.assertEqual(d.registers["rip"], f"0x{RIP:x}")
        self.assertEqual(d.registers["rsp"], "0x14ff20")
        self.assertEqual(d.registers["rbp"], "0x14ff60")
        self.assertEqual(d.registers["rax"], "0x1234")
        self.assertEqual(d.registers["r15"], "0x0")
        self.assertEqual(len(d.registers), 17)
        self.assertEqual(d.context_note, "")  # RIP equals the exception address

    def test_write_violation_with_data_address(self):
        d = parse_minidump_bytes(build_dump(params=(1, 0xDEADBEEF00, 0)))
        self.assertEqual(d.exception_kind, "access violation (write)")
        self.assertEqual(d.exception_operation, "write")
        self.assertEqual(d.exception_access_address, "0xdeadbeef00")
        self.assertNotIn("null pointer", d.exception_kind)

    def test_execute_violation(self):
        d = parse_minidump_bytes(build_dump(params=(8, 0x10, 0)))
        self.assertEqual(d.exception_kind, "access violation (execute, null pointer)")
        self.assertEqual(d.exception_operation, "execute")

    def test_other_exception_codes(self):
        self.assertEqual(parse_minidump_bytes(build_dump(code=0xC0000094, params=())).exception_kind, "integer divide by zero")
        self.assertEqual(parse_minidump_bytes(build_dump(code=0xC00000FD, params=())).exception_kind, "stack overflow")
        unknown = parse_minidump_bytes(build_dump(code=0xDEADBEEF, params=()))
        self.assertEqual(unknown.exception_kind, "")
        self.assertEqual(unknown.exception_access_address, "")
        self.assertEqual(unknown.exception_operation, "")

    def test_context_rip_differs_from_exception_address(self):
        d = parse_minidump_bytes(build_dump(registers={"rip": MODULE_BASE + 0x100}))
        self.assertEqual(d.registers["rip"], f"0x{MODULE_BASE + 0x100:x}")
        self.assertIn("differs from the exception address", d.context_note)
        self.assertIn("my_mod.dll + 0x100", d.context_note)

    def test_module_base_match(self):
        d = parse_minidump_bytes(build_dump())
        result = correlate_with_log(d)
        self.assertEqual(d.log_match, "match")
        self.assertEqual(d.module_base_check, "match")
        self.assertIn("module base matches)", d.log_note)
        self.assertFalse(any("differs from dump module base" in w for w in result.warnings))

    def test_module_base_mismatch(self):
        text = ENV_LOG.read_text(encoding="utf-8").replace("Module: 7ff100000000", "Module: 7ff200000000")
        self.assertIn("7ff200000000", text)
        d = parse_minidump_bytes(build_dump())
        result = correlate_with_log(d, text)
        self.assertEqual(d.log_match, "mismatch")
        self.assertEqual(d.module_base_check, "mismatch")
        self.assertIn("differs from the dump module base", d.log_note)
        self.assertTrue(any("differs from dump module base 0x7ff100000000" in w for w in result.warnings))

    def test_rendering_kind_parameters_and_registers(self):
        d = parse_minidump_bytes(build_dump(params=(1, 0xDEADBEEF00, 0)))
        result = correlate_with_log(d)
        md = render_analysis_markdown(result)
        self.assertIn("access violation (write)", md)
        self.assertIn("data address `0xdeadbeef00`", md)
        self.assertIn("Exception parameters: #1 `0x1`, #2 `0xdeadbeef00`, #3 `0x0`", md)
        self.assertIn("Registers (crashing thread context): RIP `0x7ff100001234`, RSP `0x14ff20`", md)
        self.assertNotIn("Context note:", md)
        summary = render_analysis_summary(result)
        self.assertIn("Exception: 0xc0000005 — access violation (write) at 0x7ff100001234", summary)
        self.assertIn("Exception parameters: param 1 0x1, param 2 0xdeadbeef00, param 3 0x0", summary)
        self.assertIn("Registers: RIP 0x7ff100001234 RSP 0x14ff20 RBP 0x14ff60 RAX 0x1234", summary)
        self.assertIn("(+9 in the full report)", summary)
        html = render_analysis_html(result)
        self.assertIn("access violation (write)", html)
        self.assertIn("Exception parameters", html)
        self.assertIn("<b>Registers</b>", html)

    def test_summary_has_no_markdown_markers_with_context_note(self):
        d = parse_minidump_bytes(build_dump(registers={"rip": 0x7FF809F11864}))
        # Give the module list an owner for the context RIP via an unmapped value:
        result = correlate_with_log(d)
        self.assertTrue(d.context_note)
        summary = render_analysis_summary(result)
        for ch in "#*`":
            self.assertNotIn(ch, summary)
        self.assertIn("Context note:", summary)


class StackScanTests(unittest.TestCase):
    def _dump(self, registers=None):
        items = [
            (0x20, MODULE_BASE + 0x1234),        # kept: plugin return-address-like value
            (0x28, MODULE_BASE + 0x0),           # skipped: module base
            (0x30, MODULE_BASE + 0x2000),        # skipped: page-aligned offset
            (0x38, GAME_BASE + 0x1500),          # kept: game exe
            (0x40, MODULE_BASE + 0x1234),        # skipped: duplicate value
            (0x48, 0x1234),                      # skipped: not inside any module
            (0x50, MODULE_BASE + 0x3005),        # kept: second plugin candidate
        ]
        return parse_minidump_bytes(build_dump(registers=registers, stack_bytes=stack_blob(items)))

    def test_candidates_from_rsp(self):
        d = self._dump(registers={"rsp": 0x2000})
        self.assertEqual([c.stack_offset for c in d.stack_candidates], ["+0x20", "+0x38", "+0x50"])
        self.assertEqual([c.module for c in d.stack_candidates], ["my_mod.dll", "game.exe", "my_mod.dll"])
        self.assertEqual([c.module_offset for c in d.stack_candidates], ["0x1234", "0x1500", "0x3005"])
        self.assertEqual([c.category for c in d.stack_candidates], ["plugin", "game_exe", "plugin"])
        self.assertEqual(d.stack_candidates[0].value, f"0x{MODULE_BASE + 0x1234:x}")
        self.assertIn("Scanned 256 byte(s)", d.stack_scan_note)
        self.assertIn("from RSP", d.stack_scan_note)
        self.assertIn("not a call stack", d.stack_scan_note)

    def test_candidates_when_rsp_outside_stack(self):
        d = self._dump(registers={"rsp": 0x999999})
        self.assertEqual([c.stack_offset for c in d.stack_candidates], ["+0x20", "+0x38", "+0x50"])
        self.assertIn("the stack start (RSP unavailable)", d.stack_scan_note)

    def test_no_stack_memory_no_candidates(self):
        d = parse_minidump_bytes(build_dump())
        self.assertEqual(d.stack_candidates, [])
        self.assertEqual(d.stack_scan_note, "")

    def test_rendering_stack_candidates(self):
        d = self._dump(registers={"rsp": 0x2000})
        result = correlate_with_log(d)
        md = render_analysis_markdown(result)
        self.assertIn("**Stack scan candidates (3):**", md)
        self.assertIn("| `+0x20` |", md)
        self.assertIn("my_mod.dll", md)
        summary = render_analysis_summary(result)
        self.assertIn("Stack scan: 3 candidate(s) from stack memory", summary)
        self.assertIn("+0x20 from RSP: my_mod.dll + 0x1234", summary)
        self.assertNotIn("more candidate(s) in the full report", summary)
        for ch in "#*`":
            self.assertNotIn(ch, summary)
        html = render_analysis_html(result)
        self.assertIn("<b>Stack scan candidates (3)</b>", html)
        self.assertIn("<th>Stack offset</th>", html)


if __name__ == "__main__":
    unittest.main()
