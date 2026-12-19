import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from re_log_triage.parser import analyze_file  # noqa: E402
from re_log_triage.render_markdown import render_analysis_summary  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"


class RealPatternTests(unittest.TestCase):
    def test_global_crash_without_tdb_uses_top_frame(self):
        r = analyze_file(str(FIXTURES / "global_no_tdb.log"), sanitize=True)
        self.assertEqual(r.call_stack_total, 1)
        self.assertEqual(r.kind_counts, {"global_crash": 1})
        g = r.fault_groups[0]
        self.assertEqual(g.kind, "global_crash")
        self.assertEqual(g.rip, "7ff001234567")
        self.assertEqual(g.method, "SomeTopFrame [nearest export, no TDB]")
        self.assertIn("SomeTopFrame [nearest export, no TDB] (C:\\Users\\<USER>\\Games\\RE4\\DD2.exe + 0x5f45)", g.sample_frames[0])
        self.assertEqual(len(r.global_exceptions), 1)
        self.assertEqual(r.global_exceptions[0].method, "SomeTopFrame [nearest export, no TDB]")
        self.assertNotIn("alice", render_analysis_summary(r))

    def test_interleaved_scan_info_in_invoke_block(self):
        r = analyze_file(str(FIXTURES / "scan_interleaved.log"), sanitize=True)
        self.assertEqual(r.call_stack_total, 1)
        self.assertEqual(r.kind_counts, {"invoke": 1})
        self.assertEqual(r.invoke_errors, 1)
        g = r.fault_groups[0]
        self.assertEqual(g.method, "Foo.bar")
        self.assertEqual(g.rip, "aaaa1111")
        # Call stack line + 2 Scan info lines + empty error line + 3 frames
        # (each with module and blank line) = 13 physical lines.
        self.assertEqual(g.avg_block_lines, 13.0)
        self.assertEqual(g.min_block_lines, 13)
        self.assertEqual(g.max_block_lines, 13)
        joined = "\n".join(g.sample_frames)
        self.assertIn("Foo.bar", joined)
        self.assertIn("Deeper.other", joined)
        self.assertIn("<USER>", joined)
        self.assertNotIn("alice", joined)
        self.assertTrue(any("Caught exception" in w for w in r.warnings), r.warnings)

    def test_suppressed_and_managed_exceptions(self):
        r = analyze_file(str(FIXTURES / "suppressed.log"), sanitize=True)
        self.assertEqual(r.call_stack_total, 1)
        self.assertEqual(r.kind_counts, {"invoke": 1})
        self.assertEqual(r.invoke_errors, 3)
        self.assertEqual(r.invoke_error_methods, {"app.Character.get_IsDrawedWeapon": 3})
        self.assertEqual(r.vmcontext_caught, 3)
        self.assertEqual(r.suppressed_total, 2)
        self.assertEqual(r.suppressed_repeats[0].rip, "7ff655d022b7")
        self.assertEqual(r.suppressed_repeats[0].count, 2)
        self.assertEqual(r.managed_exceptions, 2)
        self.assertEqual(
            r.managed_exception_types,
            {
                "System.Collections.Generic.KeyNotFoundException": 1,
                "System.InvalidOperationException": 1,
            },
        )
        self.assertEqual(r.warnings, [])

    def test_cjk_log_without_dumps(self):
        r = analyze_file(str(FIXTURES / "cjk_no_dumps.log"), sanitize=True)
        self.assertEqual(r.call_stack_total, 0)
        self.assertEqual(r.invoke_errors, 0)
        self.assertEqual(r.managed_exceptions, 0)
        self.assertEqual(len(r.scripts), 1)
        self.assertIn("<USER>", r.scripts[0].path)
        self.assertTrue(any("No Call stack dumps or invoke errors" in w for w in r.warnings))


if __name__ == "__main__":
    unittest.main()
