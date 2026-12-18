import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from re_log_triage.parser import analyze_bytes, analyze_file  # noqa: E402
from re_log_triage.sanitize import sanitize_text  # noqa: E402
from re_log_triage.compare import compare_analyses  # noqa: E402
from re_log_triage.render_html import (  # noqa: E402
    render_analysis_html,
    render_comparison_html,
)
from re_log_triage.render_markdown import (  # noqa: E402
    render_analysis_markdown,
    render_analysis_summary,
    render_comparison_markdown,
    render_comparison_summary,
)
from re_log_triage import cli  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
FIXTURE = FIXTURES / "sample.log"
FIXTURE_SCAN = FIXTURES / "scan_interleaved.log"


class ParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = FIXTURE.read_bytes()
        cls.result = analyze_bytes(cls.data, source_name="sample.log", sanitize=True)

    def test_meta(self):
        m = self.result.meta
        lines = self.data.decode("utf-8").splitlines()
        self.assertEqual(m.total_lines, len(lines))
        self.assertEqual(
            m.non_empty_lines, sum(1 for line in lines if line.strip())
        )
        self.assertEqual(m.first_timestamp, "2026-01-02 10:00:00.000")
        self.assertEqual(m.last_timestamp, "2026-01-02 10:00:30.500")
        self.assertEqual(m.level_counts["info"], 3)
        self.assertEqual(m.last_info_timestamp, "2026-01-02 10:00:04.000")
        self.assertEqual(len(m.sha256), 64)

    def test_blocks_and_groups(self):
        r = self.result
        self.assertEqual(r.call_stack_total, 4)
        self.assertEqual(r.kind_counts, {"invoke": 3, "global_crash": 1})
        groups = {(g.kind, g.rip, g.method): g for g in r.fault_groups}
        self.assertEqual(groups[("invoke", "aaaa0001", "Foo.bar")].count, 2)
        self.assertEqual(
            groups[
                (
                    "invoke",
                    "bbbb0002",
                    "System.Collections.Generic.Dictionary`2<System.Int32,Foo>..ctor",
                )
            ].count,
            1,
        )
        crash = groups[("global_crash", "deadbeef", "Crash.method")]
        self.assertEqual(crash.count, 1)
        self.assertEqual(crash.registers.get("RCX"), "1")
        self.assertGreater(r.avg_invoke_block_lines, 0)
        self.assertGreater(r.median_invoke_block_lines, 0)

    def test_invoke_errors_suppression_and_managed(self):
        r = self.result
        self.assertEqual(r.invoke_errors, 4)
        self.assertEqual(r.invoke_error_methods["Foo.bar"], 3)
        self.assertEqual(
            r.invoke_error_methods[
                "System.Collections.Generic.Dictionary`2<System.Int32,Foo>..ctor"
            ],
            1,
        )
        self.assertEqual(r.vmcontext_caught, 1)
        self.assertEqual(r.suppressed_total, 1)
        self.assertEqual(r.suppressed_repeats[0].rip, "aaaa0001")
        self.assertEqual(r.managed_exceptions, 1)
        self.assertEqual(
            r.managed_exception_types,
            {"System.Collections.Generic.KeyNotFoundException": 1},
        )

    def test_global_exception(self):
        r = self.result
        self.assertEqual(len(r.global_exceptions), 1)
        e = r.global_exceptions[0]
        self.assertEqual(e.code, "c0000005")
        self.assertEqual(e.rip, "deadbeef")
        self.assertEqual(e.method, "Crash.method")
        self.assertEqual(e.timestamp, "2026-01-02 10:00:20.000")

    def test_scripts_and_sanitisation(self):
        r = self.result
        self.assertEqual(len(r.scripts), 1)
        self.assertNotIn("alice", r.scripts[0].path)
        self.assertIn("<USER>", r.scripts[0].path)
        frames = "\n".join(r.fault_groups[0].sample_frames)
        self.assertNotIn("alice", frames)
        self.assertIn("<USER>", frames)

        raw = analyze_bytes(self.data, source_name="sample.log", sanitize=False)
        self.assertIn("alice", raw.scripts[0].path)
        self.assertIn("alice", "\n".join(raw.fault_groups[0].sample_frames))

    def test_signals(self):
        r = self.result
        self.assertTrue(
            any("[info] lines stop at" in w for w in r.warnings), r.warnings
        )
        self.assertFalse(
            any("only" in w and "suppression" in w for w in r.warnings), r.warnings
        )

    def test_empty_log(self):
        r = analyze_bytes(b"", source_name="empty.log")
        self.assertEqual(r.meta.total_lines, 0)
        self.assertEqual(r.call_stack_total, 0)
        self.assertTrue(any("No [REFramework] log lines" in w for w in r.warnings))

    def test_sanitize_text(self):
        self.assertEqual(
            sanitize_text(r"C:\Users\alice\Games\RE4\log.txt"),
            r"C:\Users\<USER>\Games\RE4\log.txt",
        )
        self.assertEqual(sanitize_text("/home/bob/re4/log.txt"), "/home/<USER>/re4/log.txt")


class RenderAndCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = analyze_file(str(FIXTURE), sanitize=True)

    def test_markdown(self):
        md = render_analysis_markdown(self.result)
        self.assertIn("# REFramework Log Triage Report", md)
        self.assertIn("Call stack dumps: **4**", md)
        self.assertIn("``System.Collections.Generic.Dictionary`2<System.Int32,Foo>..ctor``", md)
        self.assertNotIn("alice", md)
        self.assertIn("## Signals", md)
        self.assertIn("## Fault details", md)
        self.assertIn("Method (TDB or top frame)", md)
        self.assertIn("Block size definition:", md)

    def test_html(self):
        html = render_analysis_html(self.result)
        self.assertIn("&lt;System.Int32,Foo&gt;", html)
        self.assertNotIn("<System.Int32,Foo>", html)
        self.assertNotIn("alice", html)
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertIn('id="group-filter"', html)
        self.assertIn("Crash.method", html)
        self.assertIn("Method (TDB or top frame)", html)
        self.assertIn("Block size definition:", html)

    def test_plain_text_summary(self):
        scan = analyze_file(str(FIXTURE_SCAN), sanitize=True)
        text = render_analysis_summary(scan)
        self.assertTrue(text.startswith("REFramework log triage summary\n"))
        self.assertIn("Call stack dumps: 1 total", text)
        self.assertIn("Invoke errors: 1;", text)
        self.assertIn("Block size definition:", text)
        self.assertNotIn("#", text)
        self.assertNotIn("*", text)
        self.assertNotIn("`", text)

        cmp = compare_analyses(scan, scan)
        ctext = render_comparison_summary(cmp)
        self.assertTrue(ctext.startswith("REFramework log comparison summary\n"))
        self.assertIn("Total lines:", ctext)
        self.assertNotIn("#", ctext)
        self.assertNotIn("*", ctext)
        self.assertNotIn("`", ctext)

    def test_compare_rendering(self):
        cmp = compare_analyses(self.result, self.result)
        self.assertTrue(all(m.delta == 0 for m in cmp.metrics))
        self.assertEqual(len(cmp.groups), 3)
        md = render_comparison_markdown(cmp)
        html = render_comparison_html(cmp)
        self.assertIn("# REFramework Log Comparison", md)
        self.assertIn("Fault groups: before vs after", md)
        self.assertIn("<h1>REFramework Log Comparison</h1>", html)
        self.assertNotIn("alice", html)

    def test_cli_outputs(self):
        # mkdtemp without automatic cleanup: some sandboxed environments block
        # recursive deletion from Python. CI runners clean their temp dirs.
        tmp = tempfile.mkdtemp(prefix="re-log-triage-test-")
        md_path = os.path.join(tmp, "report.md")
        html_path = os.path.join(tmp, "report.html")
        json_path = os.path.join(tmp, "report.json")
        code = cli.main(
            [
                "analyze",
                str(FIXTURE),
                "--md",
                md_path,
                "--html",
                html_path,
                "--json",
                json_path,
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(md_path))
        self.assertTrue(os.path.isfile(html_path))
        with open(json_path, encoding="utf-8") as f:
            payload = json.load(f)
        self.assertEqual(payload["call_stack_total"], 4)
        with open(html_path, encoding="utf-8") as f:
            self.assertNotIn("alice", f.read())

        cmp_json = os.path.join(tmp, "cmp.json")
        code = cli.main(
            ["compare", str(FIXTURE), str(FIXTURE), "--json", cmp_json]
        )
        self.assertEqual(code, 0)
        with open(cmp_json, encoding="utf-8") as f:
            cmp_payload = json.load(f)
        self.assertEqual(len(cmp_payload["groups"]), 3)

        # --summary prints a plain-text evidence card to stdout.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["analyze", str(FIXTURE_SCAN), "--summary"])
        self.assertEqual(code, 0)
        summary = out.getvalue()
        self.assertIn("REFramework log triage summary", summary)
        self.assertNotIn("#", summary)
        self.assertNotIn("*", summary)
        self.assertNotIn("`", summary)

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(
                ["compare", str(FIXTURE_SCAN), str(FIXTURE_SCAN), "--summary"]
            )
        self.assertEqual(code, 0)
        csummary = out.getvalue()
        self.assertIn("REFramework log comparison summary", csummary)
        self.assertNotIn("#", csummary)


if __name__ == "__main__":
    unittest.main()
