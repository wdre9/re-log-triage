import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from re_log_triage import cli  # noqa: E402
from re_log_triage.compare import compare_analyses  # noqa: E402
from re_log_triage.models import test_totals  # noqa: E402
from re_log_triage.parser import analyze_bytes, analyze_file  # noqa: E402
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

FIXTURES = ROOT / "tests" / "fixtures"
RFTEST_RUN = FIXTURES / "rftest_run.log"
RFTEST_BEFORE = FIXTURES / "rftest_before.log"
RFTEST_AFTER = FIXTURES / "rftest_after.log"
PLAIN_SAMPLE = FIXTURES / "sample.log"


class RftestParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = analyze_file(str(RFTEST_RUN), sanitize=True)
        cls.suites = {s.suite: s for s in cls.result.test_suites}

    def test_suites_and_totals(self):
        self.assertEqual(set(self.suites), {"csharp", "api", "regression"})
        self.assertEqual(
            test_totals(self.result.test_suites),
            {
                "passed": 6,
                "failed": 0,
                "skipped": 1,
                "pending": 1,
                "pending_resolved": 1,
            },
        )
        csharp = self.suites["csharp"]
        self.assertEqual(
            (csharp.passed, csharp.failed, csharp.skipped, csharp.pending), (3, 0, 0, 1)
        )
        self.assertEqual(csharp.pending_resolved, 1)
        self.assertEqual(csharp.done_snapshots, 2)
        self.assertEqual((csharp.done_pass, csharp.done_fail, csharp.done_skip), (3, 1, 0))
        self.assertTrue(csharp.counts_match_done)
        # The final DONE counts pending FAIL entries inside fail=, so the
        # computed states (failed + pending) must line up with it.
        self.assertEqual(csharp.failed + csharp.pending, csharp.done_fail)

        api = self.suites["api"]
        self.assertEqual((api.passed, api.failed, api.skipped, api.pending), (2, 0, 0, 0))
        self.assertTrue(api.counts_match_done)
        regression = self.suites["regression"]
        self.assertEqual(
            (regression.passed, regression.failed, regression.skipped, regression.pending),
            (1, 0, 1, 0),
        )
        self.assertTrue(regression.counts_match_done)

    def test_last_write_wins_per_test_name(self):
        csharp = self.suites["csharp"]
        self.assertEqual(len(csharp.tests), 4)
        by_name = {t.name: t for t in csharp.tests}
        self.assertEqual(by_name["Callback(UpdateBehavior, Pre) fires"].status, "PASS")
        self.assertEqual(by_name["Callback(UpdateBehavior, Pre) fires"].detail, "30 calls")
        self.assertEqual(
            by_name["finalizing a released ManagedObject does not read unmapped native memory"].status,
            "PENDING",
        )
        self.assertEqual(by_name["ValueType address stays fixed across compacting GC"].status, "PASS")
        self.assertEqual([t.name for t in csharp.by_status("PASS")], [
            "Callback(UpdateBehavior, Pre) fires",
            "ValueType address stays fixed across compacting GC",
            "callback path check",
        ])
        self.assertEqual(
            [t.name for t in csharp.by_status("PENDING")],
            ["finalizing a released ManagedObject does not read unmapped native memory"],
        )

    def test_paths_are_sanitised(self):
        dumped = json.dumps(self.result.to_dict(), ensure_ascii=False)
        self.assertNotIn("alice", dumped)
        self.assertIn("C:\\\\Users\\\\<USER>\\\\AppData", dumped)
        raw = analyze_file(str(RFTEST_RUN), sanitize=False)
        self.assertIn("alice", json.dumps(raw.to_dict(), ensure_ascii=False))

    def test_warning_mentions_rftest_instead_of_zero_signal(self):
        self.assertTrue(
            any("No Call stack dumps or invoke errors" in w and "rftest suite results are present" in w
                for w in self.result.warnings),
            self.result.warnings,
        )
        self.assertFalse(any("last DONE line reports" in w for w in self.result.warnings))

    def test_done_mismatch_warning(self):
        data = (
            "[2026-01-02 10:00:00.000] [REFramework] [info] [rftest] api: PASS one -- ok\n"
            "[2026-01-02 10:00:00.001] [REFramework] [info] [rftest] api: DONE pass=5 fail=0 skip=0 (results written)\n"
        ).encode("utf-8")
        r = analyze_bytes(data, source_name="mismatch.log")
        self.assertEqual(len(r.test_suites), 1)
        self.assertIs(r.test_suites[0].counts_match_done, False)
        self.assertTrue(any("last DONE line reports pass=5 fail=0 skip=0" in w for w in r.warnings), r.warnings)

    def test_fault_plus_rftest_adds_caution_signal(self):
        data = (
            "[2026-01-02 10:00:00.000] [REFramework] [error] RIP: aaaa0001\n"
            "[2026-01-02 10:00:00.000] [REFramework] [error] Call stack:\n"
            "[2026-01-02 10:00:00.001] [REFramework] [error] Exception thrown in REMethodDefinition::invoke for Foo.bar\n"
            "[2026-01-02 10:00:00.002] [REFramework] [info] [rftest] api: PASS one -- ok\n"
            "[2026-01-02 10:00:00.003] [REFramework] [info] [rftest] api: DONE pass=1 fail=0 skip=0 (results written)\n"
        ).encode("utf-8")
        r = analyze_bytes(data, source_name="fault_and_tests.log")
        self.assertEqual(r.call_stack_total, 1)
        self.assertEqual(r.test_suites[0].passed, 1)
        self.assertTrue(
            any("Call stack dumps in a test run may be triggered on purpose" in w for w in r.warnings),
            r.warnings,
        )


class RftestRenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = analyze_file(str(RFTEST_RUN), sanitize=True)

    def test_markdown_report(self):
        md = render_analysis_markdown(self.result)
        self.assertIn("## Test suites", md)
        self.assertIn("6** passed", md)
        self.assertIn("Unresolved pending tests (1):", md)
        self.assertIn("finalizing a released ManagedObject", md)
        self.assertIn("Skipped tests (1):", md)
        self.assertIn("1 pending entry later resolved to PASS", md)
        self.assertNotIn("alice", md)

    def test_html_report(self):
        html = render_analysis_html(self.result)
        self.assertIn("<h2>Test suites</h2>", html)
        self.assertIn("Tests passed", html)
        self.assertIn("Unresolved pending tests (1)", html)
        self.assertIn("finalizing a released ManagedObject", html)
        self.assertNotIn("alice", html)
        self.assertNotIn("http://", html)

    def test_plain_text_summary(self):
        text = render_analysis_summary(self.result)
        self.assertIn(
            "Test suites: 3 suite(s), 6 passed, 0 failed, 1 skipped, 1 pending unresolved", text
        )
        self.assertIn("csharp: 3 passed, 0 failed, 0 skipped, 1 pending, 1 pending resolved", text)
        self.assertIn("Unresolved pending tests (1):", text)
        self.assertIn("Skipped tests (1):", text)
        self.assertNotIn("#", text)
        self.assertNotIn("*", text)
        self.assertNotIn("`", text)


class RftestCompareTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = analyze_file(str(RFTEST_BEFORE), sanitize=True)
        cls.after = analyze_file(str(RFTEST_AFTER), sanitize=True)
        cls.cmp = compare_analyses(cls.before, cls.after)

    def test_test_metrics(self):
        rows = {m.key: m for m in self.cmp.metrics}
        self.assertEqual((rows["tests_passed"].before, rows["tests_passed"].after), (2.0, 3.0))
        self.assertEqual((rows["tests_failed"].before, rows["tests_failed"].after), (1.0, 1.0))
        self.assertEqual((rows["tests_pending"].before, rows["tests_pending"].after), (1.0, 0.0))
        self.assertEqual((rows["tests_skipped"].before, rows["tests_skipped"].after), (0.0, 0.0))

    def test_change_classification(self):
        changes = {c.name: c for c in self.cmp.test_changes}
        self.assertEqual(
            set(changes),
            {"Test A", "Test B", "Test D", "Test E"},
        )
        self.assertEqual(changes["Test A"].change, "fixed")
        self.assertEqual(changes["Test A"].before, "FAIL")
        self.assertEqual(changes["Test A"].after, "PASS")
        self.assertEqual(changes["Test B"].change, "still_failing")
        self.assertEqual(changes["Test B"].before, "PENDING")
        self.assertEqual(changes["Test B"].after, "FAIL")
        self.assertIn("16 MiB", changes["Test B"].after_detail)
        self.assertEqual(changes["Test D"].change, "added")
        self.assertEqual(changes["Test E"].change, "removed")

    def test_rendering(self):
        md = render_comparison_markdown(self.cmp)
        self.assertIn("## Test results: before vs after", md)
        self.assertIn("### Test changes", md)
        self.assertIn("Fixed (FAIL -> PASS) (1):", md)
        self.assertIn("Still failing (1):", md)
        self.assertIn("PENDING → FAIL", md)
        self.assertIn("Removed tests (1):", md)

        html = render_comparison_html(self.cmp)
        self.assertIn("Test results: before vs after", html)
        self.assertIn("Test changes", html)
        self.assertIn("Test A", html)
        self.assertIn("Test E", html)

        text = render_comparison_summary(self.cmp)
        self.assertIn("Tests passed: 2 to 3 (+1, +50.0%)", text)
        self.assertIn("Tests pending unresolved: 1 to 0 (-1, -100.0%)", text)
        self.assertIn("Test suites:", text)
        self.assertIn("Fixed (FAIL -> PASS): csharp: Test A", text)
        self.assertIn("Still failing: csharp: Test B (PENDING -> FAIL)", text)
        self.assertNotIn("#", text)
        self.assertNotIn("*", text)
        self.assertNotIn("`", text)

    def test_no_test_section_for_plain_logs(self):
        plain = analyze_file(str(PLAIN_SAMPLE), sanitize=True)
        cmp = compare_analyses(plain, plain)
        self.assertEqual(cmp.test_changes, [])
        self.assertFalse(any(m.key.startswith("tests_") for m in cmp.metrics))
        self.assertNotIn("Test results: before vs after", render_comparison_markdown(cmp))
        self.assertNotIn("Test results: before vs after", render_comparison_html(cmp))
        self.assertNotIn("Test suites:", render_comparison_summary(cmp))

    def test_cli_json(self):
        tmp = tempfile.mkdtemp(prefix="re-log-triage-rftest-")
        out_json = os.path.join(tmp, "single.json")
        self.assertEqual(cli.main(["analyze", str(RFTEST_RUN), "--json", out_json]), 0)
        with open(out_json, encoding="utf-8") as f:
            payload = json.load(f)
        suites = {s["suite"]: s for s in payload["test_suites"]}
        self.assertEqual(suites["csharp"]["pending"], 1)
        self.assertEqual(suites["csharp"]["pending_resolved"], 1)
        self.assertTrue(suites["csharp"]["counts_match_done"])

        cmp_json = os.path.join(tmp, "compare.json")
        self.assertEqual(
            cli.main(["compare", str(RFTEST_BEFORE), str(RFTEST_AFTER), "--json", cmp_json]), 0
        )
        with open(cmp_json, encoding="utf-8") as f:
            cmp_payload = json.load(f)
        self.assertEqual(len(cmp_payload["test_changes"]), 4)
        self.assertIn("tests_passed", [m["key"] for m in cmp_payload["metrics"]])


if __name__ == "__main__":
    unittest.main()
