import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from re_log_triage import cli  # noqa: E402
from re_log_triage.compare import compare_analyses  # noqa: E402
from re_log_triage.matrix import (  # noqa: E402
    build_matrix,
    render_matrix_html,
    render_matrix_markdown,
    render_matrix_summary,
    resolve_run_input,
)
from re_log_triage.parser import analyze_bytes  # noqa: E402
from re_log_triage.render_html import render_comparison_html  # noqa: E402
from re_log_triage.render_markdown import (  # noqa: E402
    render_comparison_markdown,
    render_comparison_summary,
)

FIXTURES = ROOT / "tests" / "fixtures"


def make_run_dir(base: Path, name: str, log_fixture: str, with_dump: bool) -> Path:
    run = base / name
    run.mkdir(parents=True)
    shutil.copyfile(FIXTURES / log_fixture, run / "re2_framework_log.txt")
    if with_dump:
        shutil.copyfile(FIXTURES / "sample_crash.dmp", run / "reframework_crash.dmp")
    return run


class MatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="re-log-triage-matrix-"))
        cls.after_dir = make_run_dir(cls.tmp, "re4-pr-run", "rftest_after.log", True)
        cls.env_dir = make_run_dir(cls.tmp, "re4-env-run", "env_and_signals.log", True)
        cls.log_file = str(FIXTURES / "rftest_run.log")
        cls.matrix = build_matrix(
            [str(cls.after_dir), cls.log_file, str(cls.env_dir)],
            labels=["after run", "fixture run", "env run"],
        )
        cls.rows = {r.label: r for r in cls.matrix.rows}

    def test_resolve_and_labels(self):
        log, dump = resolve_run_input(str(self.after_dir))
        self.assertEqual(os.path.basename(log), "re2_framework_log.txt")
        self.assertEqual(os.path.basename(dump), "reframework_crash.dmp")
        log2, dump2 = resolve_run_input(str(self.env_dir))
        self.assertIsNotNone(dump2)
        log3, dump3 = resolve_run_input(self.log_file)
        self.assertEqual(os.path.basename(log3), "rftest_run.log")
        self.assertIsNone(dump3)
        # Default label: parent folder name for run folders, file name for loose logs.
        default = build_matrix([str(self.after_dir), self.log_file])
        self.assertEqual(default.rows[0].label, "re4-pr-run")
        self.assertEqual(default.rows[1].label, "rftest_run.log")

    def test_rows_after_run(self):
        row = self.rows["after run"]
        self.assertEqual(
            (row.tests_passed, row.tests_failed, row.tests_skipped, row.tests_pending),
            (3, 1, 0, 0),
        )
        self.assertEqual(row.suites, "csharp 3/1/0/0")
        self.assertTrue(any("Test B [fail]" in item for item in row.failing))
        self.assertEqual(row.dump_source, "reframework_crash.dmp")
        self.assertIn("my_mod.dll + 0x1234", row.crash_dump)
        self.assertIn("log cross-check: no-log-exception", row.crash_dump)

    def test_rows_fixture_run(self):
        row = self.rows["fixture run"]
        self.assertEqual(
            (row.tests_passed, row.tests_failed, row.tests_skipped, row.tests_pending),
            (6, 0, 1, 1),
        )
        self.assertTrue(any("finalizing" in item and "[pending]" in item for item in row.failing))
        self.assertEqual(row.crash_dump, "")
        self.assertTrue(
            any("still pending/unresolved and the log has no clean shutdown line" in w for w in row.warnings),
            row.warnings,
        )

    def test_rows_env_run(self):
        row = self.rows["env run"]
        self.assertEqual(row.game, "re4")
        self.assertEqual(row.tdb_version, "71")
        self.assertEqual(row.ref_commit, "abcdef12")
        self.assertEqual(row.dumps, 1)
        self.assertEqual(row.top_fault, "Foo.bar x1")
        self.assertIn("my_mod.dll + 0x1234", row.crash_dump)
        self.assertIn("log cross-check: match", row.crash_dump)
        self.assertEqual((row.tests_passed, row.tests_failed, row.tests_pending), (1, 0, 0))
        self.assertFalse(
            any("still pending/unresolved" in w for w in row.warnings), row.warnings
        )

    def test_renderers(self):
        md = render_matrix_markdown(self.matrix)
        self.assertIn("# REFramework Run Matrix", md)
        self.assertIn("| after run |", md)
        self.assertIn("## Details", md)
        self.assertIn("Failing / pending tests", md)

        html = render_matrix_html(self.matrix)
        self.assertIn("<h2>Run matrix</h2>", html)
        self.assertIn("<h2>Run details</h2>", html)
        self.assertIn("after run", html)
        self.assertIn("my_mod.dll + 0x1234", html)

        text = render_matrix_summary(self.matrix)
        self.assertIn("Run: after run (re2_framework_log.txt)", text)
        self.assertIn("Tests: 3 passed, 1 failed, 0 skipped, 0 pending [csharp 3/1/0/0]", text)
        self.assertIn("Crash dump: reframework_crash.dmp", text)
        self.assertNotIn("#", text)
        self.assertNotIn("*", text)
        self.assertNotIn("`", text)

        payload = self.matrix.to_dict()
        self.assertEqual([r["label"] for r in payload["rows"]], ["after run", "fixture run", "env run"])

    def test_cli_matrix(self):
        tmp = tempfile.mkdtemp(prefix="re-log-triage-matrix-cli-")
        out_json = os.path.join(tmp, "matrix.json")
        code = cli.main(
            [
                "matrix",
                str(self.after_dir),
                self.log_file,
                "--label",
                "A",
                "--label",
                "B",
                "--json",
                out_json,
            ]
        )
        self.assertEqual(code, 0)
        with open(out_json, encoding="utf-8") as f:
            payload = json.load(f)
        self.assertEqual([r["label"] for r in payload["rows"]], ["A", "B"])
        self.assertEqual(payload["rows"][0]["tests_passed"], 3)

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["matrix", str(self.after_dir), "--summary"])
        self.assertEqual(code, 0)
        self.assertIn("Run: re4-pr-run", out.getvalue())

        with self.assertRaises(SystemExit):
            cli.main(["matrix", str(self.after_dir), "--label", "one", "--label", "two"])
        with self.assertRaises(SystemExit):
            cli.main(["matrix", str(Path(tmp) / "missing")])


class SkippedCompareTests(unittest.TestCase):
    def test_fail_and_pending_become_skipped(self):
        before = (
            "[2026-01-02 10:00:00.000] [REFramework] [info] [Plugin] [rftest] csharp: FAIL Test X -- 16 MiB array remained mapped after 120 frames\n"
            "[2026-01-02 10:00:00.100] [REFramework] [info] [Plugin] [rftest] csharp: FAIL Test Y -- pending: waiting for other tests\n"
            "[2026-01-02 10:00:00.200] [REFramework] [info] [Plugin] [rftest] csharp: DONE pass=0 fail=2 skip=0 (results written)\n"
        ).encode("utf-8")
        after = (
            "[2026-01-02 10:01:00.000] [REFramework] [info] [Plugin] [rftest] csharp: SKIP Test X -- precondition: this allocator keeps the freed block mapped\n"
            "[2026-01-02 10:01:00.100] [REFramework] [info] [Plugin] [rftest] csharp: SKIP Test Y -- no unmap on this game\n"
            "[2026-01-02 10:01:00.200] [REFramework] [info] [Plugin] [rftest] csharp: DONE pass=0 fail=0 skip=2 (results written)\n"
        ).encode("utf-8")
        cmp = compare_analyses(
            analyze_bytes(before, source_name="before.log"),
            analyze_bytes(after, source_name="after.log"),
        )
        changes = {c.name: c for c in cmp.test_changes}
        self.assertEqual(changes["Test X"].change, "skipped")
        self.assertEqual((changes["Test X"].before, changes["Test X"].after), ("FAIL", "SKIP"))
        self.assertIn("precondition", changes["Test X"].after_detail)
        self.assertEqual(changes["Test Y"].change, "skipped")
        self.assertEqual((changes["Test Y"].before, changes["Test Y"].after), ("PENDING", "SKIP"))

        md = render_comparison_markdown(cmp)
        self.assertIn("Now skipped (FAIL/PENDING -> SKIP) (2):", md)
        self.assertIn("precondition", md)
        html = render_comparison_html(cmp)
        self.assertIn("Now skipped (FAIL/PENDING -&gt; SKIP)", html)
        self.assertIn("SKIP) (2)</b>", html)
        text = render_comparison_summary(cmp)
        self.assertIn(
            "Now skipped (FAIL/PENDING -> SKIP): csharp: Test X (FAIL -> SKIP) -- precondition:", text
        )
        self.assertIn("Test Y (PENDING -> SKIP)", text)
        self.assertNotIn("#", text)
        self.assertNotIn("*", text)
        self.assertNotIn("`", text)


class AbruptTerminationWarningTests(unittest.TestCase):
    PENDING_LOG = (
        "[2026-01-02 10:00:00.000] [REFramework] [info] [rftest] api: FAIL slow test -- pending: waiting for frames\n"
        "[2026-01-02 10:00:00.100] [REFramework] [info] [rftest] api: DONE pass=0 fail=1 skip=0 (results written)\n"
    )

    def test_pending_without_shutdown_warns(self):
        r = analyze_bytes(self.PENDING_LOG.encode("utf-8"), source_name="pending.log")
        self.assertTrue(
            any(
                "still pending/unresolved and the log has no clean shutdown line" in w
                and "CoreCLR failfast" in w
                for w in r.warnings
            ),
            r.warnings,
        )

    def test_clean_shutdown_suppresses_warning(self):
        text = self.PENDING_LOG + (
            "[2026-01-02 10:00:05.000] [REFramework] [info] [ManagedFrame] The game shuts down "
            "(TerminateScene): no new frames from here on\n"
        )
        r = analyze_bytes(text.encode("utf-8"), source_name="clean.log")
        self.assertFalse(any("still pending/unresolved" in w for w in r.warnings), r.warnings)


if __name__ == "__main__":
    unittest.main()
