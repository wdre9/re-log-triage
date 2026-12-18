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

from re_log_triage import cli  # noqa: E402
from re_log_triage.check import (  # noqa: E402
    COMPARE_CHECKS,
    SINGLE_CHECKS,
    evaluate_compare,
    evaluate_single,
    parse_checks,
    render_check_text,
)
from re_log_triage.compare import compare_analyses  # noqa: E402
from re_log_triage.parser import analyze_file  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
ENV_LOG = FIXTURES / "env_and_signals.log"
SAMPLE_DMP = FIXTURES / "sample_crash.dmp"
RFTEST_BEFORE = FIXTURES / "rftest_before.log"
RFTEST_AFTER = FIXTURES / "rftest_after.log"
_COUNTER = [0]


def scratch_dir() -> Path:
    """Scratch directory that the tests never delete (no rmtree cleanup)."""
    _COUNTER[0] += 1
    base = Path(tempfile.gettempdir()) / "re-log-triage-check-tests" / f"run-{os.getpid()}-{_COUNTER[0]}"
    base.mkdir(parents=True, exist_ok=True)
    return base


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class CheckUnitTests(unittest.TestCase):
    def test_default_single_checks_pass_clean_log(self):
        analysis = analyze_file(str(ENV_LOG))
        result = evaluate_single(analysis, ["test-failed", "test-pending", "suite-mismatch", "dump-mismatch"])
        self.assertTrue(analysis.crash_dump is None)
        self.assertTrue(result.passed, [c.__dict__ for c in result.conditions])
        self.assertEqual(result.conditions[3].detail, "no crash dump attached")
        text = render_check_text(result)
        self.assertIn("RESULT: PASS (4 condition(s) passed)", text)
        for ch in "#*`":
            self.assertNotIn(ch, text)

    def test_dump_clean_match_and_plugin_fault(self):
        result = analyze_file(str(ENV_LOG), dump_path=str(SAMPLE_DMP))
        self.assertEqual(result.crash_dump.log_match, "match")
        clean = evaluate_single(result, ["test-failed", "test-pending", "suite-mismatch", "dump-mismatch"])
        self.assertTrue(clean.passed)
        self.assertEqual(clean.conditions[3].detail, "crash dump cross-check: match")
        plugin = evaluate_single(result, ["plugin-fault"])
        self.assertFalse(plugin.passed)
        self.assertIn("REFramework plugin my_mod.dll (+0x1234)", plugin.conditions[0].detail)
        any_dump = evaluate_single(result, ["any-dump"])
        self.assertFalse(any_dump.passed)
        self.assertIn("1 Call stack dump(s)", any_dump.conditions[0].detail)

    def test_dump_mismatch_fails(self):
        base = scratch_dir()
        text = ENV_LOG.read_text(encoding="utf-8").replace("7ff100000000", "7ff200000000")
        log = base / "mismatch.log"
        log.write_text(text, encoding="utf-8")
        result = analyze_file(str(log), dump_path=str(SAMPLE_DMP))
        self.assertEqual(result.crash_dump.log_match, "mismatch")
        checks = evaluate_single(result, ["dump-mismatch"])
        self.assertFalse(checks.passed)
        self.assertIn("crash dump does not match the log", checks.conditions[0].detail)

    def test_failed_and_pending_tests(self):
        before = analyze_file(str(RFTEST_BEFORE))
        checks = evaluate_single(before, ["test-failed", "test-pending", "suite-mismatch", "dump-mismatch"])
        self.assertFalse(checks.conditions[0].passed)  # Test A failed
        self.assertIn("1 failed test(s): csharp: Test A", checks.conditions[0].detail)
        self.assertFalse(checks.conditions[1].passed)  # Test B pending
        self.assertIn("1 unresolved pending test(s)", checks.conditions[1].detail)
        self.assertTrue(checks.conditions[2].passed)
        self.assertEqual(checks.failed_count, 2)

    def test_suite_mismatch(self):
        base = scratch_dir()
        text = RFTEST_AFTER.read_text(encoding="utf-8").replace("DONE pass=3 fail=1", "DONE pass=9 fail=1")
        self.assertIn("DONE pass=9 fail=1", text)
        log = base / "suite_mismatch.log"
        log.write_text(text, encoding="utf-8")
        result = analyze_file(str(log))
        checks = evaluate_single(result, ["suite-mismatch"])
        self.assertFalse(checks.passed)
        self.assertIn("csharp", checks.conditions[0].detail)

    def test_compare_regression_and_new_fault_groups(self):
        before = analyze_file(str(RFTEST_BEFORE))
        after = analyze_file(str(RFTEST_AFTER))
        ok = evaluate_compare(compare_analyses(before, after), ["regression", "new-fault-groups"])
        self.assertTrue(ok.passed, [c.__dict__ for c in ok.conditions])
        self.assertIn("fixed/resolved: 1", ok.conditions[0].detail)
        self.assertEqual(ok.conditions[1].detail, "no new fault groups")
        bad = evaluate_compare(compare_analyses(after, before), ["regression"])
        self.assertFalse(bad.passed)
        self.assertIn("1 regressed/new failing test(s): csharp: Test A [PASS -> FAIL]", bad.conditions[0].detail)
        env = analyze_file(str(ENV_LOG))
        new_faults = evaluate_compare(compare_analyses(after, env), ["new-fault-groups"])
        self.assertFalse(new_faults.passed)
        self.assertIn("new fault group(s)", new_faults.conditions[0].detail)
        self.assertIn("Foo.bar", new_faults.conditions[0].detail)

    def test_parse_checks_validation(self):
        self.assertEqual(parse_checks("regression, dump-mismatch", "compare"), ["regression", "dump-mismatch"])
        with self.assertRaises(ValueError):
            parse_checks("regression", "single")
        with self.assertRaises(ValueError):
            parse_checks("bogus", "compare")
        with self.assertRaises(ValueError):
            parse_checks(" , ", "single")
        self.assertIn("regression", COMPARE_CHECKS)
        self.assertNotIn("regression", SINGLE_CHECKS)


class CheckCliTests(unittest.TestCase):
    def test_cli_pass_and_json(self):
        base = scratch_dir()
        out_json = base / "check_pass.json"
        code, out, err = run_cli(["check", str(ENV_LOG), "--json", str(out_json)])
        self.assertEqual(code, 0, out + err)
        self.assertIn("RESULT: PASS (4 condition(s) passed)", out)
        self.assertIn("PASS dump-mismatch: no crash dump attached", out)
        payload = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["mode"], "single")
        self.assertEqual(len(payload["conditions"]), 4)

    def test_cli_fail_exit_code_and_markers(self):
        code, out, err = run_cli(["check", str(RFTEST_BEFORE)])
        self.assertEqual(code, 1)
        self.assertIn("FAIL test-failed:", out)
        self.assertIn("FAIL test-pending:", out)
        self.assertIn("RESULT: FAIL (2 of 4 condition(s) failed)", out)
        for ch in "#*`":
            self.assertNotIn(ch, out)

    def test_cli_dump_plugin_and_checks(self):
        code, out, _ = run_cli(["check", str(ENV_LOG), "--dump", str(SAMPLE_DMP), "--checks", "plugin-fault"])
        self.assertEqual(code, 1)
        self.assertIn("FAIL plugin-fault:", out)
        self.assertIn("RESULT: FAIL (1 of 1 condition(s) failed)", out)
        code, out, _ = run_cli(["check", str(ENV_LOG), "--dump", str(SAMPLE_DMP), "--checks", "dump-mismatch,plugin-fault,any-dump"])
        self.assertEqual(code, 1)
        self.assertIn("PASS dump-mismatch: crash dump cross-check: match", out)
        self.assertIn("FAIL any-dump:", out)

    def test_cli_compare_modes(self):
        code, out, _ = run_cli(["check", str(RFTEST_AFTER), "--before", str(RFTEST_BEFORE)])
        self.assertEqual(code, 0, out)
        self.assertIn("Check: rftest_before.log -> rftest_after.log (compare)", out)
        self.assertIn("PASS regression: 0 regressed or new failing tests (fixed/resolved: 1)", out)
        self.assertIn("RESULT: PASS (2 condition(s) passed)", out)
        code, out, _ = run_cli(["check", str(RFTEST_BEFORE), "--before", str(RFTEST_AFTER)])
        self.assertEqual(code, 1)
        self.assertIn("FAIL regression: 1 regressed/new failing test(s): csharp: Test A [PASS -> FAIL]", out)
        code, out, _ = run_cli([
            "check", str(ENV_LOG), "--before", str(RFTEST_AFTER),
            "--checks", "new-fault-groups,dump-mismatch",
        ])
        self.assertEqual(code, 1)
        self.assertIn("FAIL new-fault-groups: 1 new fault group(s)", out)
        self.assertIn("PASS dump-mismatch: no crash dump attached", out)

    def test_cli_invalid_check_name_exits_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["check", str(ENV_LOG), "--checks", "regression"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
