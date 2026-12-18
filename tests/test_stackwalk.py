import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from re_log_triage import cli  # noqa: E402
from re_log_triage.parser import analyze_file  # noqa: E402
from re_log_triage.render_html import render_analysis_html  # noqa: E402
from re_log_triage.render_markdown import (  # noqa: E402
    render_analysis_markdown,
    render_analysis_summary,
)
from re_log_triage.stackwalk import (  # noqa: E402
    StackwalkError,
    find_stackwalk_binary,
    parse_stackwalk_json,
    run_stackwalk,
    stackwalk_text,
)

FIXTURES = ROOT / "tests" / "fixtures"
SAMPLE_JSON = FIXTURES / "sample_stackwalk.json"
ENV_LOG = FIXTURES / "env_and_signals.log"
SAMPLE_DMP = FIXTURES / "sample_crash.dmp"


class StackwalkParseTests(unittest.TestCase):
    def test_parse_fixture_json(self):
        payload = json.loads(SAMPLE_JSON.read_text(encoding="utf-8"))
        info = parse_stackwalk_json(payload, sanitize=True, binary=r"C:\Tools\minidump-stackwalk.exe")
        self.assertEqual(info.source, "minidump-stackwalk")
        self.assertEqual(info.crash_type, "EXCEPTION_ACCESS_VIOLATION")
        self.assertEqual(info.crash_address, "0x000000007ff100001234")
        self.assertEqual(info.crashing_thread_id, 4321)
        self.assertEqual(len(info.frames), 3)
        f0, f1, f2 = info.frames
        self.assertEqual((f0.index, f0.module, f0.module_offset, f0.function, f0.trust),
                         (0, "my_mod.dll", "0x0000000000001234", "my_mod!boom()", "context"))
        self.assertEqual(f1.function, "REFrameworkNET::ManagedObject::Internal_Finalize()")
        self.assertEqual(f2.function, "")
        self.assertEqual(f2.line, 42)
        self.assertIn("<USER>", f2.file)
        self.assertNotIn("alice", f2.file)
        self.assertEqual(info.module_count, 3)
        self.assertEqual(info.loaded_symbols, 2)
        self.assertIn("minidump-stackwalk: 3 frame(s), top my_mod!boom() [context]", stackwalk_text(info))

    def test_parse_no_sanitize_keeps_path(self):
        payload = json.loads(SAMPLE_JSON.read_text(encoding="utf-8"))
        info = parse_stackwalk_json(payload, sanitize=False)
        self.assertIn("alice", info.frames[2].file)

    def test_optional_fields_missing(self):
        info = parse_stackwalk_json({"status": "OK"})
        self.assertEqual(info.frames, [])
        self.assertEqual(info.module_count, 0)
        self.assertIsNone(info.crashing_thread_id)
        with self.assertRaises(StackwalkError):
            parse_stackwalk_json(["not", "an", "object"])

    def test_crashing_thread_id_falls_back_to_crash_info(self):
        info = parse_stackwalk_json(
            {
                "crash_info": {"crashing_thread": 777},
                "crashing_thread": {"threads_index": 9, "frames": []},
            }
        )
        self.assertEqual(info.crashing_thread_id, 777)


class StackwalkRunnerTests(unittest.TestCase):
    def test_find_binary(self):
        self.assertIsNone(find_stackwalk_binary(None))
        with self.assertRaises(StackwalkError):
            find_stackwalk_binary(r"C:\definitely-missing\minidump-stackwalk.exe")

    def test_run_stackwalk_builds_args_and_parses(self):
        payload = SAMPLE_JSON.read_bytes()
        fake = mock.Mock(returncode=0, stdout=payload, stderr=b"")
        with mock.patch("re_log_triage.stackwalk.find_stackwalk_binary", return_value=r"C:\bin\minidump-stackwalk.exe"):
            with mock.patch("re_log_triage.stackwalk.subprocess.run", return_value=fake) as run_mock:
                info = run_stackwalk(
                    r"C:\dumps\reframework_crash.dmp",
                    binary="auto",
                    symbols_urls=["https://msdl.microsoft.com/download/symbols/"],
                )
        args = run_mock.call_args[0][0]
        self.assertEqual(args[0], r"C:\bin\minidump-stackwalk.exe")
        self.assertIn("--json", args)
        self.assertIn("--pretty", args)
        self.assertIn("--no-interactive", args)
        self.assertIn(r"C:\dumps\reframework_crash.dmp", args)
        self.assertEqual(args[args.index("--symbols-url") + 1], "https://msdl.microsoft.com/download/symbols/")
        self.assertEqual(len(info.frames), 3)

    def test_run_stackwalk_errors(self):
        with mock.patch("re_log_triage.stackwalk.find_stackwalk_binary", return_value=r"C:\bin\minidump-stackwalk.exe"):
            fail = mock.Mock(returncode=2, stdout=b"", stderr=b"bad dump")
            with mock.patch("re_log_triage.stackwalk.subprocess.run", return_value=fail):
                with self.assertRaises(StackwalkError):
                    run_stackwalk(r"C:\dumps\bad.dmp")
            bad_json = mock.Mock(returncode=0, stdout=b"not json", stderr=b"")
            with mock.patch("re_log_triage.stackwalk.subprocess.run", return_value=bad_json):
                with self.assertRaises(StackwalkError):
                    run_stackwalk(r"C:\dumps\bad.dmp")
        with self.assertRaises(StackwalkError):
            with mock.patch("re_log_triage.stackwalk.find_stackwalk_binary", return_value=None):
                run_stackwalk(r"C:\dumps\bad.dmp")


class StackwalkRenderAndCliTests(unittest.TestCase):
    def setUp(self):
        self.result = analyze_file(str(ENV_LOG), dump_path=str(SAMPLE_DMP))
        payload = json.loads(SAMPLE_JSON.read_text(encoding="utf-8"))
        self.result.crash_dump.stackwalk = parse_stackwalk_json(payload, sanitize=True, binary="minidump-stackwalk")

    def test_markdown_html_summary(self):
        md = render_analysis_markdown(self.result)
        self.assertIn("**Stackwalk (`minidump-stackwalk`):** 3 frame(s) on the crashing thread", md)
        self.assertIn("EXCEPTION_ACCESS_VIOLATION", md)
        self.assertIn("my_mod!boom()", md)
        self.assertIn("REFrameworkNET::ManagedObject::Internal_Finalize()", md)
        self.assertNotIn("alice", md)
        html = render_analysis_html(self.result)
        self.assertIn("Stackwalk (minidump-stackwalk)", html)
        self.assertIn("my_mod!boom()", html)
        self.assertNotIn("alice", html)
        summary = render_analysis_summary(self.result)
        self.assertIn("Stackwalk: 3 frame(s), EXCEPTION_ACCESS_VIOLATION, at 0x000000007ff100001234 (2/3 module(s) with symbols)", summary)
        self.assertIn("frame 0: my_mod!boom() [my_mod.dll + 0x0000000000001234] (context)", summary)
        for ch in "#*`":
            self.assertNotIn(ch, summary)

    def test_cli_stackwalk_validation(self):
        with self.assertRaises(SystemExit):
            cli.main(["analyze", str(ENV_LOG), "--dump", str(SAMPLE_DMP), "--symbols-url", "https://x/"])
        with self.assertRaises(SystemExit):
            cli.main(["analyze", str(ENV_LOG), "--stackwalk"])
        with self.assertRaises(SystemExit):
            cli.main(["analyze", str(ENV_LOG), "--dump", str(SAMPLE_DMP), "--stackwalk", r"C:\definitely-missing\minidump-stackwalk.exe"])

    @unittest.skipIf(find_stackwalk_binary(None) is not None, "minidump-stackwalk is installed on this machine")
    def test_cli_stackwalk_missing_binary_reports_error(self):
        with self.assertRaises(SystemExit):
            cli.main(["analyze", str(ENV_LOG), "--dump", str(SAMPLE_DMP), "--stackwalk"])


if __name__ == "__main__":
    unittest.main()
