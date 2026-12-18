import contextlib
import html as html_mod
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from re_log_triage import cli  # noqa: E402
from re_log_triage import win_events  # noqa: E402
from re_log_triage.matrix import build_matrix, render_matrix_markdown, render_matrix_summary  # noqa: E402
from re_log_triage.parser import analyze_bytes, analyze_file  # noqa: E402
from re_log_triage.render_html import render_analysis_html  # noqa: E402
from re_log_triage.render_markdown import (  # noqa: E402
    render_analysis_markdown,
    render_analysis_summary,
)
from re_log_triage.win_events import (  # noqa: E402
    attach_windows_events,
    is_crash_event,
    load_events_xml,
    parse_events_xml,
    parse_log_end_utc,
    parse_utc_timestamp,
    select_matching_events,
)

FIXTURES = ROOT / "tests" / "fixtures"
EVENTS_1923 = FIXTURES / "windows_events_1923.xml"


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}000Z"


def make_event_1026(ts_utc: str, app: str = "re4.exe", top: str = "<Module>.reframework.API.ManagedObject.get_ref_count(ManagedObject*)") -> str:
    text = (
        f"Application: {app}\n"
        "CoreCLR Version: 10.0.1226.42308\n"
        ".NET Version: 10.0.12\n"
        "Description: The process was terminated due to an unhandled exception.\n"
        "Stack:\n"
        f"   at {top}\n"
        "   at REFrameworkNET.ManagedObject.Internal_Finalize()\n"
        "   at REFrameworkNET.ManagedObject.Finalize()\n"
        "   at System.GC.RunFinalizers()\n"
    )
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='.NET Runtime'/><EventID Qualifiers='0'>1026</EventID>"
        f"<TimeCreated SystemTime='{ts_utc}'/></System>"
        f"<EventData><Data>{html_mod.escape(text)}</Data></EventData></Event>"
    )


def make_event_1000(ts_utc: str, app: str = "re4.exe", module: str = "coreclr.dll") -> str:
    values = [
        app, "1.5.9.0", "69a8f652", module, "10.0.1226.42308", "6a89b724",
        "c0000005", "00000000003596cf", "0x3f38", "0x1dd8ee4aaad97fb",
        rf"D:\Games\{app}", rf"C:\Program Files\dotnet\{module}",
        "a0d13ea6-2125-4dd5-8b10-c20aa0e229d1", "", "",
    ]
    data = "".join(f"<Data>{html_mod.escape(v)}</Data>" for v in values)
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='Application Error'/><EventID Qualifiers='0'>1000</EventID>"
        f"<TimeCreated SystemTime='{ts_utc}'/></System>"
        f"<EventData>{data}</EventData></Event>"
    )


def make_noise_event(ts_utc: str, app: str = "other.exe") -> str:
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='.NET Runtime'/><EventID Qualifiers='0'>1000</EventID>"
        f"<TimeCreated SystemTime='{ts_utc}'/></System>"
        "<EventData><Data>Category: Logging 9f0e\nEventId: 0</Data></EventData></Event>"
    )


class EventParsingTests(unittest.TestCase):
    def test_parse_real_1923_fixture(self):
        events = load_events_xml(str(EVENTS_1923), sanitize=True)
        self.assertEqual(len(events), 2)
        first, second = events
        self.assertEqual(first.provider, ".NET Runtime")
        self.assertEqual(first.event_id, 1026)
        self.assertEqual(first.timestamp_utc, "2026-12-18T11:42:04.4081738Z")
        self.assertEqual(first.application, "re4.exe")
        self.assertEqual(first.coreclr_version, "10.0.1226.42308")
        self.assertEqual(first.dotnet_version, "10.0.12")
        self.assertIn("unhandled exception", first.description)
        self.assertEqual(len(first.stack), 4)
        self.assertIn("get_ref_count", first.stack[0])
        self.assertEqual(first.stack[-1], "System.GC.RunFinalizers()")
        self.assertTrue(is_crash_event(first))

        self.assertEqual(second.provider, "Application Error")
        self.assertEqual(second.event_id, 1000)
        self.assertEqual(second.application, "re4.exe")
        self.assertEqual(second.faulting_module, "coreclr.dll")
        self.assertEqual(second.module_version, "10.0.1226.42308")
        self.assertEqual(second.exception_code, "c0000005")
        self.assertEqual(second.fault_offset, "0x3596cf")
        self.assertTrue(second.application_path.endswith("re4.exe"))
        self.assertTrue(is_crash_event(second))

    def test_non_crash_events_are_not_crash_events(self):
        events = parse_events_xml(make_noise_event("2026-12-18T11:42:05.0000000Z"))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].provider, ".NET Runtime")
        self.assertEqual(events[0].event_id, 1000)
        self.assertFalse(is_crash_event(events[0]))

    def test_timestamp_helpers(self):
        a = parse_utc_timestamp("2026-12-18T11:42:04.4081738Z")
        b = parse_utc_timestamp("2026-12-18T11:42:04.408173Z")
        c = parse_utc_timestamp("2026-12-18T11:42:04Z")
        self.assertEqual(a, b)
        self.assertEqual(a.tzinfo, timezone.utc)
        self.assertEqual(c.second, 4)
        self.assertIsNone(parse_utc_timestamp("not a time"))
        # A local-naive log timestamp round-trips through the local timezone.
        local = datetime(2026, 12, 18, 19, 42, 3, 123000)
        end = parse_log_end_utc(local.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3])
        self.assertEqual(end, local.astimezone().astimezone(timezone.utc))

    def test_select_matching_events_window_and_game(self):
        events = load_events_xml(str(EVENTS_1923))
        end = parse_utc_timestamp("2026-12-18T11:42:05Z")
        matched = select_matching_events(events, end, game="re4", window_minutes=5)
        self.assertEqual([e.event_id for e in matched], [1026, 1000])
        none = select_matching_events(events, end, game="dd2", window_minutes=5)
        self.assertEqual(none, [])
        outside = select_matching_events(
            events, parse_utc_timestamp("2026-12-18T11:52:05Z"), game="re4", window_minutes=1
        )
        self.assertEqual(outside, [])


class EventAttachAndRenderTests(unittest.TestCase):
    def _run(self):
        now = datetime.now(timezone.utc)
        t1026 = _iso_utc(now)
        t1000 = _iso_utc(now + timedelta(seconds=2))
        noise = make_noise_event(_iso_utc(now + timedelta(seconds=3)))
        other = make_event_1026(_iso_utc(now + timedelta(seconds=1)), app="other.exe")
        xml = "\n".join([noise, make_event_1026(t1026), other, make_event_1000(t1000)])
        events = parse_events_xml(xml)
        local_str = now.astimezone().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        log = (
            f"[{local_str}] [REFramework] [info] [rftest] api: FAIL slow test -- pending: waiting for frames\n"
            f"[{local_str}] [REFramework] [info] [rftest] api: DONE pass=0 fail=1 skip=0 (results written)\n"
            f"[{local_str}] [REFramework] [info] Game name: re4\n"
        ).encode("utf-8")
        result = analyze_bytes(log, source_name="pending.log")
        return result, events

    def test_attach_updates_warnings_and_events(self):
        result, events = self._run()
        self.assertTrue(any("still pending/unresolved" in w for w in result.warnings))
        matched = attach_windows_events(result, events, window_minutes=5)
        self.assertEqual([e.event_id for e in matched], [1026, 1000])
        self.assertEqual(len(result.windows_events), 2)
        warnings = "\n".join(result.warnings)
        self.assertNotIn("Check the Windows Application event log", warnings)
        self.assertIn("Matching Windows event evidence is attached", warnings)
        self.assertIn("Windows event evidence: .NET Runtime 1026", warnings)
        self.assertIn("faulting module coreclr.dll + 0x3596cf (c0000005)", warnings)

    def test_renderers(self):
        result, events = self._run()
        attach_windows_events(result, events, window_minutes=5)
        md = render_analysis_markdown(result)
        self.assertIn("## Windows events", md)
        self.assertIn("get_ref_count", md)
        self.assertIn("coreclr.dll", md)
        self.assertIn("0x3596cf", md)
        html = render_analysis_html(result)
        self.assertIn("<h2>Windows events</h2>", html)
        self.assertIn("get_ref_count", html)
        self.assertIn("0x3596cf", html)
        summary = render_analysis_summary(result)
        self.assertIn("Windows events: 2 matched", summary)
        self.assertIn(".NET Runtime 1026 at", summary)
        self.assertIn("Application Error 1000 at", summary)
        self.assertIn("coreclr.dll", summary)
        self.assertNotIn("#", summary)
        self.assertNotIn("*", summary)
        self.assertNotIn("`", summary)

    def test_cli_analyze_and_matrix_with_events_xml(self):
        result, events = self._run()
        tmp = Path(tempfile.mkdtemp(prefix="re-log-triage-events-"))
        xml_path = tmp / "events.xml"
        xml_path.write_text("\n".join([make_event_1026(_iso_utc(datetime.now(timezone.utc)))]), encoding="utf-8")

        # Direct build_matrix path with the events attached to an arbitrary log (24h window).
        run_dir = tmp / "run"
        run_dir.mkdir()
        log_text = (
            f"[{datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}] "
            "[REFramework] [info] Game name: re4\n"
        )
        (run_dir / "re2_framework_log.txt").write_text(log_text, encoding="utf-8")
        events_now = parse_events_xml(make_event_1026(_iso_utc(datetime.now(timezone.utc))))
        matrix = build_matrix([str(run_dir)], events=events_now, event_window=24 * 60)
        self.assertIn(".NET Runtime 1026", matrix.rows[0].windows_event)
        md = render_matrix_markdown(matrix)
        self.assertIn("Windows events", md)
        self.assertIn(".NET Runtime 1026", md)
        self.assertIn("Windows events:", render_matrix_summary(matrix))

        out_json = tmp / "out.json"
        code = cli.main(
            ["analyze", str(run_dir / "re2_framework_log.txt"), "--events-xml", str(xml_path), "--event-window", "1440", "--json", str(out_json)]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertEqual(payload["windows_events"][0]["event_id"], 1026)
        self.assertIn("get_ref_count", payload["windows_events"][0]["stack"][0])

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["analyze", str(run_dir / "re2_framework_log.txt"), "--events-xml", str(xml_path), "--event-window", "1440", "--summary"])
        self.assertEqual(code, 0)
        self.assertIn("Windows events: 1 matched", out.getvalue())

        loaded = load_events_xml(str(EVENTS_1923))
        self.assertEqual(len(loaded), 2)
        # A real log from the repo fixture has a fixed old timestamp: a fresh event must not match it.
        stale = analyze_file(str(FIXTURES / "rftest_run.log"))
        attach_windows_events(stale, events_now, window_minutes=5)
        self.assertEqual(stale.windows_events, [])

        with self.assertRaises(SystemExit):
            cli.main(["analyze", str(run_dir / "re2_framework_log.txt"), "--events-xml", str(tmp / "missing.xml")])


if __name__ == "__main__":
    unittest.main()
