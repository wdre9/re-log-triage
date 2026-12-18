import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from re_log_triage import cli  # noqa: E402
from re_log_triage.compare import compare_analyses  # noqa: E402
from re_log_triage.minidump import (  # noqa: E402
    MinidumpError,
    correlate_log_and_dump,
    parse_minidump_bytes,
    parse_minidump_file,
)
from re_log_triage.parser import (  # noqa: E402
    analyze_bytes,
    analyze_dump_only,
    analyze_file,
)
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
from re_log_triage.sidecar import flatten_scalars, load_sidecar  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
ENV_LOG = FIXTURES / "env_and_signals.log"
SAMPLE_DMP = FIXTURES / "sample_crash.dmp"
SAMPLE_METRICS = FIXTURES / "sample_metrics.json"
METRICS_AFTER = FIXTURES / "sample_metrics_after.json"
RFTEST_RUN = FIXTURES / "rftest_run.log"
RFTEST_BEFORE = FIXTURES / "rftest_before.log"
RFTEST_AFTER = FIXTURES / "rftest_after.log"


class EnvironmentAndDigestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = analyze_file(str(ENV_LOG), sanitize=True)
        cls.env = cls.result.environment

    def test_environment_fields(self):
        env = self.env
        self.assertEqual(env.commit, "abcdef1234567890abcdef1234567890abcdef12")
        self.assertEqual(env.tag, "v1.2.3")
        self.assertEqual(env.branch, "master")
        self.assertEqual(env.build_date, "18.12.2026")
        self.assertEqual(env.build_time, "09:30")
        self.assertEqual(env.commits_past_tag, "4")
        self.assertEqual(env.game, "re4")
        self.assertEqual(env.game_module_base, "7ff7667b0000")
        self.assertEqual(env.game_module_size, "e405000")
        self.assertEqual(env.tdb_version, "71")
        self.assertEqual(env.os_version, "10.0.22631")
        self.assertIn("<USER>", env.game_path)
        self.assertNotIn("alice", env.game_path)

    def test_plugins(self):
        plugins = {p.name: p for p in self.env.plugins}
        self.assertEqual(set(plugins), {"good.dll", "bad.dll"})
        self.assertEqual(plugins["good.dll"].status, "loaded")
        self.assertEqual(plugins["good.dll"].required_version, "1.4.0")
        self.assertIn("<USER>", plugins["good.dll"].path)
        self.assertEqual(plugins["bad.dll"].status, "skipped")
        self.assertEqual(plugins["bad.dll"].detail, "Access is denied.")
        self.assertNotIn("alice", json.dumps(self.result.to_dict()))

    def test_event_digest_groups_and_noise(self):
        groups = {(g.component, g.signature): g for g in self.result.event_groups}
        actionable = [g for g in self.result.event_groups if not g.is_noise]
        noise = [g for g in self.result.event_groups if g.is_noise]
        json_groups = [g for g in actionable if g.component == "JSON"]
        self.assertEqual(len(json_groups), 1)
        # ch230004 and ch399991 collapse into one normalised signature.
        self.assertEqual(json_groups[0].count, 2)
        self.assertIn("chN.json", json_groups[0].signature)
        scan = [g for g in actionable if g.component == "Scan.cpp"]
        self.assertEqual(len(scan), 1)
        self.assertEqual(scan[0].count, 2)
        self.assertIn("0xADDR", scan[0].signature)
        self.assertEqual([g.count for g in actionable if g.component == "MyMod"], [1])
        # PluginLoader Skipping lines live in the plugin table, not the digest.
        self.assertFalse(any(g.component == "PluginLoader" for g in self.result.event_groups))
        self.assertEqual(sum(g.count for g in noise), 4)
        self.assertTrue(all(g.component == "IntegrityCheckBypass" for g in noise))
        self.assertTrue(any("sussy_result_N" in g.signature for g in noise))
        # Dump plumbing never leaks into the digest.
        for g in self.result.event_groups:
            self.assertFalse(g.signature.startswith(("Call stack", "Attempting", "Module:", "RIP", "RSP")))

    def test_global_exception_module_fields(self):
        self.assertEqual(len(self.result.global_exceptions), 1)
        exc = self.result.global_exceptions[0]
        self.assertEqual(exc.code, "c0000005")
        self.assertEqual(exc.rip, "7ff100001234")
        self.assertEqual(exc.method, "Foo.bar")
        self.assertEqual(exc.module_base, "7ff100000000")
        self.assertTrue(exc.module_path.endswith("my_mod.dll"))
        self.assertIn("<USER>", exc.module_path)
        self.assertNotIn("alice", exc.module_path)

    def test_zero_dump_log_with_events_mentions_digest(self):
        text = (
            "[2026-01-02 10:00:00.000] [REFramework] [error] [MyMod] something failed at 0x1234\n"
            "[2026-01-02 10:00:01.000] [REFramework] [error] [MyMod] something failed at 0x5678\n"
        ).encode("utf-8")
        r = analyze_bytes(text, source_name="events.log")
        self.assertEqual(r.call_stack_total, 0)
        self.assertTrue(
            any("No Call stack dumps or invoke errors" in w and "error digest" in w for w in r.warnings),
            r.warnings,
        )
        self.assertEqual(r.event_groups[0].component, "MyMod")
        self.assertEqual(r.event_groups[0].count, 2)


class PlainTextSafetyTests(unittest.TestCase):
    def test_backtick_in_dotnet_generic_name_is_replaced(self):
        data = (
            "[2026-01-02 10:00:00.000] [REFramework] [error] RIP: aaaa0001\n"
            "[2026-01-02 10:00:00.000] [REFramework] [error] Call stack:\n"
            "[2026-01-02 10:00:00.001] [REFramework] [error] List`1.Enumerator..ctor [TDB: List`1.Enumerator..ctor]\n"
            "[2026-01-02 10:00:00.002] [REFramework] [error] Exception thrown in REMethodDefinition::invoke for List`1.Enumerator..ctor\n"
        ).encode("utf-8")
        result = analyze_bytes(data, source_name="generic.log")
        text = render_analysis_summary(result)
        self.assertNotIn("`", text)
        self.assertIn("List'1.Enumerator..ctor", text)


class SidecarTests(unittest.TestCase):
    def test_flatten_and_load(self):
        sm = load_sidecar(str(SAMPLE_METRICS), sanitize=True)
        self.assertEqual(sm.source, "sample_metrics.json")
        self.assertEqual(sm.values["calls"], 21)
        self.assertIs(sm.values["done"], True)
        self.assertAlmostEqual(sm.values["loop_ms"], 10.999999999999233)
        self.assertEqual(sm.values["nested.mib"], 16)
        self.assertEqual(sm.values["nested.phase"], "after")
        self.assertEqual(sm.values["frames[1]"], 2)
        self.assertEqual(sm.values["probe_ms"], 8.0)
        self.assertIn("<USER>", sm.values["path"])
        self.assertNotIn("big_array", sm.values)
        self.assertEqual(sm.skipped, 12)
        self.assertFalse(sm.truncated)
        self.assertNotIn("alice", json.dumps(sm.values))

    def test_truncation_cap(self):
        payload = {f"k{i}": i for i in range(100)}
        values, truncated, _skipped = flatten_scalars(payload, max_leaves=10)
        self.assertEqual(len(values), 10)
        self.assertTrue(truncated)

    def test_sidecar_compare(self):
        before = analyze_file(str(RFTEST_BEFORE), metrics_paths=[str(SAMPLE_METRICS)])
        after = analyze_file(str(RFTEST_AFTER), metrics_paths=[str(METRICS_AFTER)])
        cmp = compare_analyses(before, after)
        rows = {r.label: r for r in cmp.sidecar_deltas}
        self.assertEqual((rows["calls"].before, rows["calls"].after), (21.0, 21.0))
        self.assertEqual((rows["errors"].before, rows["errors"].after), (21.0, 0.0))
        self.assertEqual(rows["errors"].delta, -21.0)
        self.assertEqual((rows["probe_ms"].before, rows["probe_ms"].after), (8.0, 4.5))
        self.assertEqual(rows["loop_ms"].before, 10.999999999999233)
        self.assertIsNone(rows["loop_ms"].after)
        self.assertNotIn("done", rows)  # booleans are not numeric deltas
        self.assertIn("sidecar:errors", {m.key for m in cmp.sidecar_deltas})
        # Core metrics are unchanged by sidecars.
        self.assertFalse(any(m.key.startswith("sidecar:") for m in cmp.metrics))

        md = render_comparison_markdown(cmp)
        self.assertIn("## Sidecar metrics: before vs after", md)
        text = render_comparison_summary(cmp)
        self.assertIn("Sidecar metrics:", text)
        self.assertIn("errors: 21 to 0 (-21, -100.0%)", text)
        self.assertNotIn("#", text)
        self.assertNotIn("*", text)
        self.assertNotIn("`", text)


class MinidumpTests(unittest.TestCase):
    def test_parse_sample_dump(self):
        dump = parse_minidump_file(str(SAMPLE_DMP), sanitize=True)
        self.assertEqual(dump.exception_code, "c0000005")
        self.assertEqual(dump.exception_address, "7ff100001234")
        self.assertEqual(dump.exception_thread_id, 4321)
        self.assertEqual(dump.faulting_module, "my_mod.dll")
        self.assertEqual(dump.faulting_module_offset, "0x1234")
        self.assertEqual(dump.faulting_category, "plugin")
        self.assertEqual(dump.faulting_module_base, "0x7ff100000000")
        self.assertEqual(dump.module_count, 6)
        self.assertEqual(dump.processor_arch, "x64")
        self.assertEqual(dump.os_version, "10.0.22631")
        self.assertEqual(dump.plugins, ["my_mod.dll"])
        categories = {m.name: m.category for m in dump.non_system_modules}
        self.assertEqual(
            categories,
            {
                "game.exe": "game_exe",
                "dinput8.dll": "reframework",
                "my_mod.dll": "plugin",
                "dxgi.dll": "game_dir",
                "gameoverlayrenderer64.dll": "other",
            },
        )
        self.assertNotIn("ntdll.dll", categories)

    def test_invalid_dump_raises(self):
        with self.assertRaises(MinidumpError):
            parse_minidump_bytes(b"MDMP")
        with self.assertRaises(MinidumpError):
            parse_minidump_bytes(b"not a minidump at all, definitely not one")

    def test_unmapped_exception_address(self):
        data = bytearray(SAMPLE_DMP.read_bytes())
        # ExceptionAddress sits at offset 8 + 24 inside the exception stream.
        _, _, nstreams, dir_rva, *_ = struct.unpack_from("<IIIIIIQ", data, 0)
        exc_rva = None
        for i in range(nstreams):
            stype, _size, rva = struct.unpack_from("<III", data, dir_rva + i * 12)
            if stype == 6:
                exc_rva = rva
        struct.pack_into("<Q", data, exc_rva + 24, 0x12345678)
        dump = parse_minidump_bytes(bytes(data), source_name="unmapped.dmp")
        self.assertEqual(dump.exception_address, "12345678")
        self.assertEqual(dump.faulting_category, "unmapped")
        self.assertEqual(dump.faulting_module, "")

    def test_correlate_match_mismatch_and_no_log_exception(self):
        matched = analyze_file(str(ENV_LOG), dump_path=str(SAMPLE_DMP))
        self.assertEqual(matched.crash_dump.log_match, "match")
        self.assertIn("same module my_mod.dll", matched.crash_dump.log_note)
        self.assertTrue(
            any("inside REFramework plugin my_mod.dll" in w for w in matched.warnings)
        )

        text = ENV_LOG.read_text(encoding="utf-8").replace("7ff100001234", "7ff100009999")
        result = analyze_bytes(text.encode("utf-8"), source_name="mismatch.log")
        dump = parse_minidump_file(str(SAMPLE_DMP))
        correlate_log_and_dump(result, dump)
        self.assertEqual(dump.log_match, "mismatch")
        self.assertIn("does not match the last 'Exception occurred' block", dump.log_note)
        self.assertTrue(any("does not match the last exception" in w for w in result.warnings))

        no_exc = analyze_file(str(RFTEST_RUN), dump_path=str(SAMPLE_DMP))
        self.assertEqual(no_exc.crash_dump.log_match, "no-log-exception")
        self.assertIn("no 'Exception occurred:' block", no_exc.crash_dump.log_note)

    def test_dump_only_analysis(self):
        result = analyze_dump_only(str(SAMPLE_DMP), metrics_paths=[str(SAMPLE_METRICS)])
        self.assertEqual(result.meta.source_name, "sample_crash.dmp")
        self.assertEqual(result.meta.total_lines, 0)
        self.assertEqual(result.crash_dump.faulting_module, "my_mod.dll")
        self.assertEqual(len(result.sidecar), 1)
        self.assertTrue(any("No log was supplied" in w for w in result.warnings))
        text = render_analysis_summary(result)
        self.assertIn("Crash dump:", text)
        self.assertIn("my_mod.dll + 0x1234 (REFramework plugin)", text)


class EnrichedRenderAndCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = analyze_file(
            str(ENV_LOG), dump_path=str(SAMPLE_DMP), metrics_paths=[str(SAMPLE_METRICS)]
        )

    def test_markdown_sections(self):
        md = render_analysis_markdown(self.result)
        for heading in (
            "## Environment",
            "## Crash dump",
            "## Error and warning digest",
            "## Sidecar metrics",
            "## Test suites",
        ):
            self.assertIn(heading, md)
        self.assertIn("my_mod.dll", md)
        self.assertIn("0x7ff100001234", md)
        self.assertIn("IntegrityCheckBypass", md)
        self.assertIn("probe_ms", md)
        self.assertNotIn("alice", md)
        self.assertEqual(md.count("## Crash dump"), 1)

    def test_html_sections(self):
        html = render_analysis_html(self.result)
        for heading in (
            "<h2>Environment</h2>",
            "<h2>Crash dump</h2>",
            "<h2>Error and warning digest</h2>",
            "<h2>Sidecar metrics</h2>",
            "<h2>Test suites</h2>",
        ):
            self.assertIn(heading, html)
        self.assertNotIn("alice", html)
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)

    def test_plain_text_summary(self):
        text = render_analysis_summary(self.result)
        self.assertIn("Environment: commit abcdef1234567890abcdef1234567890abcdef12, tag v1.2.3", text)
        self.assertIn("game re4, TDB 71, OS Windows 10.0.22631", text)
        self.assertIn("Plugins: 1 loaded (good.dll), 1 skipped", text)
        self.assertIn("skipped bad.dll: Access is denied.", text)
        self.assertIn("Crash dump:", text)
        self.assertIn("Faulting module: my_mod.dll + 0x1234 (REFramework plugin)", text)
        self.assertIn("Log cross-check: The dump exception (c0000005 at 0x7ff100001234) matches", text)
        self.assertIn("Error/warning digest:", text)
        self.assertIn("Sidecar metrics:", text)
        self.assertNotIn("#", text)
        self.assertNotIn("*", text)
        self.assertNotIn("`", text)
        self.assertNotIn("alice", text)

    def test_cli_analyze_and_dump_only(self):
        tmp = tempfile.mkdtemp(prefix="re-log-triage-enrich-")
        out_json = os.path.join(tmp, "out.json")
        code = cli.main(
            [
                "analyze",
                str(ENV_LOG),
                "--dump",
                str(SAMPLE_DMP),
                "--metrics",
                str(SAMPLE_METRICS),
                "--json",
                out_json,
            ]
        )
        self.assertEqual(code, 0)
        with open(out_json, encoding="utf-8") as f:
            payload = json.load(f)
        self.assertEqual(payload["environment"]["game"], "re4")
        self.assertEqual(payload["environment"]["tdb_version"], "71")
        self.assertEqual(payload["crash_dump"]["faulting_module"], "my_mod.dll")
        self.assertEqual(payload["crash_dump"]["log_match"], "match")
        self.assertEqual(payload["sidecar"][0]["source"], "sample_metrics.json")
        self.assertEqual(payload["sidecar"][0]["values"]["calls"], 21)
        dumped = json.dumps(payload)
        self.assertNotIn("alice", dumped)
        self.assertEqual(payload["event_groups"][0]["is_noise"], False)

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["analyze", "--dump", str(SAMPLE_DMP), "--summary"])
        self.assertEqual(code, 0)
        self.assertIn("Crash dump:", out.getvalue())
        self.assertIn("No log was supplied", out.getvalue())

        with self.assertRaises(SystemExit):
            cli.main(["analyze"])

    def test_cli_compare_with_metrics(self):
        tmp = tempfile.mkdtemp(prefix="re-log-triage-enrich-")
        cmp_json = os.path.join(tmp, "cmp.json")
        code = cli.main(
            [
                "compare",
                str(RFTEST_BEFORE),
                str(RFTEST_AFTER),
                "--before-metrics",
                str(SAMPLE_METRICS),
                "--after-metrics",
                str(METRICS_AFTER),
                "--json",
                cmp_json,
            ]
        )
        self.assertEqual(code, 0)
        with open(cmp_json, encoding="utf-8") as f:
            payload = json.load(f)
        rows = {r["label"]: r for r in payload["sidecar_deltas"]}
        self.assertEqual(rows["errors"]["delta"], -21.0)
        self.assertEqual(rows["probe_ms"]["delta"], -3.5)
        self.assertIsNone(rows["loop_ms"]["after"])


if __name__ == "__main__":
    unittest.main()
