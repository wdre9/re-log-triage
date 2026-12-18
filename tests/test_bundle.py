import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from re_log_triage.matrix import (  # noqa: E402
    build_matrix,
    discover_bundle,
    render_matrix_html,
    render_matrix_markdown,
    render_matrix_summary,
    summarize_fw_config,
    summarize_revision,
)

FIXTURES = ROOT / "tests" / "fixtures"
CONFIG_TEXT = (
    "Camera_Enabled=false\n"
    "Camera_FOV=81.000000\n"
    "FreeCam_Enabled=true\n"
    "# comment line\n"
    "not a setting\n"
    "Enabled_X_Enabled=TRUE\n"
)
PROBE = {
    "calls": 21,
    "done": True,
    "rate": 0.5,
    "text": r"C:\Users\alice\x",
}
_COUNTER = [0]


def new_tmp_dir() -> Path:
    """Unique scratch directory that the tests never delete (no rmtree/cleanup)."""
    _COUNTER[0] += 1
    base = Path(tempfile.gettempdir()) / "re-log-triage-bundle-tests" / f"run-{os.getpid()}-{_COUNTER[0]}"
    base.mkdir(parents=True, exist_ok=True)
    return base


def make_bundle_dir(base: Path) -> Path:
    run_dir = base / "bundle-run"
    run_dir.mkdir(exist_ok=True)
    shutil.copyfile(FIXTURES / "rftest_after.log", run_dir / "re2_framework_log.txt")
    shutil.copyfile(FIXTURES / "rftest_before.log", run_dir / "re2_framework_log.prev.txt")
    (run_dir / "re2_fw_config.txt").write_text(CONFIG_TEXT, encoding="utf-8")
    (run_dir / "reframework_revision.txt").write_text("Revision: abc123def\nsecond line\n", encoding="utf-8")
    (run_dir / "probe.json").write_text(json.dumps(PROBE), encoding="utf-8")
    # Runner outputs that must NOT be treated as sidecar metrics.
    (run_dir / "summary.json").write_text('{"suites": []}', encoding="utf-8")
    (run_dir / "csharp.json").write_text('{"tests": []}', encoding="utf-8")
    return run_dir


class BundleDiscoveryTests(unittest.TestCase):
    def test_summarize_fw_config(self):
        base = new_tmp_dir()
        path = base / "re2_fw_config.txt"
        path.write_text(CONFIG_TEXT, encoding="utf-8")
        self.assertEqual(
            summarize_fw_config(str(path)),
            "4 setting(s), 2 set to true; enabled flags: FreeCam, Enabled_X",
        )

    def test_summarize_revision(self):
        base = new_tmp_dir()
        path = base / "reframework_revision.txt"
        path.write_text("\n\nRevision: abc123def\nsecond line\n", encoding="utf-8")
        self.assertEqual(summarize_revision(str(path)), "Revision: abc123def")
        path.write_text("", encoding="utf-8")
        self.assertEqual(summarize_revision(str(path)), "(empty)")

    def test_matrix_attaches_bundle(self):
        run_dir = make_bundle_dir(new_tmp_dir())
        matrix = build_matrix([str(run_dir)])
        row = matrix.rows[0]
        self.assertEqual(row.prev_log, "re2_framework_log.prev.txt")
        self.assertIn("tests ", row.prev_summary)
        self.assertIn(" -> ", row.prev_summary)
        self.assertIn("new failures", row.prev_summary)
        self.assertIn("dumps ", row.prev_summary)
        self.assertIn("actionable groups ", row.prev_summary)
        self.assertIn("global exceptions ", row.prev_summary)
        self.assertEqual(row.config_source, "re2_fw_config.txt")
        self.assertEqual(
            row.config_summary,
            "4 setting(s), 2 set to true; enabled flags: FreeCam, Enabled_X",
        )
        self.assertEqual(row.revision_source, "reframework_revision.txt")
        self.assertEqual(row.revision_summary, "Revision: abc123def")
        self.assertEqual(row.sidecar_source, "probe.json")
        self.assertEqual(row.sidecar["calls"], "21")
        self.assertEqual(row.sidecar["done"], "true")
        self.assertEqual(row.sidecar["rate"], "0.5")
        self.assertIn("<USER>", row.sidecar["text"])
        self.assertNotIn("alice", json.dumps(matrix.to_dict()))
        self.assertEqual(row.dump_source, "")
        md = render_matrix_markdown(matrix)
        self.assertIn("- Previous log (`re2_framework_log.prev.txt`):", md)
        self.assertIn("- Config (`re2_fw_config.txt`): 4 setting(s)", md)
        self.assertIn("- Revision (`reframework_revision.txt`): Revision: abc123def", md)
        self.assertIn("- Sidecar (`probe.json`): calls=21", md)
        summary = render_matrix_summary(matrix)
        self.assertIn("Previous log (re2_framework_log.prev.txt): tests ", summary)
        self.assertIn("Config (re2_fw_config.txt): 4 setting(s), 2 set to true", summary)
        self.assertIn("Revision (reframework_revision.txt): Revision: abc123def", summary)
        self.assertIn("Sidecar (probe.json): calls=21", summary)
        for ch in "#*`":
            self.assertNotIn(ch, summary)
        html = render_matrix_html(matrix)
        self.assertIn("<b>Previous log</b>", html)
        self.assertIn("<b>Config</b>", html)
        self.assertIn("<b>Sidecar</b>", html)
        self.assertIn("calls=21", html)

    def test_prev_file_does_not_pair_with_itself(self):
        run_dir = make_bundle_dir(new_tmp_dir())
        matrix = build_matrix([str(run_dir / "re2_framework_log.prev.txt")])
        self.assertEqual(matrix.rows[0].prev_log, "")
        self.assertEqual(matrix.rows[0].config_source, "re2_fw_config.txt")  # other companions still apply

    def test_auto_bundle_can_be_disabled(self):
        run_dir = make_bundle_dir(new_tmp_dir())
        matrix = build_matrix([str(run_dir)], auto_bundle=False)
        row = matrix.rows[0]
        self.assertEqual(row.prev_log, "")
        self.assertEqual(row.config_source, "")
        self.assertEqual(row.revision_source, "")
        self.assertEqual(row.sidecar_source, "")
        self.assertEqual(row.sidecar, {})

    def test_multiple_sidecars_are_prefixed(self):
        run_dir = make_bundle_dir(new_tmp_dir())
        (run_dir / "probe_metrics.json").write_text(json.dumps({"ok": 0, "nested": {"x": 2}}), encoding="utf-8")
        row = build_matrix([str(run_dir)]).rows[0]
        self.assertEqual(row.sidecar_source, "probe.json, probe_metrics.json")
        self.assertEqual(row.sidecar["probe.json:calls"], "21")
        self.assertEqual(row.sidecar["probe_metrics.json:ok"], "0")
        self.assertEqual(row.sidecar["probe_metrics.json:nested.x"], "2")

    def test_discover_bundle_on_plain_log(self):
        base = new_tmp_dir()
        plain_dir = base / "plain"
        plain_dir.mkdir(exist_ok=True)
        shutil.copyfile(FIXTURES / "rftest_after.log", plain_dir / "re2_framework_log.txt")
        bare_dir = base / "bare"
        bare_dir.mkdir(exist_ok=True)
        shutil.copyfile(FIXTURES / "rftest_after.log", bare_dir / "standalone.log")
        self.assertEqual(
            discover_bundle(str(plain_dir / "re2_framework_log.txt")),
            {"prev_log": None, "config": None, "revision": None, "sidecars": []},
        )
        row = build_matrix([str(bare_dir / "standalone.log")]).rows[0]
        self.assertEqual(row.sidecar_source, "")
        self.assertEqual(row.prev_log, "")


if __name__ == "__main__":
    unittest.main()
