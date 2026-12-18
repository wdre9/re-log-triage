import base64
import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from re_log_triage import __version__, webui  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
ENV_LOG = FIXTURES / "env_and_signals.log"
RFTEST_BEFORE = FIXTURES / "rftest_before.log"
RFTEST_AFTER = FIXTURES / "rftest_after.log"
SAMPLE_DMP = FIXTURES / "sample_crash.dmp"


def dump_payload(filename="reframework_crash.dmp"):
    return {"filename": filename, "data_base64": base64.b64encode(SAMPLE_DMP.read_bytes()).decode("ascii")}


class WebUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = webui.make_server("127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def request(self, method, path, payload=None, raw=None):
        data = raw
        headers = {}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("Content-Type", ""), exc.read().decode("utf-8")

    def test_index_and_health(self):
        status, ctype, html = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        self.assertIn("re-log-triage", html)
        self.assertIn("slotAfter", html)
        self.assertIn("slotDump", html)
        self.assertIn("Local-only", html)
        self.assertNotIn("https://", html)  # fully self-contained page, no external assets
        self.assertNotIn("http://", html)
        status, ctype, body = self.request("GET", "/healthz")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["version"], __version__)

    def test_analyze_endpoint_sanitizes_by_default(self):
        text = ENV_LOG.read_text(encoding="utf-8")
        status, ctype, body = self.request(
            "POST", "/api/analyze", {"filename": r"..\..\logs\re2_framework_log.txt", "text": text}
        )
        self.assertEqual(status, 200)
        self.assertIn("application/json", ctype)
        data = json.loads(body)
        self.assertEqual(data["source"], "re2_framework_log.txt")
        summary = data["summary"]
        self.assertIn("REFramework log triage summary", summary)
        self.assertIn("File: re2_framework_log.txt", summary)
        self.assertIn("Error/warning digest", summary)
        self.assertNotIn("alice", summary)
        self.assertIn("<USER>", summary)
        for ch in "#*`":
            self.assertNotIn(ch, summary)

    def test_analyze_unsanitized_and_missing_sanitize_defaults_true(self):
        text = RFTEST_AFTER.read_text(encoding="utf-8")
        status, _, body = self.request("POST", "/api/analyze", {"filename": "after.log", "text": text, "sanitize": False})
        self.assertEqual(status, 200)
        self.assertIn("Test suites", json.loads(body)["summary"])
        # sanitize omitted -> treated as True; a planted user path is masked
        planted = text + "[2026-12-18 10:00:00.000] [REFramework] [error] [MyMod] failed C:\\Users\\alice\\secret\\x.lua\n"
        status, _, body = self.request("POST", "/api/analyze", {"filename": "planted.log", "text": planted})
        self.assertEqual(status, 200)
        self.assertNotIn("alice", json.loads(body)["summary"])
        status, _, body = self.request("POST", "/api/analyze", {"filename": "planted.log", "text": planted, "sanitize": False})
        self.assertEqual(status, 200)
        self.assertIn("alice", json.loads(body)["summary"])

    def test_compare_endpoint(self):
        payload = {
            "before": {"filename": "rftest_before.log", "text": RFTEST_BEFORE.read_text(encoding="utf-8")},
            "after": {"filename": "rftest_after.log", "text": RFTEST_AFTER.read_text(encoding="utf-8")},
        }
        status, _, body = self.request("POST", "/api/compare", payload)
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["before"], "rftest_before.log")
        self.assertEqual(data["after"], "rftest_after.log")
        summary = data["summary"]
        self.assertIn("rftest_before.log", summary)
        self.assertIn("rftest_after.log", summary)
        self.assertIn("Test A", summary)
        self.assertIn("Fixed", summary)
        for ch in "#*`":
            self.assertNotIn(ch, summary)

    def test_invalid_requests(self):
        status, _, body = self.request("POST", "/api/analyze", raw=b"not json", payload=None)
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(body))
        status, _, body = self.request("POST", "/api/analyze", {"filename": "x.log", "text": 123})
        self.assertEqual(status, 400)
        self.assertIn("string", json.loads(body)["error"])
        status, _, body = self.request("POST", "/api/compare", {"before": {}, "after": None})
        self.assertEqual(status, 400)
        status, _, _ = self.request("GET", "/api/analyze")
        self.assertEqual(status, 404)
        status, _, _ = self.request("POST", "/api/nope", {"x": 1})
        self.assertEqual(status, 404)
        status, _, _ = self.request("GET", "/missing")
        self.assertEqual(status, 404)

    def test_analyze_with_dump(self):
        text = ENV_LOG.read_text(encoding="utf-8")
        status, _, body = self.request(
            "POST", "/api/analyze",
            {"filename": "env_and_signals.log", "text": text, "dump": dump_payload(r"..\reframework_crash.dmp")},
        )
        self.assertEqual(status, 200, body)
        data = json.loads(body)
        self.assertTrue(data["dump"])
        summary = data["summary"]
        self.assertIn("Crash dump:", summary)
        self.assertIn("Faulting module: my_mod.dll + 0x1234", summary)
        self.assertIn("Log cross-check: The dump exception (c0000005 at 0x7ff100001234) matches", summary)
        self.assertNotIn("alice", summary)

    def test_compare_with_dump_attaches_to_newer_log(self):
        payload = {
            "before": {"filename": "rftest_before.log", "text": RFTEST_BEFORE.read_text(encoding="utf-8")},
            "after": {"filename": "env_and_signals.log", "text": ENV_LOG.read_text(encoding="utf-8")},
            "dump": dump_payload(),
        }
        status, _, body = self.request("POST", "/api/compare", payload)
        self.assertEqual(status, 200, body)
        data = json.loads(body)
        self.assertTrue(data["dump"])
        # The comparison summary lists the crash-dump signal on the newer (after) log.
        self.assertIn("REFramework plugin my_mod.dll (+0x1234)", data["summary"])

    def test_invalid_dump_uploads(self):
        text = ENV_LOG.read_text(encoding="utf-8")
        bad = {"filename": "x.dmp", "data_base64": "not base64!!"}
        status, _, body = self.request("POST", "/api/analyze", {"filename": "a.log", "text": text, "dump": bad})
        self.assertEqual(status, 400)
        self.assertIn("base64", json.loads(body)["error"])
        garbage = {"filename": "x.dmp", "data_base64": base64.b64encode(b"this is not a minidump").decode()}
        status, _, body = self.request("POST", "/api/analyze", {"filename": "a.log", "text": text, "dump": garbage})
        self.assertEqual(status, 400)
        self.assertIn("could not be parsed", json.loads(body)["error"])
        status, _, body = self.request("POST", "/api/analyze", {"filename": "a.log", "text": text, "dump": "x"})
        self.assertEqual(status, 400)
        self.assertIn("dump must be an object", json.loads(body)["error"])

    def test_payload_limits(self):
        with self.assertRaises(ValueError):
            webui.analyze_payload("x.log", "a" * (webui.MAX_TEXT_CHARS + 1))
        with self.assertRaises(ValueError):
            webui.analyze_payload("x.log", "hello", dump={"filename": "x.dmp", "data_base64": ""})
        self.assertEqual(webui._clean_name("../../evil.log"), "evil.log")
        self.assertEqual(webui._clean_name(""), "log.txt")


if __name__ == "__main__":
    unittest.main()
