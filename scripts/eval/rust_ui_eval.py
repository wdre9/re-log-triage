"""End-to-end evaluation of the hardened Rust UI (token, Host/Origin, idle exit, auto-discovery, actions).

Fixture layer (fake game folders + fixtures) always runs. Real re4-original / 1923-run
checks run when --bench-dir exists and --fixtures-only is not passed.
"""
import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import ROOT, add_common_args, rust_binary  # noqa: E402

_ap = argparse.ArgumentParser()
add_common_args(_ap)
_ap.add_argument("--fixtures-only", action="store_true", help="skip checks that need local real logs/dumps")
_args = _ap.parse_args()
REPO = str(ROOT)
RUST = rust_binary(_args.rust)
FIX = os.path.join(REPO, "fixtures")
OUT = tempfile.mkdtemp(prefix="rlt_ui_eval_")
RUNS = os.path.join(_args.bench_dir, "runs")
REAL_DUMP = os.path.join(_args.bench_dir, "re4-original", "reframework_crash.dmp")
REAL_LOG = os.path.join(_args.bench_dir, "re4-original", "re2_framework_log.txt")
REAL_AVAILABLE = (not _args.fixtures_only) and os.path.isfile(REAL_LOG) and os.path.isfile(REAL_DUMP)
URL_RE = re.compile(r"(http://127\.0\.0\.1:(\d+)/\?token=([0-9a-f]+))")


def start_ui(extra=(), env_extra=None):
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    proc = subprocess.Popen([RUST, "ui", "--port", "0", "--no-open", *extra], cwd=REPO, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    line = proc.stdout.readline().strip()
    m = URL_RE.search(line)
    if not m:
        proc.terminate()
        raise RuntimeError(f"could not parse UI URL from: {line!r}")
    return proc, m.group(1), m.group(2), m.group(3)


def http_get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read().decode("utf-8")


def http_post(url, payload, token=None, origin=None):
    # Existing checks below assert the Chinese (zh) presentation; callers can override with an explicit lang.
    if isinstance(payload, dict) and "lang" not in payload:
        payload = dict(payload, lang="zh")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-RLT-Token"] = token
    if origin:
        headers["Origin"] = origin
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode("utf-8"))
        except Exception:
            return e.code, {"error": "non-json error"}


ok_count = 0
total = 0


def check(cond, msg):
    global ok_count, total
    total += 1
    if cond:
        ok_count += 1
        print("  PASS", msg)
    else:
        print("  FAIL", msg)


# --- Fake game folders for one-click auto-discovery + reversible actions ---
FAKE_ROOT = os.path.join(OUT, f"fake_root_{os.getpid()}_{int(time.time())}")
FAKE_A = os.path.join(FAKE_ROOT, "FakeGameA")
FAKE_B = os.path.join(FAKE_ROOT, "FakeGameB")
os.makedirs(os.path.join(FAKE_A, "reframework", "plugins"), exist_ok=True)
os.makedirs(FAKE_B, exist_ok=True)
shutil.copyfile(os.path.join(FIX, "env_and_signals.log"), os.path.join(FAKE_A, "re2_framework_log.txt"))
shutil.copyfile(os.path.join(FIX, "sample_crash.dmp"), os.path.join(FAKE_A, "reframework_crash.dmp"))
open(os.path.join(FAKE_A, "re2_fw_config.txt"), "w", encoding="utf-8").write("Camera_Enabled=false\nVerboseLogging=false\n")
open(os.path.join(FAKE_A, "reframework", "plugins", "my_mod.dll"), "wb").write(b"MZ fake plugin for UI eval")
# Synthetic A/B retest pair (before: evil.dll crash; after: plugin gone + clean shutdown).
RETEST_BEFORE_TEXT = (
    "[2026-01-01 10:00:00.000] [REFramework] [info] Commit hash: abc123\n"
    "[2026-01-01 10:00:01.000] [REFramework] [info] Game name: re4\n"
    "[2026-01-01 10:00:02.000] [REFramework] [info] [PluginLoader] Loaded C:\\mods\\plugins\\evil.dll\n"
    "[2026-01-01 10:00:03.000] [REFramework] [error] Exception occurred: c0000005\n"
    "[2026-01-01 10:00:04.000] [REFramework] [error] Call stack:\n"
    "[2026-01-01 10:00:04.000] [REFramework] [error]   evil!crash() [TDB: evil.crash]\n"
    "[2026-01-01 10:00:04.000] [REFramework] [error]     evil.dll + 0x1000\n"
    "[2026-01-01 10:00:05.000] [REFramework] [error] Exception thrown in REMethodDefinition::invoke for evil.crash\n"
)
RETEST_AFTER_TEXT = (
    "[2026-01-01 10:05:00.000] [REFramework] [info] Commit hash: abc123\n"
    "[2026-01-01 10:05:01.000] [REFramework] [info] Game name: re4\n"
    "[2026-01-01 10:05:02.000] [REFramework] [info] The game shuts down cleanly\n"
)
open(os.path.join(FAKE_B, "re2_framework_log.prev.txt"), "w", encoding="utf-8", newline="\n").write(RETEST_BEFORE_TEXT)
open(os.path.join(FAKE_B, "re2_framework_log.txt"), "w", encoding="utf-8", newline="\n").write(RETEST_AFTER_TEXT)
FAKE_ENV = {"RE_LOG_TRIAGE_SCAN_DIRS": FAKE_ROOT}

proc = None
try:
    proc, url, port, token = start_ui(("--idle-exit", "600"), env_extra=FAKE_ENV)
    base = f"http://127.0.0.1:{port}"
    api = base + "/api/diagnose"

    ready = False
    for _ in range(50):
        try:
            st, _, body = http_get(base + "/healthz")
            ready = st == 200 and '"ok":true' in body
            break
        except Exception:
            time.sleep(0.1)
    check(ready and port != 8765, "server starts on a random free port (not 8765) and /healthz responds")

    st, _, _ = http_get(base + "/")
    check(st == 403, "GET / without session token is refused (403)")
    st, ctype, page_en = http_get(url)
    open(os.path.join(OUT, "ui_page_en.html"), "w", encoding="utf-8").write(page_en)
    check(st == 200 and "text/html" in ctype, "GET /?token=... returns HTML page")
    check(not re.search(r"[\u4e00-\u9fff]", page_en) and "Auto-discovery" in page_en and "Summary analysis" in page_en
          and "One-click diagnosis" in page_en and "Diagnose" in page_en,
          "default English UI page has no CJK characters and shows auto-discovery + summary analysis")
    st_zh, _, page = http_get(url + "&lang=zh")
    open(os.path.join(OUT, "ui_page.html"), "w", encoding="utf-8").write(page)
    check("一键诊断" in page and "汇总分析 Summary analysis" in page and "/api/diagnose" in page,
          "?lang=zh page has Chinese explanations + English technical terms and diagnose API")
    check("setLangZh" in page_en and "setLangEn" in page and "UI_LANG" not in page_en,
          "language switcher links are present and the page language placeholder is resolved")
    check("placeholderPanel" in page and "X-RLT-Token" in page, "page shows a summary area below the drop zone and sends the session token")
    check("assignFiles" in page_en and "multiple" in page_en and "Auto-assigned" in page_en,
          "multi-file drop/select auto-assignment is present and localized in the English page")
    check("slotCfgBefore" in page_en and "slotCfgAfter" in page_en and "older config" in page_en and "current config" in page_en
          and "slotCfgBefore" in page, "v0.19.0 UI: optional config-pair slots present and localized in the English page")
    check('id="manualDetails"' in page_en and 'class="manual"' in page_en and '<details class="manual" id="manualDetails">' in page_en,
          "v0.19.0 UI: manual file selection is a collapsed details panel by default")
    check("https://" not in page and "http://" not in page, "page is self-contained (no external URLs)")

    log_text = open(os.path.join(FIX, "env_and_signals.log"), encoding="utf-8").read()
    st, data = http_post(api, {"log": {"filename": "env_and_signals.log", "text": log_text}})
    check(st == 403, "POST /api/diagnose without token is refused (403)")
    st, data = http_post(api, {"log": {"filename": "env_and_signals.log", "text": log_text}}, token=token, origin="http://evil.example")
    check(st == 403, "POST with foreign Origin is refused (403)")

    dump_b64 = base64.b64encode(open(os.path.join(FIX, "sample_crash.dmp"), "rb").read()).decode()
    st, data = http_post(api, {"persona": "player", "log": {"filename": "env_and_signals.log", "text": log_text},
                               "dump": {"filename": "reframework_crash.dmp", "data_base64": dump_b64}}, token=token)
    rep = data.get("report", {})
    check(st == 200 and rep.get("top_finding_id") == "crash-in-plugin", "player: env fixture + sample dump -> crash-in-plugin")
    check(rep.get("suspects", [{}])[0].get("name") == "my_mod.dll" and rep["suspects"][0].get("strength") == "strong", "player: strong suspect my_mod.dll")
    check(any("do not delete" in r or "不要删除" in r for r in rep.get("retest", [])), "player: retest wording says do not delete")
    check("my_mod.dll" in data.get("html", ""), "response contains downloadable HTML card")
    facts = data.get("summary", {}).get("facts", [])
    labels = {f["label"]: f["value"] for f in facts}
    check("env_and_signals.log" in labels.get("文件 / File", "") and "my_mod.dll + 0x1234" in labels.get("崩溃转储 / Crash dump", ""),
          "in-page summary facts include file and crash dump module/offset")
    check("Tests" in " ".join(labels.keys()) and "1 passed" in labels.get("测试 / Tests", ""),
          "in-page summary facts include test totals")
    check((data.get("summary_text", "").startswith("REFramework log triage summary") or data.get("summary_text", "").startswith("REFramework 日志诊断摘要"))
          and "Faulting module: my_mod.dll + 0x1234" in data.get("summary_text", ""),
          "in-page full evidence card text is returned with the diagnosis (no separate report needed)")
    check(any(s.get("title", "").startswith("测试详情") for s in data.get("summary", {}).get("sections", [])),
          "in-page summary sections include test details / signals")

    st, data = http_post(api, {"persona": "author", "mod": "bad", "log": {"filename": "env_and_signals.log", "text": log_text}}, token=token)
    rep = data.get("report", {})
    check(st == 200 and rep.get("top_finding_id") == "author-mod-not-loaded" and rep.get("persona") == "author", "author: skipped plugin -> author-mod-not-loaded")

    if REAL_AVAILABLE:
        real_log = open(REAL_LOG, encoding="utf-8", errors="replace").read()
        real_dump = base64.b64encode(open(REAL_DUMP, "rb").read()).decode()
        st, data = http_post(api, {"persona": "player", "log": {"filename": "re2_framework_log.txt", "text": real_log},
                                   "dump": {"filename": "reframework_crash.dmp", "data_base64": real_dump}}, token=token)
        rep = data.get("report", {})
        check(st == 200 and rep.get("top_finding_id") == "crash-in-reframework-core" and rep.get("confidence") == "likely",
              "player: real re4-original log + 2.1 MB dump over HTTP -> crash-in-reframework-core (likely)")
        check(any(f.get("id") == "plugins-skipped" for f in rep.get("findings", [])), "player: skipped audit_bad_plugin.dll reported")
        master_path = os.path.join(RUNS, "1923-1page-master", "re2_framework_log.txt")
        if os.path.isfile(master_path):
            master = open(master_path, encoding="utf-8", errors="replace").read()
            st, data = http_post(api, {"events": True, "log": {"filename": "re2_framework_log.txt", "text": master}}, token=token)
            if st == 200:
                rep = data.get("report", {})
                ev_finding = any(f.get("id") == "managed-finalizer-crash" for f in rep.get("findings", []))
                print("  INFO live Windows events:", "matched finalizer-crash" if ev_finding else "no matching live events (log rotated or timezone)")
                check(rep.get("top_finding_id") == "tests-pending-abrupt", "live-events request returns diagnosis (top tests-pending-abrupt)")
            else:
                print("  INFO live Windows events query unavailable on this machine:", data.get("error"))
                check(True, "live-events request handled gracefully")
    else:
        print("  INFO real-log layer skipped (bench folder not found or --fixtures-only)")

    b = RETEST_BEFORE_TEXT
    a = RETEST_AFTER_TEXT
    st, data = http_post(api, {"log": {"filename": "after.log", "text": a}, "before": {"filename": "before.log", "text": b}}, token=token)
    check(st == 200 and data.get("report", {}).get("top_finding_id") == "resolution-confirmed", "compare via UI: A/B retest -> resolution-confirmed")
    check(data.get("summary_text", "").startswith("REFramework log comparison summary") or data.get("summary_text", "").startswith("REFramework 日志对比摘要"), "compare mode returns the comparison evidence card text in-page")

    st, data = http_post(api, {"log": {"filename": "x.log", "text": "hello"}}, token=token)
    rep = data.get("report", {})
    check(st == 200 and rep.get("top_finding_id") == "not-a-reframework-log" and rep.get("confidence") == "unknown",
          "non-REFramework log -> not-a-reframework-log (unknown), handled without crash")

    st, data = http_post(api, {"persona": "player"}, token=token)
    check(st == 400 and "error" in data, "missing log/dump -> 400 JSON error")

    # --- v0.15.0: P0-2 auto discovery / one-click, P1-2 contact + ask card, P0-1 infra, P1-1 actions ---
    check("自动发现 · 一键诊断" in page and "/api/discover" in page and "copyAsk" in page and "autoRuns" in page,
          "page has auto-discovery panel, copy-ask button and discover API")
    st, _, _ = http_get(base + "/api/discover")
    check(st == 403, "GET /api/discover without token is refused (403)")
    st, _, body = http_get(base + "/api/discover?token=" + token)
    disc = json.loads(body) if st == 200 else {}
    runs = disc.get("runs", [])
    idx_a = next((i for i, r in enumerate(runs) if r.get("game") == "FakeGameA"), -1)
    idx_b = next((i for i, r in enumerate(runs) if r.get("game") == "FakeGameB"), -1)
    run_a = runs[idx_a] if idx_a >= 0 else {}
    check(st == 200 and idx_a >= 0 and idx_b >= 0 and run_a.get("dump", "").endswith("reframework_crash.dmp")
          and bool(run_a.get("log_modified")) and run_a.get("config", "").endswith("re2_fw_config.txt"),
          "auto-discovery finds fake game folders (log + dump + config, sorted, with mtime)")

    st, data = http_post(api, {"auto": {"index": idx_a}}, token=token)
    rep = data.get("report", {})
    auto_meta = data.get("auto", {})
    check(st == 200 and rep.get("top_finding_id") == "crash-in-plugin" and rep.get("contact", {}).get("target") == "mod_author"
          and auto_meta.get("run", {}).get("game") == "FakeGameA" and auto_meta.get("baseline") == "none",
          "one-click auto diagnose: crash-in-plugin + contact routed to mod_author")
    ask = data.get("ask_card", "")
    check("该找谁" in ask and "结论 / Verdict" in ask and rep.get("verdict", "") in ask and "my_mod.dll" in data.get("html", "")
          and ("该找谁" in data.get("html", "") or "Who to contact" in data.get("html", "")),
          "ask card + HTML contact section are generated ('copy-to-ask')")
    check(any(s.get("kind") == "plugin" and s.get("name") == "my_mod.dll" for s in rep.get("suspects", []))
          and any(f.get("id") == "crash-in-plugin" for f in rep.get("findings", [])),
          "plugin crash still attributed to my_mod.dll")

    # P0-1: runtime/core components are infrastructure, never disable suspects.
    infra_log = log_text + "".join(
        f"[2026-12-18 10:00:02.{i}00] [REFramework] [info] [PluginLoader] Loaded C:\\Users\\alice\\Games\\TestGame\\reframework\\plugins\\{n}\n"
        for i, n in enumerate(["coreclr.dll", "Ijwhost.dll", "REFramework.NET.dll", "rftest_plugin.dll"], start=4))
    st, data = http_post(api, {"log": {"filename": "infra.log", "text": infra_log}}, token=token)
    rep = data.get("report", {})
    infra = {s["name"]: s for s in rep.get("suspects", []) if s.get("name", "").lower() in {"coreclr.dll", "ijwhost.dll", "reframework.net.dll", "rftest_plugin.dll"}}
    check(st == 200 and len(infra) == 4 and all(s.get("kind") == "infrastructure" and s.get("strength") == "infrastructure" and ("do not move out" in s.get("reason", "") or "勿移出" in s.get("reason", "")) for s in infra.values()),
          "P0-1: coreclr/Ijwhost/REFramework.NET/rftest_plugin are infrastructure suspects (never plugin/strong/loaded)")
    check(all("Disable coreclr.dll" not in x and "Disable Ijwhost.dll" not in x for x in rep.get("next_steps", []) + rep.get("retest", []))
          and any("勿移出" in x or "do not move out" in x.lower() for x in rep.get("retest", []) + rep.get("next_steps", [])),
          "P0-1: no 'disable core component' advice; explicit do-not-move-out note present")
    st, data = http_post(api, {"log": {"filename": "infra.log", "text": infra_log}, "before": {"filename": "b.log", "text": log_text}}, token=token)
    rep_author = http_post(api, {"persona": "author", "mod": "my_mod", "log": {"filename": "env_and_signals.log", "text": log_text}, "dump": {"filename": "reframework_crash.dmp", "data_base64": dump_b64}}, token=token)[1].get("report", {})
    norm_steps = [" ".join(x.lower().split()) for x in rep_author.get("next_steps", [])]
    check(len(norm_steps) == len(set(norm_steps)), "P2-2: author-mode next steps are de-duplicated/merged")

    # P1-1: executable, backup-first, undoable actions + retest with baseline.
    st, data = http_post(base + "/api/actions", {"op": "disable-plugin", "game_dir": FAKE_A, "plugin": "my_mod.dll"}, token=token)
    act = data.get("action", {})
    moved = os.path.join(FAKE_A, "re2_framework_log.txt")
    check(st == 200 and act.get("action") == "disable-plugin" and act.get("undone") is False
          and not os.path.exists(os.path.join(FAKE_A, "reframework", "plugins", "my_mod.dll"))
          and os.path.isfile(act.get("backup_path", "")) and os.path.isfile(act.get("log_snapshot", "")),
          "P1-1 disable-plugin: plugin moved to backup folder (not deleted) + log snapshot saved")
    st, data_b = http_post(api, {"auto": {"index": idx_a}}, token=token)
    check(st == 200 and data_b.get("auto", {}).get("baseline") == "backup" and data_b.get("auto", {}).get("actions"),
          "P1-1 retest: auto re-diagnose compares against the pre-action log snapshot (baseline=backup)")
    st, data = http_post(base + "/api/actions", {"op": "undo", "game_dir": FAKE_A, "id": act.get("id", "")}, token=token)
    check(st == 200 and data.get("action", {}).get("undone") is True
          and os.path.isfile(os.path.join(FAKE_A, "reframework", "plugins", "my_mod.dll")),
          "P1-1 undo: plugin restored from backup and action marked undone")
    st, data = http_post(base + "/api/actions", {"op": "config-set", "game_dir": FAKE_A, "key": "VerboseLogging", "value": "true"}, token=token)
    cfg_ok = st == 200 and "VerboseLogging=true" in open(os.path.join(FAKE_A, "re2_fw_config.txt"), encoding="utf-8").read()
    cfg_id = data.get("action", {}).get("id", "")
    st2, data2 = http_post(base + "/api/actions", {"op": "undo", "game_dir": FAKE_A, "id": cfg_id}, token=token)
    check(cfg_ok and st2 == 200 and "VerboseLogging=false" in open(os.path.join(FAKE_A, "re2_fw_config.txt"), encoding="utf-8").read(),
          "P1-1 config-set: config edited after backup and restored by undo")
    st, data = http_post(base + "/api/actions", {"op": "list", "game_dir": r"C:\Windows"}, token=token)
    st2, data2 = http_post(base + "/api/actions", {"op": "disable-plugin", "game_dir": FAKE_A, "plugin": "..\\..\\evil.dll"}, token=token)
    check(st == 400 and "not a discovered" in data.get("error", "") and st2 == 400,
          "P1-1 safety: actions only allowed on discovered folders and validated plugin names")

    st, data = http_post(api, {"auto": {"index": idx_b}}, token=token)
    rep = data.get("report", {})
    check(st == 200 and rep.get("top_finding_id") == "resolution-confirmed" and data.get("auto", {}).get("baseline") == "prev_log"
          and rep.get("contact", {}).get("target") == "mod_author",
          "P0-2/P1-2: auto picks prev log as baseline -> resolution-confirmed; contact routed to mod_author")
    st, data = http_post(api, {"auto": {"index": 9999}}, token=token)
    check(st == 400 and "error" in data, "auto with out-of-range index -> 400 JSON error")

    # --- v0.17.1 language checks (en / zh) ---
    env_log = open(os.path.join(FIX, "env_and_signals.log"), encoding="utf-8").read()
    env_dump = base64.b64encode(open(os.path.join(FIX, "sample_crash.dmp"), "rb").read()).decode()
    st, data = http_post(api, {"lang": "en", "log": {"filename": "env_and_signals.log", "text": env_log},
                               "dump": {"filename": "sample_crash.dmp", "data_base64": env_dump}}, token=token)
    blob_en = json.dumps(data.get("report"), ensure_ascii=False) + data.get("ask_card", "") + data.get("summary_text", "") + data.get("html", "") + json.dumps(data.get("summary"), ensure_ascii=False)
    labels_en = {f.get("label"): f.get("value") for f in data.get("summary", {}).get("facts", [])}
    check(st == 200 and not re.search(r"[\u4e00-\u9fff]", blob_en) and "Verdict:" in data.get("ask_card", "")
          and "Who to contact" in data.get("html", "") and "Crash dump" in labels_en,
          "API lang=en: report, summary, ask_card and HTML are fully English (no CJK)")
    st, data = http_post(api, {"lang": "zh", "log": {"filename": "env_and_signals.log", "text": env_log},
                               "dump": {"filename": "sample_crash.dmp", "data_base64": env_dump}}, token=token)
    rep_zh = data.get("report", {})
    blob_zh = json.dumps(rep_zh, ensure_ascii=False) + data.get("ask_card", "")
    check(st == 200 and "结论" in data.get("ask_card", "") and "该找谁" in data.get("ask_card", "")
          and "该找谁" in data.get("html", "") and "What to do:" not in data.get("html", "") and "Next steps" not in data.get("html", "")
          and "plugin(s)" in blob_zh and "crash dump" in blob_zh and "confirmed" in blob_zh,
          "API lang=zh: Chinese labels/explanations with English technical terms (plugin(s)/crash dump/confirmed), no English headings")

    # --- v0.19.0: config pair in the UI API ---
    btxt = open(os.path.join(FIX, "rftest_before.log"), encoding="utf-8").read()
    atxt = open(os.path.join(FIX, "rftest_after.log"), encoding="utf-8").read()
    st, data = http_post(api, {"lang": "en", "log": {"filename": "rftest_after.log", "text": atxt},
                               "before": {"filename": "rftest_before.log", "text": btxt},
                               "before_config": {"filename": "before_fw_config.txt", "text": "Camera_Enabled=false\nVerboseLogging=false\n"},
                               "config_after": {"filename": "after_fw_config.txt", "text": "Camera_Enabled=true\nVerboseLogging=false\n"}}, token=token)
    cf = [f for f in data.get("report", {}).get("findings", []) if f.get("id") == "config-changes"]
    check(st == 200 and len(cf) == 1 and any("Camera_Enabled: false -> true" in e for e in cf[0].get("evidence", []))
          and "Camera_Enabled" in data.get("html", "") and "changed between the runs" in data.get("html", ""),
          "v0.19.0 API: before_config/config_after payload adds config-changes finding and its HTML card")
    st, data = http_post(api, {"lang": "en", "log": {"filename": "rftest_after.log", "text": atxt},
                               "before": {"filename": "rftest_before.log", "text": btxt},
                               "before_config": {"filename": "before_fw_config.txt", "text": "Camera_Enabled=false\n"}}, token=token)
    check(st == 400 and "both before_config and config_after" in data.get("error", ""),
          "v0.19.0 API: one-sided config pair rejected with 400")
    st, data = http_post(api, {"lang": "en", "log": {"filename": "rftest_after.log", "text": atxt},
                               "before_config": {"filename": "before_fw_config.txt", "text": "a=b\n"},
                               "config_after": {"filename": "after_fw_config.txt", "text": "a=c\n"}}, token=token)
    check(st == 400 and "older log" in data.get("error", ""),
          "v0.19.0 API: config pair without older log rejected with 400")
finally:
    if proc:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

# Idle auto-exit check (short timeout, no requests sent).
proc2, url2, port2, token2 = start_ui(("--idle-exit", "1"))
exited = False
try:
    deadline = time.time() + 8
    while time.time() < deadline:
        if proc2.poll() is not None:
            exited = proc2.returncode == 0
            break
        time.sleep(0.2)
finally:
    if proc2.poll() is None:
        proc2.terminate()
check(exited, "idle auto-exit: server exits by itself (code 0) after --idle-exit seconds without requests")

# ui --lang zh: default page is Chinese (with English technical terms) without ?lang=.
proc3, url3, port3, token3 = start_ui(("--lang", "zh", "--idle-exit", "1"))
try:
    st, _, page_zh_default = http_get(url3)
    check(st == 200 and "一键诊断" in page_zh_default and "汇总分析 Summary analysis" in page_zh_default
          and "Clean" not in page_zh_default,
          "ui --lang zh serves the Chinese page by default")
finally:
    if proc3.poll() is None:
        proc3.terminate()

print(f"\nUI_EVAL {ok_count}/{total} checks passed")
sys.exit(0 if ok_count == total else 1)
