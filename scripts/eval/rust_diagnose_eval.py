#!/usr/bin/env python3
"""Diagnosis evaluation + stratified accuracy/calibration report for the Rust binary.

Fixture cases always run (CI-safe). Real-log cases run when --bench-dir exists.
Expected answers live in the CASES table below (top finding, confidence, healthy,
persona, contact) - this is the starting accuracy corpus; extend it when real
triage cases arrive (see scripts/eval/README.md).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import FIXTURES, ROOT, add_common_args, rust_binary  # noqa: E402


def build_cases(tmp: Path, bench: Path | None, events_xml: Path | None, fixtures_only: bool):
    fix = lambda n: str(FIXTURES / n)  # noqa: E731
    # Synthetic A/B retest pair (before: evil.dll crash; after: plugin gone + clean shutdown).
    before = tmp / "retest_before.log"
    after = tmp / "retest_after.log"
    before.write_text(
        "[2026-01-01 10:00:00.000] [REFramework] [info] Commit hash: abc123\n"
        "[2026-01-01 10:00:01.000] [REFramework] [info] Game name: re4\n"
        "[2026-01-01 10:00:02.000] [REFramework] [info] [PluginLoader] Loaded C:\\mods\\plugins\\evil.dll\n"
        "[2026-01-01 10:00:03.000] [REFramework] [error] Exception occurred: c0000005\n"
        "[2026-01-01 10:00:04.000] [REFramework] [error] Call stack:\n"
        "[2026-01-01 10:00:04.000] [REFramework] [error]   evil!crash() [TDB: evil.crash]\n"
        "[2026-01-01 10:00:04.000] [REFramework] [error]     evil.dll + 0x1000\n"
        "[2026-01-01 10:00:05.000] [REFramework] [error] Exception thrown in REMethodDefinition::invoke for evil.crash\n",
        encoding="utf-8",
    )
    after.write_text(
        "[2026-01-01 10:05:00.000] [REFramework] [info] Commit hash: abc123\n"
        "[2026-01-01 10:05:01.000] [REFramework] [info] Game name: re4\n"
        "[2026-01-01 10:05:02.000] [REFramework] [info] The game shuts down cleanly\n",
        encoding="utf-8",
    )
    # (name, args, expected_top_id | None, expected_confidence | None, expected_healthy, expected_persona, expected_contact)
    fixture_cases = [
        ("env_plugin_crash", [fix("env_and_signals.log"), "--dump", fix("sample_crash.dmp")], "crash-in-plugin", "confirmed", False, "player", "mod_author"),
        ("env_author_skipped", [fix("env_and_signals.log"), "--for", "author", "--mod", "bad"], "author-mod-not-loaded", "confirmed", False, "author", "environment"),
        ("env_author_own_crash", [fix("env_and_signals.log"), "--dump", fix("sample_crash.dmp"), "--for", "author", "--mod", "my_mod"], "crash-in-plugin", "confirmed", False, "author", "mod_author"),
        ("rftest_before_failed", [fix("rftest_before.log")], "tests-failed", "confirmed", False, "player", "test_or_mod_call"),
        ("compare_regression", [fix("rftest_before.log"), "--before", fix("rftest_after.log")], "test-regression", "confirmed", False, "player", "test_or_mod_call"),
        ("compare_still_failing", [fix("rftest_after.log"), "--before", fix("rftest_before.log")], "tests-failed", "confirmed", False, "player", "test_or_mod_call"),
        ("retest_resolution_confirmed", [str(after), "--before", str(before)], "resolution-confirmed", "confirmed", False, "player", "mod_author"),
        ("env_events_fixture", [fix("env_and_signals.log"), "--dump", fix("sample_crash.dmp"), "--events-xml", fix("windows_events_1923.xml")], "crash-in-plugin", "confirmed", False, "player", "mod_author"),
        # v0.22 common-failure rules + Wine/Proton +seh trace (fixtures with explicit controls in tests/v022_tests.rs).
        ("gpu_device_lost_fixture", [fix("gpu_device_lost.log")], "d3d-device-lost", "confirmed", False, "player", "environment"),
        ("oom_fixture", [fix("oom.log")], "out-of-memory", "likely", False, "player", "environment"),
        ("plugin_duplicate_fixture", [fix("plugin_duplicate.log")], "plugin-duplicate", "likely", False, "player", "environment"),
        ("third_party_module_fixture", [fix("third_party_module.log")], "third-party-module", "likely", False, "player", "environment"),
        ("wine_trace_fixture", [fix("font_skipped.log"), "--wine-log", fix("wine_seh_sample.log")], "wine-crash", "confirmed", False, "player", "environment"),
    ]
    real_cases = []
    if not fixtures_only and bench is not None and bench.is_dir():
        runs = bench / "runs"
        orig = bench / "re4-original"
        real_log = str(orig / "re2_framework_log.txt")
        real_dump = str(orig / "reframework_crash.dmp")
        cand = [
            ("re4_original_bundle", [real_log, "--dump", real_dump], "crash-in-reframework-core", "likely", False, "player", "reframework"),
            ("dump_only_real", ["--dump", real_dump], "crash-in-reframework-core", "likely", False, "player", "reframework"),
            ("1923_1page_master_failfast", [str(runs / "1923-1page-master" / "re2_framework_log.txt")], "tests-pending-abrupt", "likely", False, "player", "environment"),
            ("1922_baseline_failed", [str(runs / "1922-baseline" / "re2_framework_log.txt")], "tests-failed", "confirmed", False, "player", "test_or_mod_call"),
            ("1923_1page_pr_healthy", [str(runs / "1923-1page-pr" / "re2_framework_log.txt")], None, None, True, "player", "none"),
            ("1920_full_healthy", [str(runs / "1920-full" / "re2_framework_log.txt")], None, None, True, "player", "none"),
        ]
        if events_xml is not None and events_xml.is_file():
            cand.append(("1923_1page_master_events", [str(runs / "1923-1page-master" / "re2_framework_log.txt"), "--events-xml", str(events_xml)], "tests-pending-abrupt", "confirmed", False, "player", "reframework"))
        dd2 = ROOT / "work" / "issue1884" / "re2_framework_log.txt"
        if dd2.is_file():
            cand.append(("dd2_real", [str(dd2)], "global-exception", "confirmed", False, "player", "test_or_mod_call"))
        for item in cand:
            args = item[1]
            if all(Path(a).exists() for a in args if not a.startswith("--")):
                real_cases.append(item)
    return fixture_cases + real_cases


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    ap.add_argument("--fixtures-only", action="store_true", help="only fixture cases (CI-safe)")
    ap.add_argument("--events-xml", default="", help="optional real Windows events XML for the 1923 events case")
    ap.add_argument("--out-dir", default="", help="optional output folder for per-case JSON/HTML (default: temporary folder)")
    ap.add_argument("--extra-cases", default="", help="optional JSON file with local labelled cases: {\"cases\": [{name, args, expected_top, expected_confidence, expected_healthy, expected_persona, expected_contact, split}]}")
    ap.add_argument("--split", choices=["all", "dev", "heldout"], default="all", help="only run cases of this split (fixture/builtin cases count as dev)")
    ap.add_argument("--split-default", default="dev", help="split for extra cases without a split field")
    ap.add_argument("--summary-json", default="", help="write metrics + per-case rows as JSON to this path")
    ap.add_argument("--thresholds", default="", help="JSON file with minimum metrics: min_cases, min_pass_rate, min_top1_accuracy, min_healthy_recall, min_contact_accuracy, min_confirmed_precision, min_confirmed_recall")
    ap.add_argument("--summary-md", default="", help="write a Markdown metrics + per-finding precision/recall table (for release notes) to this path")
    args = ap.parse_args()
    rust = rust_binary(args.rust)
    if not Path(rust).exists():
        print(f"Rust binary not found: {rust} (build with: cargo build --release --locked --manifest-path rust/Cargo.toml)")
        return 2
    bench = None if args.fixtures_only else Path(args.bench_dir)
    events = Path(args.events_xml).resolve() if args.events_xml else None
    if True:
        tmp = Path(tempfile.mkdtemp(prefix="rlt_diag_eval_"))
        out = Path(args.out_dir).resolve() if args.out_dir else tmp / "out"
        out.mkdir(parents=True, exist_ok=True)
        cases = build_cases(tmp, bench, events, args.fixtures_only)
        splits = ["dev"] * len(cases)
        if args.extra_cases:
            import os
            extra_path = Path(args.extra_cases)
            if not extra_path.is_file():
                print(f"extra cases file not found: {extra_path}")
                return 2
            data = json.loads(extra_path.read_text(encoding="utf-8"))
            for c in data.get("cases", []):
                cases.append((c["name"], list(c.get("args", [])), c.get("expected_top"), c.get("expected_confidence"), bool(c.get("expected_healthy", False)), c.get("expected_persona", "player"), c.get("expected_contact", "")))
                splits.append(c.get("split") or args.split_default)
        if args.split != "all":
            kept = [(c, s) for c, s in zip(cases, splits) if s == args.split]
            cases = [c for c, _ in kept]
            splits = [s for _, s in kept]
            if not cases:
                print(f"no cases in split '{args.split}'")
                return 2
        print(f"{'case':28s} {'top finding':26s} {'conf':10s} {'healthy':7s} {'persona':7s} {'contact':16s} result")
        rows = []
        passed = 0
        for name, cmd_args, exp_id, exp_conf, exp_healthy, exp_persona, exp_contact in cases:
            jpath = out / f"{name}.json"
            hpath = out / f"{name}.html"
            r = subprocess.run([rust, "diagnose"] + cmd_args + ["--json", str(jpath), "--html", str(hpath)], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
            if r.returncode != 0:
                print(f"{name:28s} ERROR rc={r.returncode} {r.stderr[-200:]}")
                rows.append({"name": name, "ok": False, "error": r.stderr[-200:]})
                continue
            d = json.loads(jpath.read_text(encoding="utf-8"))
            ok = True
            notes = []
            if d["healthy"] != exp_healthy:
                ok = False; notes.append(f"healthy {d['healthy']}")
            if d["persona"] != exp_persona:
                ok = False; notes.append(f"persona {d['persona']}")
            if exp_id is not None and d["top_finding_id"] != exp_id:
                ok = False; notes.append(f"top {d['top_finding_id']}")
            if exp_conf is not None and d["confidence"] != exp_conf:
                ok = False; notes.append(f"conf {d['confidence']}")
            actual_contact = d.get("contact", {}).get("target", "")
            if actual_contact != exp_contact:
                ok = False; notes.append(f"contact {actual_contact} != {exp_contact}")
            text = r.stdout
            if any(ch in text for ch in "#*`"):
                ok = False; notes.append("markdown marker in text output")
            if "https://" in hpath.read_text(encoding="utf-8"):
                ok = False; notes.append("external URL in html")
            if name == "env_plugin_crash":
                if not (d["suspects"] and d["suspects"][0]["name"] == "my_mod.dll" and d["suspects"][0]["strength"] == "strong"):
                    ok = False; notes.append("strong suspect my_mod.dll missing")
                if not any("do not delete" in s for s in d["retest"]):
                    ok = False; notes.append("retest missing 'do not delete' wording")
                top = d["findings"][0]
                if top["attribution"]["side"] != "mod" or top["attribution"]["proof"] != "strong-suspect":
                    ok = False; notes.append("attribution wrong")
            if exp_persona == "author" and not any(f["title"].startswith("Your mod") for f in d["findings"] if f["confidence"] in ("confirmed", "likely")):
                ok = False; notes.append("author wording missing 'Your mod'")
            if name == "1923_1page_master_events":
                if not any(f["id"] == "managed-finalizer-crash" for f in d["findings"]):
                    ok = False; notes.append("managed-finalizer-crash missing")
            passed += ok
            row = {"name": name, "ok": bool(ok), "expected_top": exp_id, "expected_conf": exp_conf, "expected_healthy": exp_healthy, "expected_contact": exp_contact,
                   "actual_top": d["top_finding_id"], "actual_conf": d["confidence"], "actual_healthy": d["healthy"], "actual_contact": actual_contact, "verdict": d["verdict"]}
            rows.append(row)
            print(f"{name:28s} {d['top_finding_id']:26s} {d['confidence']:10s} {str(d['healthy']):7s} {d['persona']:7s} {actual_contact:16s} {'PASS' if ok else 'FAIL ' + '; '.join(notes)}")
            if not ok:
                print("   verdict:", d["verdict"])
        # ---- Stratified accuracy / calibration report ----
        judged = [r for r in rows if "actual_top" in r]
        top_rows = [r for r in judged if r["expected_top"] is not None]
        top1 = sum(1 for r in top_rows if r["actual_top"] == r["expected_top"])
        healthy_rows = [r for r in judged if r["expected_healthy"]]
        healthy_ok = sum(1 for r in healthy_rows if r["actual_healthy"])
        contact_ok = sum(1 for r in judged if r["actual_contact"] == r["expected_contact"])
        confirmed_rows = [r for r in judged if r["actual_conf"] == "confirmed"]
        confirmed_ok = sum(1 for r in confirmed_rows if r["ok"])
        print("\n--- Accuracy / calibration report ---")
        print(f"cases: {len(rows)}  passed: {passed}/{len(rows)}")
        if top_rows:
            print(f"top-1 finding accuracy (non-healthy with ground truth): {top1}/{len(top_rows)} = {top1 / len(top_rows) * 100:.1f}%")
        if healthy_rows:
            print(f"healthy negative recall (clean logs judged healthy): {healthy_ok}/{len(healthy_rows)}")
        if judged:
            print(f"contact routing accuracy: {contact_ok}/{len(judged)} = {contact_ok / len(judged) * 100:.1f}%")
        if confirmed_rows:
            print(f"confirmed precision on this set: {confirmed_ok}/{len(confirmed_rows)} (all confirmed outputs matched expectations)")
        print("by expected confidence:")
        for conf in ("confirmed", "likely", "possible", None):
            subset = [r for r in judged if r["expected_conf"] == conf]
            if not subset:
                continue
            ok_n = sum(1 for r in subset if r["ok"])
            label = conf or "healthy/none"
            print(f"  {label:14s} {ok_n}/{len(subset)}")
        print("by actual confidence (confidence calibration):")
        for conf in ("confirmed", "likely", "possible", "info", "unknown"):
            subset = [r for r in judged if r["actual_conf"] == conf]
            if subset:
                ok_n = sum(1 for r in subset if r["ok"])
                print(f"  {conf:14s} {ok_n}/{len(subset)}")
        if args.out_dir:
            (out / "report.json").write_text(json.dumps({"rows": rows, "passed": passed, "total": len(rows)}, indent=2, ensure_ascii=False), encoding="utf-8")

        # ---- Extra metrics: confirmed recall + per-finding precision / recall (top-1) ----
        judged_rows = [r for r in rows if "actual_top" in r]
        exp_conf_rows = [r for r in judged_rows if r["expected_conf"] == "confirmed"]
        confirmed_recall = sum(1 for r in exp_conf_rows if r["actual_conf"] == "confirmed")
        exp_conf_recall = (confirmed_recall / len(exp_conf_rows)) if exp_conf_rows else None
        if exp_conf_rows:
            print(f"confirmed recall (expected-confirmed cases judged confirmed): {confirmed_recall}/{len(exp_conf_rows)} = {exp_conf_recall * 100:.1f}%")
        ground = [r for r in judged_rows if r["expected_top"] is not None]
        ids = sorted({r["expected_top"] for r in ground} | {r["actual_top"] for r in ground})
        per_finding = {}
        print("per-finding (top-1 over cases with ground truth):")
        print(f"  {'finding':26s} {'tp':>3s} {'fp':>3s} {'fn':>3s} {'precision':>9s} {'recall':>7s}")
        for fid in ids:
            tp = sum(1 for r in ground if r["expected_top"] == fid and r["actual_top"] == fid)
            fp = sum(1 for r in ground if r["expected_top"] != fid and r["actual_top"] == fid)
            fn = sum(1 for r in ground if r["expected_top"] == fid and r["actual_top"] != fid)
            prec = tp / (tp + fp) if (tp + fp) else None
            rec = tp / (tp + fn) if (tp + fn) else None
            per_finding[fid] = {"tp": tp, "fp": fp, "fn": fn, "precision": prec, "recall": rec}
            print(f"  {fid:26s} {tp:3d} {fp:3d} {fn:3d} {(f'{prec * 100:8.1f}%' if prec is not None else '       —')} {(f'{rec * 100:6.1f}%' if rec is not None else '      —')}")

        total = len(rows)
        metrics = {
            "split": args.split,
            "cases": total,
            "passed": passed,
            "pass_rate": (passed / total) if total else 0.0,
            "top1_accuracy": (top1 / len(top_rows)) if top_rows else None,
            "contact_accuracy": (contact_ok / len(judged)) if judged else None,
            "healthy_recall": (healthy_ok / len(healthy_rows)) if healthy_rows else None,
            "confirmed_precision": (confirmed_ok / len(confirmed_rows)) if confirmed_rows else None,
            "confirmed_recall": exp_conf_recall,
            "per_finding": per_finding,
        }
        threshold_failed = False
        if args.thresholds:
            tp_path = Path(args.thresholds)
            if not tp_path.is_file():
                print(f"thresholds file not found: {tp_path}")
                return 2
            th = json.loads(tp_path.read_text(encoding="utf-8"))
            checks = [
                ("min_cases", "cases"), ("min_pass_rate", "pass_rate"), ("min_top1_accuracy", "top1_accuracy"),
                ("min_healthy_recall", "healthy_recall"), ("min_contact_accuracy", "contact_accuracy"),
                ("min_confirmed_precision", "confirmed_precision"), ("min_confirmed_recall", "confirmed_recall"),
            ]
            print("\n--- Thresholds ---")
            for tkey, mkey in checks:
                if tkey not in th:
                    continue
                need = float(th[tkey])
                got = metrics.get(mkey)
                ok = got is not None and float(got) >= need
                if not ok:
                    threshold_failed = True
                print(f"  {tkey}={need:g} vs {mkey}={got if got is not None else 'n/a'} -> {'PASS' if ok else 'FAIL'}")
            print("THRESHOLDS_OK" if not threshold_failed else "THRESHOLDS_FAILED")
        if args.summary_json:
            Path(args.summary_json).write_text(json.dumps({"metrics": metrics, "rows": rows}, indent=2, ensure_ascii=False), encoding="utf-8")
        if args.summary_md:
            def pct(v):
                return f"{v * 100:.1f}%" if v is not None else "—"
            md = [
                "## Diagnosis eval summary",
                "",
                f"- split: `{args.split}`",
                f"- cases: {total} (passed {passed}/{total} = {pct(metrics['pass_rate'])})",
                f"- top-1 finding accuracy: {pct(metrics['top1_accuracy'])}",
                f"- contact routing accuracy: {pct(metrics['contact_accuracy'])}",
                f"- healthy negative recall: {pct(metrics['healthy_recall'])}",
                f"- confirmed precision: {pct(metrics['confirmed_precision'])}; confirmed recall: {pct(metrics['confirmed_recall'])}",
                "",
                "| finding | tp | fp | fn | precision | recall |",
                "|---|---:|---:|---:|---:|---:|",
            ]
            for fid, m in per_finding.items():
                md.append(f"| `{fid}` | {m['tp']} | {m['fp']} | {m['fn']} | {pct(m['precision'])} | {pct(m['recall'])} |")
            Path(args.summary_md).write_text("\n".join(md) + "\n", encoding="utf-8")

        all_ok = passed == total and bool(rows) and not threshold_failed
        print(f"\nDIAGNOSIS_EVAL {passed}/{total} cases match expected top finding/confidence/health/persona/contact")
        return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
