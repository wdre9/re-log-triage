#!/usr/bin/env python3
"""Python<->Rust parity harness (analyze/compare/check incl. Markdown + HTML reports).

Layers:
  * fixture layer (default): only files under tests/fixtures -> safe for CI.
  * real-log layer: run locally with --bench-dir <folder> (skipped when the folder is missing).
  * golden snapshots (scripts/eval/golden/): normalized outputs of the fixture layer.
      --update-golden   regenerate golden files from the Python reference (maintainers only)
      --check-golden    verify the Rust binary against golden files without Python
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import FIXTURES, ROOT, add_common_args, diff_json, norm_generated, normalize_json, python_env, rust_binary  # noqa: E402

GOLDEN_DIR = Path(__file__).resolve().parent / "golden"


def inputs_exist(args) -> bool:
    """True when every path-like positional/option value exists (skips --checks NAMES)."""
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a == "--checks":
            skip = True
            continue
        if a.startswith("--"):
            continue
        if not Path(a).exists():
            return False
    return True


def build_cases(bench: Path | None, events_xml: Path | None):
    fix = lambda name: str(FIXTURES / name)  # noqa: E731
    analyze_fixtures = [
        ("env_fixture", [fix("env_and_signals.log"), "--dump", fix("sample_crash.dmp"), "--metrics", fix("sample_metrics.json")]),
        ("rftest_before", [fix("rftest_before.log")]),
        ("rftest_after", [fix("rftest_after.log")]),
        ("rftest_run", [fix("rftest_run.log")]),
        ("global_no_tdb", [fix("global_no_tdb.log")]),
        ("suppressed", [fix("suppressed.log")]),
        ("scan_interleaved", [fix("scan_interleaved.log")]),
        ("cjk_no_dumps", [fix("cjk_no_dumps.log")]),
        ("sample", [fix("sample.log")]),
        ("dump_only_fixture", ["--dump", fix("sample_crash.dmp")]),
        ("env_events_fixture", [fix("env_and_signals.log"), "--dump", fix("sample_crash.dmp"), "--events-xml", fix("windows_events_1923.xml")]),
    ]
    compare_fixtures = [
        ("cmp_before_after", [fix("rftest_before.log"), fix("rftest_after.log")]),
        ("cmp_reverse", [fix("rftest_after.log"), fix("rftest_before.log")]),
    ]
    check_fixtures = [
        ("chk_before_fail", [fix("rftest_before.log")]),
        ("chk_env_pass", [fix("env_and_signals.log")]),
        ("chk_env_dump_plugin", [fix("env_and_signals.log"), "--dump", fix("sample_crash.dmp"), "--checks", "plugin-fault"]),
        ("chk_compare_pass", [fix("rftest_after.log"), "--before", fix("rftest_before.log")]),
        ("chk_compare_fail", [fix("rftest_before.log"), "--before", fix("rftest_after.log")]),
        ("chk_compare_new_faults", [fix("env_and_signals.log"), "--before", fix("rftest_after.log"), "--checks", "new-fault-groups,dump-mismatch"]),
    ]
    analyze_real, compare_real, check_real = [], [], []
    if bench is not None and bench.is_dir():
        runs = bench / "runs"
        orig = bench / "re4-original"
        def add(name, args, target):
            if inputs_exist(args):
                target.append((name, args))
        add("1923_1page_master", [str(runs / "1923-1page-master" / "re2_framework_log.txt")], analyze_real)
        add("1922_baseline", [str(runs / "1922-baseline" / "re2_framework_log.txt")], analyze_real)
        add("1920_full", [str(runs / "1920-full" / "re2_framework_log.txt")], analyze_real)
        add("dump_only_real", ["--dump", str(orig / "reframework_crash.dmp")], analyze_real)
        add("re4_original_bundle", [str(orig / "re2_framework_log.txt"), "--dump", str(orig / "reframework_crash.dmp")], analyze_real)
        add("probe_sidecar_real", [str(runs / "probe-pr1921" / "re2_framework_log.txt"), "--metrics", str(runs / "probe-pr1921" / "probe.json")], analyze_real)
        if events_xml is not None and events_xml.is_file():
            add("1923_events", [str(runs / "1923-1page-master" / "re2_framework_log.txt"), "--events-xml", str(events_xml)], analyze_real)
        add("cmp_1923", [str(runs / "1923-1page-master" / "re2_framework_log.txt"), str(runs / "1923-1page-pr" / "re2_framework_log.txt")], compare_real)
        add("cmp_1922", [str(runs / "1922-baseline" / "re2_framework_log.txt"), str(runs / "1922-pr" / "re2_framework_log.txt")], compare_real)
        add("cmp_probe_sidecars", [str(runs / "probe-baseline" / "re2_framework_log.txt"), str(runs / "probe-pr1921" / "re2_framework_log.txt"), "--before-metrics", str(runs / "probe-baseline" / "probe.json"), "--after-metrics", str(runs / "probe-pr1921" / "probe.json")], compare_real)
        add("chk_1page_master", [str(runs / "1923-1page-master" / "re2_framework_log.txt")], check_real)
        add("chk_1page_pr", [str(runs / "1923-1page-pr" / "re2_framework_log.txt")], check_real)
        add("chk_re4orig_dump", [str(orig / "re2_framework_log.txt"), "--dump", str(orig / "reframework_crash.dmp"), "--checks", "test-failed,test-pending,suite-mismatch,dump-mismatch,plugin-fault"], check_real)
    return analyze_fixtures + analyze_real, compare_fixtures + compare_real, check_fixtures + check_real


def py_cmd(sub: str, args, extra):
    return [sys.executable, "-X", "utf8", "-m", "re_log_triage", sub] + list(args) + list(extra)


def rs_cmd(rust: str, sub: str, args, extra):
    return [rust, sub] + list(args) + list(extra)


def normalize_file(kind: str, path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    if kind in ("md", "html"):
        return norm_generated(text)
    if kind == "matrix_md":
        return "\n".join(
            "Generated by re-log-triage {{VERSION}} at {{STAMP}}" if line.startswith("Generated by re-log-triage ") else line
            for line in text.splitlines()
        )
    return text


def golden_artifacts(kind: str):
    if kind in ("analyze", "compare"):
        return [("summary", "summary.txt", True), ("json", "json", False), ("md", "md", True), ("html", "html", True)]
    return [("stdout", "stdout.txt", False), ("json", "json", False), ("code", "code.txt", False)]


def update_golden(cases) -> int:
    analyze, compare, checks = cases
    GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
    # Scratch folders are never deleted (zero-delete policy); the OS temp dir is fine.
    if True:
        tmp = Path(tempfile.mkdtemp(prefix="rlt_golden_"))
        for kind, group in (("analyze", analyze), ("compare", compare)):
            for name, args in group:
                if not inputs_exist(args):
                    continue
                out = {"summary": tmp / f"{name}.summary.txt", "json": tmp / f"{name}.json", "md": tmp / f"{name}.md", "html": tmp / f"{name}.html"}
                p = subprocess.run(py_cmd(kind, args, ["--summary", "--json", str(out["json"]), "--md", str(out["md"]), "--html", str(out["html"])]), cwd=ROOT, env=python_env(), capture_output=True, text=True, encoding="utf-8")
                if p.returncode != 0:
                    print(f"[golden:{name}] python failed: {p.stderr[-300:]}")
                    return 1
                out["summary"].write_text(norm_generated(p.stdout), encoding="utf-8", newline="\n")
                (GOLDEN_DIR / f"{name}.summary.txt").write_text(norm_generated(p.stdout), encoding="utf-8", newline="\n")
                (GOLDEN_DIR / f"{name}.json").write_text(json.dumps(normalize_json(json.loads(out["json"].read_text(encoding="utf-8"))), indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
                (GOLDEN_DIR / f"{name}.md").write_text(normalize_file("md", out["md"]), encoding="utf-8", newline="\n")
                (GOLDEN_DIR / f"{name}.html").write_text(normalize_file("html", out["html"]), encoding="utf-8", newline="\n")
                print(f"[golden:{name}] written")
        for name, args in checks:
            if not inputs_exist(args):
                continue
            jpath = tmp / f"{name}.json"
            p = subprocess.run(py_cmd("check", args, ["--json", str(jpath)]), cwd=ROOT, env=python_env(), capture_output=True, text=True, encoding="utf-8")
            (GOLDEN_DIR / f"{name}.stdout.txt").write_text(p.stdout, encoding="utf-8", newline="\n")
            (GOLDEN_DIR / f"{name}.json").write_text(json.dumps(normalize_json(json.loads(jpath.read_text(encoding="utf-8"))), indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
            (GOLDEN_DIR / f"{name}.code.txt").write_text(str(p.returncode), encoding="utf-8", newline="\n")
            print(f"[golden:{name}] written")
    return 0


def check_golden(rust: str, cases) -> bool:
    analyze, compare, checks = cases
    all_ok = True
    if True:
        tmp = Path(tempfile.mkdtemp(prefix="rlt_golden_check_"))
        for kind, group in (("analyze", analyze), ("compare", compare)):
            for name, args in group:
                if not inputs_exist(args):
                    continue
                if not (GOLDEN_DIR / f"{name}.json").exists():
                    continue
                out = {"summary": tmp / f"{name}.summary.txt", "json": tmp / f"{name}.json", "md": tmp / f"{name}.md", "html": tmp / f"{name}.html"}
                r = subprocess.run(rs_cmd(rust, kind, args, ["--summary", "--json", str(out["json"]), "--md", str(out["md"]), "--html", str(out["html"])]), cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
                if r.returncode != 0:
                    print(f"[golden:{name}] rust failed rc={r.returncode} {r.stderr[-300:]}")
                    all_ok = False
                    continue
                ok = True
                got_summary = norm_generated(r.stdout)
                if got_summary != (GOLDEN_DIR / f"{name}.summary.txt").read_text(encoding="utf-8"):
                    ok = False; print(f"[golden:{name}] summary diff")
                if diff_json(json.loads((GOLDEN_DIR / f"{name}.json").read_text(encoding="utf-8")), normalize_json(json.loads(out["json"].read_text(encoding="utf-8")))):
                    ok = False; print(f"[golden:{name}] json diff")
                if normalize_file("md", out["md"]) != (GOLDEN_DIR / f"{name}.md").read_text(encoding="utf-8"):
                    ok = False; print(f"[golden:{name}] markdown diff")
                if normalize_file("html", out["html"]) != (GOLDEN_DIR / f"{name}.html").read_text(encoding="utf-8"):
                    ok = False; print(f"[golden:{name}] html diff")
                print(f"[golden:{name}] {'OK' if ok else 'DIFF'}")
                all_ok &= ok
        for name, args in checks:
            if not inputs_exist(args):
                continue
            if not (GOLDEN_DIR / f"{name}.json").exists():
                continue
            jpath = tmp / f"{name}.json"
            r = subprocess.run(rs_cmd(rust, "check", args, ["--json", str(jpath)]), cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
            ok = True
            if str(r.returncode) != (GOLDEN_DIR / f"{name}.code.txt").read_text(encoding="utf-8").strip():
                ok = False; print(f"[golden:{name}] exit code diff")
            if r.stdout != (GOLDEN_DIR / f"{name}.stdout.txt").read_text(encoding="utf-8"):
                ok = False; print(f"[golden:{name}] stdout diff")
            if diff_json(json.loads((GOLDEN_DIR / f"{name}.json").read_text(encoding="utf-8")), normalize_json(json.loads(jpath.read_text(encoding="utf-8")))):
                ok = False; print(f"[golden:{name}] json diff")
            print(f"[golden:{name}] {'OK' if ok else 'DIFF'}")
            all_ok &= ok
    print("GOLDEN_OK" if all_ok else "GOLDEN_DIFFS")
    return all_ok


def parity(python_available: bool, rust: str, cases) -> bool:
    analyze, compare, checks = cases
    all_ok = True
    if True:
        tmp = Path(tempfile.mkdtemp(prefix="rlt_parity_"))
        for kind, group in (("analyze", analyze), ("compare", compare)):
            for name, args in group:
                if not inputs_exist(args):
                    continue
                py_out = {k: tmp / f"{name}_py.{ext}" for k, ext in (("json", "json"), ("md", "md"), ("html", "html"))}
                rs_out = {k: tmp / f"{name}_rs.{ext}" for k, ext in (("json", "json"), ("md", "md"), ("html", "html"))}
                flags_py = ["--summary", "--json", str(py_out["json"]), "--md", str(py_out["md"]), "--html", str(py_out["html"])]
                flags_rs = ["--summary", "--json", str(rs_out["json"]), "--md", str(rs_out["md"]), "--html", str(rs_out["html"])]
                if python_available:
                    rp = subprocess.run(py_cmd(kind, args, flags_py), cwd=ROOT, env=python_env(), capture_output=True, text=True, encoding="utf-8")
                    if rp.returncode != 0:
                        print(f"[{name}] ERROR python rc={rp.returncode} {rp.stderr[-300:]}")
                        all_ok = False
                        continue
                rr = subprocess.run(rs_cmd(rust, kind, args, flags_rs), cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
                if rr.returncode != 0:
                    print(f"[{name}] ERROR rust rc={rr.returncode} {rr.stderr[-300:]}")
                    all_ok = False
                    continue
                ok = True
                if python_available:
                    py_sum = norm_generated(rp.stdout)
                    rs_sum = norm_generated(rr.stdout)
                    if py_sum != rs_sum:
                        ok = False
                        print(f"[{name}] SUMMARY DIFF:")
                        for line in list(difflib.unified_diff(py_sum.splitlines(), rs_sum.splitlines(), "py", "rs", lineterm=""))[:30]:
                            print("   ", line[:240])
                    diffs = diff_json(json.loads(py_out["json"].read_text(encoding="utf-8")), json.loads(rs_out["json"].read_text(encoding="utf-8")))
                    if diffs:
                        ok = False
                        print(f"[{name}] JSON DIFF ({len(diffs)}): " + "; ".join(diffs[:8]))
                    for artifact in ("md", "html"):
                        a = normalize_file(artifact, py_out[artifact])
                        b = normalize_file(artifact, rs_out[artifact])
                        if a != b:
                            ok = False
                            print(f"[{name}] {artifact.upper()} DIFF:")
                            for line in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "py", "rs", lineterm=""))[:20]:
                                print("   ", line[:240])
                    if ok:
                        print(f"[{name}] summary+json+md+html identical")
                all_ok &= ok
        for name, args in checks:
            if not inputs_exist(args):
                continue
            pyj, rsj = tmp / f"{name}_py.json", tmp / f"{name}_rs.json"
            rp = subprocess.run(py_cmd("check", args, ["--json", str(pyj)]), cwd=ROOT, env=python_env(), capture_output=True, text=True, encoding="utf-8") if python_available else None
            rr = subprocess.run(rs_cmd(rust, "check", args, ["--json", str(rsj)]), cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
            ok = True
            if python_available:
                if rp.returncode != rr.returncode:
                    ok = False; print(f"[{name}] EXIT CODE {rp.returncode} != {rr.returncode}")
                if rp.stdout != rr.stdout:
                    ok = False
                    print(f"[{name}] OUTPUT DIFF:")
                    for line in list(difflib.unified_diff(rp.stdout.splitlines(), rr.stdout.splitlines(), "py", "rs", lineterm=""))[:20]:
                        print("   ", line[:240])
                diffs = diff_json(json.loads(pyj.read_text(encoding="utf-8")), json.loads(rsj.read_text(encoding="utf-8")))
                if diffs:
                    ok = False; print(f"[{name}] JSON DIFF ({len(diffs)}): " + "; ".join(diffs[:8]))
                if ok:
                    print(f"[{name}] exit={rp.returncode} output+json identical")
            all_ok &= ok
    return all_ok


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common_args(ap)
    ap.add_argument("--fixtures-only", action="store_true", help="only cases built from tests/fixtures (CI-safe)")
    ap.add_argument("--events-xml", default=os.environ.get("RLT_EVENTS_XML", ""), help="optional real Windows events XML for the local 1923 events case")
    ap.add_argument("--update-golden", action="store_true", help="regenerate scripts/eval/golden from the Python reference")
    ap.add_argument("--check-golden", action="store_true", help="check the Rust binary against scripts/eval/golden (no Python needed)")
    args = ap.parse_args()
    rust = rust_binary(args.rust)
    bench = None if args.fixtures_only else Path(args.bench_dir)
    events = Path(args.events_xml).resolve() if args.events_xml else None
    cases = build_cases(bench, events)
    if args.update_golden:
        return update_golden(cases)
    if args.check_golden:
        return 0 if check_golden(rust, cases) else 1
    if not Path(rust).exists():
        print(f"Rust binary not found: {rust} (build with: cargo build --release --locked --manifest-path rust/Cargo.toml)")
        return 2
    ok = parity(True, rust, cases)
    print("PARITY_OK" if ok else "PARITY_DIFFS")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
