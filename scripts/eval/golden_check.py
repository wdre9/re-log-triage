#!/usr/bin/env python3
"""Golden regression check for the Rust binary (no Python reference needed).

Fixtures live in fixtures/; expected outputs (summary, JSON, Markdown, HTML for
analyze/compare and exit code/stdout/JSON for check) live in scripts/eval/golden.json.
Only the release version string and the generated-at timestamp are normalized.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import FIXTURES, ROOT, diff_json, norm_generated, normalize_json, rust_binary  # noqa: E402

GOLDEN = Path(__file__).resolve().parent / "golden.json"

FIX = lambda n: str(FIXTURES / n)  # noqa: E731
ARGS = {
    "env_fixture": [FIX("env_and_signals.log"), "--dump", FIX("sample_crash.dmp"), "--metrics", FIX("sample_metrics.json")],
    "rftest_before": [FIX("rftest_before.log")],
    "rftest_after": [FIX("rftest_after.log")],
    "rftest_run": [FIX("rftest_run.log")],
    "global_no_tdb": [FIX("global_no_tdb.log")],
    "suppressed": [FIX("suppressed.log")],
    "suppressed_caller": [FIX("suppressed_caller.log")],
    "rftest_helper_missing": [FIX("rftest_helper_missing.log")],
    "font_skipped": [FIX("font_skipped.log")],
    "job_restores": [FIX("job_restores.log")],
    "scan_interleaved": [FIX("scan_interleaved.log")],
    "cjk_no_dumps": [FIX("cjk_no_dumps.log")],
    "sample": [FIX("sample.log")],
    "dump_only_fixture": ["--dump", FIX("sample_crash.dmp")],
    "env_events_fixture": [FIX("env_and_signals.log"), "--dump", FIX("sample_crash.dmp"), "--events-xml", FIX("windows_events_1923.xml")],
    "cmp_before_after": [FIX("rftest_before.log"), FIX("rftest_after.log")],
    "cmp_reverse": [FIX("rftest_after.log"), FIX("rftest_before.log")],
    "chk_before_fail": [FIX("rftest_before.log")],
    "chk_env_pass": [FIX("env_and_signals.log")],
    "chk_env_dump_plugin": [FIX("env_and_signals.log"), "--dump", FIX("sample_crash.dmp"), "--checks", "plugin-fault"],
    "chk_compare_pass": [FIX("rftest_after.log"), "--before", FIX("rftest_before.log")],
    "chk_compare_fail": [FIX("rftest_before.log"), "--before", FIX("rftest_after.log")],
    "chk_compare_new_faults": [FIX("env_and_signals.log"), "--before", FIX("rftest_after.log"), "--checks", "new-fault-groups,dump-mismatch"],
    "chk_test_infra": [FIX("rftest_helper_missing.log"), "--checks", "test-infra,run-incomplete"],
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rust", default=os.environ.get("RLT_RUST_BIN", ""), help="path to the re-log-triage binary")
    args = ap.parse_args()
    rust = rust_binary(args.rust)
    if not Path(rust).exists():
        print(f"Rust binary not found: {rust} (build with: cargo build --release --locked --manifest-path rust/Cargo.toml)")
        return 2
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    tmp = Path(tempfile.mkdtemp(prefix="rlt_golden_"))
    all_ok = True
    for kind in ("analyze", "compare"):
        for name, expected in golden.get(kind, {}).items():
            if name not in ARGS:
                print(f"[golden:{name}] no fixture arguments defined")
                all_ok = False
                continue
            out = {k: tmp / f"{name}.{k}" for k in ("summary", "json", "md", "html")}
            r = subprocess.run(
                [rust, kind] + ARGS[name] + ["--summary", "--json", str(out["json"]), "--md", str(out["md"]), "--html", str(out["html"])],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
            )
            if r.returncode != 0:
                print(f"[golden:{name}] rust failed rc={r.returncode} {r.stderr[-300:]}")
                all_ok = False
                continue
            ok = True
            if norm_generated(r.stdout) != expected["summary"]:
                ok = False; print(f"[golden:{name}] summary diff")
            if diff_json(expected["json"], normalize_json(json.loads(out["json"].read_text(encoding="utf-8")))):
                ok = False; print(f"[golden:{name}] json diff")
            if norm_generated(out["md"].read_text(encoding="utf-8")) != expected["md"]:
                ok = False; print(f"[golden:{name}] markdown diff")
            if norm_generated(out["html"].read_text(encoding="utf-8")) != expected["html"]:
                ok = False; print(f"[golden:{name}] html diff")
            print(f"[golden:{name}] {'OK' if ok else 'DIFF'}")
            all_ok &= ok
    for name, expected in golden.get("check", {}).items():
        if name not in ARGS:
            print(f"[golden:{name}] no fixture arguments defined")
            all_ok = False
            continue
        jpath = tmp / f"{name}.check.json"
        r = subprocess.run([rust, "check"] + ARGS[name] + ["--json", str(jpath)], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
        ok = True
        if str(r.returncode) != expected["code"]:
            ok = False; print(f"[golden:{name}] exit code diff ({r.returncode} != {expected['code']})")
        if r.stdout != expected["stdout"]:
            ok = False; print(f"[golden:{name}] stdout diff")
        if diff_json(expected["json"], normalize_json(json.loads(jpath.read_text(encoding="utf-8")))):
            ok = False; print(f"[golden:{name}] json diff")
        print(f"[golden:{name}] {'OK' if ok else 'DIFF'}")
        all_ok &= ok
    print("GOLDEN_OK" if all_ok else "GOLDEN_DIFFS")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
