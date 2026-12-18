#!/usr/bin/env python3
"""Regression check against the full REFramework logs used for the README numbers.

Those logs are third-party issue attachments and are not committed to this
repository. Pass whichever local copies you have; the script checks the exact
facts quoted in the README and prints SKIP for logs that were not supplied.

Example:
  python scripts/verify_evidence_logs.py \
    --reporter work/issue1884/re2_framework_log.txt \
    --before work/evidence1884/before_invoke_av_log.txt \
    --after work/evidence1884/after_invoke_av_log.txt \
    --cjk outputs/recent-issues-2026-12-18/evidence/1884/cjk_test_log.txt \
    --smoke1902 outputs/recent-issues-2026-12-18/evidence/1902/re4_smoke_1902_log.txt
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from re_log_triage.parser import analyze_file  # noqa: E402


def check_scalar(failures, label, actual, expected):
    if actual != expected:
        failures.append(f"{label}: expected {expected!r}, got {actual!r}")


def verify_reporter(path, failures):
    r = analyze_file(path, sanitize=True)
    m = r.meta
    check_scalar(failures, "reporter total_lines", m.total_lines, 61217)
    check_scalar(failures, "reporter non_empty_lines", m.non_empty_lines, 46765)
    check_scalar(failures, "reporter call_stack_total", r.call_stack_total, 282)
    check_scalar(failures, "reporter kind_counts", r.kind_counts, {"invoke": 281, "global_crash": 1})
    check_scalar(failures, "reporter invoke_errors", r.invoke_errors, 281)
    check_scalar(failures, "reporter vmcontext_caught", r.vmcontext_caught, 0)
    check_scalar(failures, "reporter managed_exceptions", r.managed_exceptions, 1280)
    check_scalar(failures, "reporter suppressed_total", r.suppressed_total, 0)
    check_scalar(failures, "reporter avg_invoke_block_lines", r.avg_invoke_block_lines, 153.9)
    check_scalar(failures, "reporter median_invoke_block_lines", r.median_invoke_block_lines, 150.0)
    top4 = [(g.count, g.rip, g.method) for g in r.fault_groups[:4]]
    expected_top4 = [
        (151, "7ff655d022b7", "app.Character.get_IsDrawedWeapon"),
        (75, "7ff655cf3cc7", "app.Character.get_IsGround"),
        (28, "7ff653b7c7f9", "System.Collections.Generic.Dictionary`2.Enumerator<System.Int32,app.ItemCommonParam>..ctor"),
        (27, "7ff655977057", "app.GuardBit.tryUse"),
    ]
    check_scalar(failures, "reporter top4 groups", top4, expected_top4)
    check_scalar(
        failures,
        "reporter managed_exception_types",
        r.managed_exception_types,
        {
            "System.Collections.Generic.KeyNotFoundException": 787,
            "System.InvalidOperationException": 493,
        },
    )
    ge = r.global_exceptions[0] if r.global_exceptions else None
    check_scalar(failures, "reporter global code", ge.code if ge else None, "c0000005")
    check_scalar(failures, "reporter global rip", ge.rip if ge else None, "7ff64cd35f45")


def verify_before(path, failures):
    r = analyze_file(path, sanitize=True)
    check_scalar(failures, "before total_lines", r.meta.total_lines, 5876)
    check_scalar(failures, "before call_stack_total", r.call_stack_total, 21)
    check_scalar(failures, "before kind_counts", r.kind_counts, {"invoke": 21})
    check_scalar(failures, "before invoke_errors", r.invoke_errors, 21)
    check_scalar(failures, "before vmcontext_caught", r.vmcontext_caught, 21)
    check_scalar(failures, "before suppressed_total", r.suppressed_total, 0)


def verify_after(path, failures):
    r = analyze_file(path, sanitize=True)
    check_scalar(failures, "after total_lines", r.meta.total_lines, 2452)
    check_scalar(failures, "after call_stack_total", r.call_stack_total, 1)
    check_scalar(failures, "after kind_counts", r.kind_counts, {"invoke": 1})
    check_scalar(failures, "after invoke_errors", r.invoke_errors, 21)
    check_scalar(failures, "after vmcontext_caught", r.vmcontext_caught, 21)
    check_scalar(failures, "after suppressed_total", r.suppressed_total, 20)


def verify_cjk(path, failures):
    r = analyze_file(path, sanitize=True)
    check_scalar(failures, "cjk total_lines", r.meta.total_lines, 2105)
    check_scalar(failures, "cjk call_stack_total", r.call_stack_total, 0)
    check_scalar(failures, "cjk invoke_errors", r.invoke_errors, 0)
    check_scalar(failures, "cjk suppressed_total", r.suppressed_total, 0)


def verify_smoke1902(path, failures):
    r = analyze_file(path, sanitize=True)
    check_scalar(failures, "smoke1902 total_lines", r.meta.total_lines, 5966)
    check_scalar(failures, "smoke1902 call_stack_total", r.call_stack_total, 21)
    check_scalar(failures, "smoke1902 kind_counts", r.kind_counts, {"invoke": 21})
    check_scalar(failures, "smoke1902 invoke_errors", r.invoke_errors, 21)
    check_scalar(failures, "smoke1902 vmcontext_caught", r.vmcontext_caught, 21)
    check_scalar(failures, "smoke1902 suppressed_total", r.suppressed_total, 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reporter", help="full re2_framework_log.txt from issue 1884")
    parser.add_argument("--before", help="RE4 invoke AV log before fix")
    parser.add_argument("--after", help="RE4 invoke AV log after fix")
    parser.add_argument("--cjk", help="RE4 CJK glyph test log")
    parser.add_argument("--smoke1902", help="RE4 smoke log for issue 1902")
    args = parser.parse_args()

    checks = [
        ("reporter", args.reporter, verify_reporter),
        ("before", args.before, verify_before),
        ("after", args.after, verify_after),
        ("cjk", args.cjk, verify_cjk),
        ("smoke1902", args.smoke1902, verify_smoke1902),
    ]
    if not any(path for _, path, _ in checks):
        parser.error("pass at least one log path")

    failures = []
    any_checked = False
    for name, path, fn in checks:
        if not path:
            print(f"SKIP {name}: no path supplied")
            continue
        if not os.path.isfile(path):
            failures.append(f"{name}: file not found: {path}")
            print(f"FAIL {name}: file not found: {path}")
            continue
        any_checked = True
        before = len(failures)
        fn(path, failures)
        if len(failures) == before:
            print(f"OK {name}: {path}")
        else:
            print(f"FAIL {name}: {path}")

    if failures:
        print("\nFailures:")
        for line in failures:
            print("  " + line)
        return 1
    if not any_checked:
        print("Nothing checked.")
        return 1
    print("\nAll supplied evidence logs matched the README numbers.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
