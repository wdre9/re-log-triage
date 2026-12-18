"""Before/after comparison of two log analyses."""

from __future__ import annotations

from collections import Counter, OrderedDict

from .sidecar import numeric_value
from .models import (
    AnalysisResult,
    ComparisonResult,
    GroupDelta,
    MetricRow,
    TestCaseDelta,
    test_totals,
)

# Display order and labels for per-test changes between two logs.
TEST_CHANGE_LABELS = {
    "fixed": "Fixed (FAIL -> PASS)",
    "resolved": "Pending resolved (PENDING -> PASS)",
    "skipped": "Now skipped (FAIL/PENDING -> SKIP)",
    "new_failure": "New failing tests",
    "regressed": "Regressed (PASS -> FAIL/PENDING)",
    "still_failing": "Still failing",
    "added": "Added tests",
    "removed": "Removed tests",
    "changed": "Other status changes",
}
TEST_CHANGE_ORDER = [
    "fixed",
    "resolved",
    "skipped",
    "new_failure",
    "regressed",
    "still_failing",
    "added",
    "removed",
    "changed",
]


def _classify_change(before: str | None, after: str | None) -> str | None:
    if before == after:
        return None
    if before is None:
        return "new_failure" if after in ("FAIL", "PENDING") else "added"
    if after is None:
        return "removed"
    if after == "PASS":
        if before == "FAIL":
            return "fixed"
        if before == "PENDING":
            return "resolved"
        return "changed"
    if after == "FAIL":
        if before in ("FAIL", "PENDING"):
            return "still_failing"
        return "regressed" if before == "PASS" else "new_failure"
    if after == "PENDING":
        if before == "FAIL":
            return "still_failing"
        return "regressed" if before == "PASS" else "new_failure"
    if after == "SKIP":
        return "skipped" if before in ("FAIL", "PENDING") else "changed"
    return "changed"


def _test_case_map(result: AnalysisResult) -> OrderedDict:
    cases: OrderedDict = OrderedDict()
    for suite in result.test_suites:
        for case in suite.tests:
            cases[(case.suite, case.name)] = case
    return cases


def _sidecar_numbers(result: AnalysisResult) -> OrderedDict:
    rows: list[tuple[str, str, float]] = []
    counts: Counter[str] = Counter()
    for metrics in result.sidecar:
        for key, value in metrics.values.items():
            number = numeric_value(value)
            if number is None:
                continue
            rows.append((metrics.source, key, number))
            counts[key] += 1
    numbers: OrderedDict = OrderedDict()
    for source, key, number in rows:
        out_key = f"{source}: {key}" if counts[key] > 1 else key
        numbers[out_key] = number
    return numbers


def _pct(before: float, after: float) -> float | None:
    if before == 0:
        return None
    return round((after - before) / before * 100.0, 1)


def _row(
    key: str,
    label: str,
    before: float | int | None,
    after: float | int | None,
    unit: str = "",
) -> MetricRow:
    b = float(before) if before is not None else None
    a = float(after) if after is not None else None
    delta = round(a - b, 3) if (a is not None and b is not None) else None
    return MetricRow(
        key=key,
        label=label,
        before=b,
        after=a,
        delta=delta,
        delta_pct=_pct(b, a) if (a is not None and b is not None) else None,
        unit=unit,
    )


def compare_analyses(before: AnalysisResult, after: AnalysisResult) -> ComparisonResult:
    metrics = [
        _row("total_lines", "Total lines", before.meta.total_lines, after.meta.total_lines),
        _row(
            "non_empty_lines",
            "Non-empty lines",
            before.meta.non_empty_lines,
            after.meta.non_empty_lines,
        ),
        _row(
            "call_stack_total",
            "Call stack dumps",
            before.call_stack_total,
            after.call_stack_total,
        ),
        _row(
            "invoke_dumps",
            "Invoke dump blocks",
            before.kind_counts.get("invoke", 0),
            after.kind_counts.get("invoke", 0),
        ),
        _row(
            "global_crashes",
            "Global crash blocks",
            before.kind_counts.get("global_crash", 0),
            after.kind_counts.get("global_crash", 0),
        ),
        _row("invoke_errors", "Invoke errors", before.invoke_errors, after.invoke_errors),
        _row(
            "suppressed_total",
            "Suppressed repeat lines",
            before.suppressed_total,
            after.suppressed_total,
        ),
        _row(
            "unique_groups",
            "Unique fault groups",
            len(before.fault_groups),
            len(after.fault_groups),
        ),
        _row(
            "managed_exceptions",
            "Managed exceptions",
            before.managed_exceptions,
            after.managed_exceptions,
        ),
        _row(
            "duration_seconds",
            "Session duration",
            before.meta.duration_seconds,
            after.meta.duration_seconds,
            "s",
        ),
    ]

    bmap = OrderedDict(
        ((g.kind, g.rip, g.method), g.count) for g in before.fault_groups
    )
    amap = OrderedDict(
        ((g.kind, g.rip, g.method), g.count) for g in after.fault_groups
    )
    keys = sorted(
        set(bmap) | set(amap),
        key=lambda k: (-(bmap.get(k, 0) + amap.get(k, 0)), k[1], k[2]),
    )
    groups = [
        GroupDelta(
            kind=k[0],
            rip=k[1],
            method=k[2],
            before=bmap.get(k, 0),
            after=amap.get(k, 0),
            delta=amap.get(k, 0) - bmap.get(k, 0),
        )
        for k in keys
    ]
    new_groups = [g for g in groups if g.before == 0 and g.after > 0]
    removed_groups = [g for g in groups if g.before > 0 and g.after == 0]

    test_changes: list[TestCaseDelta] = []
    if before.test_suites or after.test_suites:
        bt = test_totals(before.test_suites)
        at = test_totals(after.test_suites)
        metrics.extend(
            [
                _row("tests_passed", "Tests passed", bt["passed"], at["passed"]),
                _row("tests_failed", "Tests failed", bt["failed"], at["failed"]),
                _row(
                    "tests_pending",
                    "Tests pending unresolved",
                    bt["pending"],
                    at["pending"],
                ),
                _row("tests_skipped", "Tests skipped", bt["skipped"], at["skipped"]),
            ]
        )
        bmap = _test_case_map(before)
        amap = _test_case_map(after)
        keys = list(bmap.keys()) + [k for k in amap.keys() if k not in bmap]
        for key in keys:
            bcase = bmap.get(key)
            acase = amap.get(key)
            bstatus = bcase.status if bcase else None
            astatus = acase.status if acase else None
            change = _classify_change(bstatus, astatus)
            if change is None:
                continue
            test_changes.append(
                TestCaseDelta(
                    suite=key[0],
                    name=key[1],
                    before=bstatus,
                    after=astatus,
                    change=change,
                    before_detail=bcase.detail if bcase else "",
                    after_detail=acase.detail if acase else "",
                )
            )

    sidecar_deltas: list[MetricRow] = []
    before_numbers = _sidecar_numbers(before)
    after_numbers = _sidecar_numbers(after)
    if before_numbers or after_numbers:
        keys = list(before_numbers.keys()) + [
            k for k in after_numbers.keys() if k not in before_numbers
        ]
        for key in keys:
            sidecar_deltas.append(
                _row(
                    f"sidecar:{key}",
                    key,
                    before_numbers.get(key),
                    after_numbers.get(key),
                )
            )

    return ComparisonResult(
        before=before,
        after=after,
        metrics=metrics,
        groups=groups,
        new_groups=new_groups,
        removed_groups=removed_groups,
        test_changes=test_changes,
        sidecar_deltas=sidecar_deltas,
    )
