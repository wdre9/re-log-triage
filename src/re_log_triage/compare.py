"""Before/after comparison of two log analyses."""

from __future__ import annotations

from collections import OrderedDict

from .models import AnalysisResult, ComparisonResult, GroupDelta, MetricRow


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

    return ComparisonResult(
        before=before,
        after=after,
        metrics=metrics,
        groups=groups,
        new_groups=new_groups,
        removed_groups=removed_groups,
    )
