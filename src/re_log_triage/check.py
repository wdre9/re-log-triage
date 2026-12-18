"""Pass/fail gate for CI use: turn an analysis (or before/after comparison) into exit codes."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .models import AnalysisResult, ComparisonResult, test_totals

SINGLE_CHECKS = [
    "test-failed",
    "test-pending",
    "suite-mismatch",
    "dump-mismatch",
    "plugin-fault",
    "any-dump",
]
COMPARE_CHECKS = [
    "regression",
    "new-fault-groups",
    "test-failed",
    "test-pending",
    "suite-mismatch",
    "dump-mismatch",
    "plugin-fault",
    "any-dump",
]
DEFAULT_SINGLE = ["test-failed", "test-pending", "suite-mismatch", "dump-mismatch"]
DEFAULT_COMPARE = ["regression", "dump-mismatch"]


@dataclass
class CheckCondition:
    name: str
    passed: bool
    detail: str


@dataclass
class CheckResult:
    label: str
    mode: str  # "single" or "compare"
    conditions: list[CheckCondition] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(c.passed for c in self.conditions)

    @property
    def failed_count(self) -> int:
        return sum(1 for c in self.conditions if not c.passed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "mode": self.mode,
            "passed": self.passed,
            "failed_count": self.failed_count,
            "conditions": [asdict(c) for c in self.conditions],
        }


def _examples(items: list[str], limit: int = 3) -> str:
    shown = "; ".join(items[:limit])
    if len(items) > limit:
        shown += f"; (+{len(items) - limit} more)"
    return shown


def _failing_cases(result: AnalysisResult, status: str) -> list[str]:
    out: list[str] = []
    for suite in result.test_suites:
        for case in suite.tests:
            if case.status != status:
                continue
            detail = f" -- {case.detail}" if case.detail else ""
            out.append(f"{suite.suite}: {case.name}{detail}")
    return out


def _single_condition(name: str, result: AnalysisResult) -> CheckCondition:
    if name == "test-failed":
        cases = _failing_cases(result, "FAIL")
        if cases:
            return CheckCondition(name, False, f"{len(cases)} failed test(s): {_examples(cases)}")
        return CheckCondition(name, True, "0 failed tests")
    if name == "test-pending":
        cases = _failing_cases(result, "PENDING")
        if cases:
            return CheckCondition(name, False, f"{len(cases)} unresolved pending test(s): {_examples(cases)}")
        return CheckCondition(name, True, "0 unresolved pending tests")
    if name == "suite-mismatch":
        if not result.test_suites:
            return CheckCondition(name, True, "no test suites")
        mismatched = [s.suite for s in result.test_suites if s.counts_match_done is False]
        if mismatched:
            return CheckCondition(name, False, "suite DONE counts disagree with parsed results: " + ", ".join(mismatched))
        return CheckCondition(name, True, f"{len(result.test_suites)} suite(s) match their last DONE snapshot")
    if name == "dump-mismatch":
        dump = result.crash_dump
        if dump is None:
            return CheckCondition(name, True, "no crash dump attached")
        if dump.log_match == "mismatch":
            return CheckCondition(name, False, f"crash dump does not match the log: {dump.log_note}")
        return CheckCondition(name, True, f"crash dump cross-check: {dump.log_match}")
    if name == "plugin-fault":
        dump = result.crash_dump
        if dump is not None and dump.faulting_category == "plugin" and dump.faulting_module:
            return CheckCondition(
                name,
                False,
                f"crash inside REFramework plugin {dump.faulting_module} (+{dump.faulting_module_offset})",
            )
        return CheckCondition(name, True, "no crash dump fault inside an REFramework plugin")
    if name == "any-dump":
        if result.call_stack_total:
            return CheckCondition(name, False, f"{result.call_stack_total} Call stack dump(s) in the log")
        return CheckCondition(name, True, "no Call stack dumps in the log")
    raise ValueError(f"unknown check: {name}")


def evaluate_single(result: AnalysisResult, checks: list[str]) -> CheckResult:
    conditions = [_single_condition(name, result) for name in checks]
    return CheckResult(label=result.meta.source_name, mode="single", conditions=conditions)


def _compare_condition(name: str, cmp: ComparisonResult) -> CheckCondition:
    if name == "regression":
        bad = [c for c in cmp.test_changes if c.change in ("regressed", "new_failure")]
        if bad:
            items = [
                f"{c.suite}: {c.name} [{c.before or 'absent'} -> {c.after or 'absent'}]"
                for c in bad
            ]
            return CheckCondition(name, False, f"{len(bad)} regressed/new failing test(s): {_examples(items)}")
        fixed = sum(1 for c in cmp.test_changes if c.change in ("fixed", "resolved"))
        return CheckCondition(name, True, f"0 regressed or new failing tests (fixed/resolved: {fixed})")
    if name == "new-fault-groups":
        if cmp.new_groups:
            items = [
                f"{g.kind} {g.rip} {g.method} x{g.after}".strip()
                for g in cmp.new_groups
            ]
            return CheckCondition(name, False, f"{len(cmp.new_groups)} new fault group(s): {_examples(items)}")
        return CheckCondition(name, True, "no new fault groups")
    return _single_condition(name, cmp.after)


def evaluate_compare(cmp: ComparisonResult, checks: list[str]) -> CheckResult:
    conditions = [_compare_condition(name, cmp) for name in checks]
    label = f"{cmp.before.meta.source_name} -> {cmp.after.meta.source_name}"
    return CheckResult(label=label, mode="compare", conditions=conditions)


def parse_checks(text: str, mode: str) -> list[str]:
    allowed = SINGLE_CHECKS if mode == "single" else COMPARE_CHECKS
    names = [part.strip() for part in text.split(",") if part.strip()]
    if not names:
        raise ValueError("no check names given")
    unknown = [name for name in names if name not in allowed]
    if unknown:
        raise ValueError(
            f"unknown check(s) for {mode} mode: {', '.join(unknown)}; allowed: {', '.join(allowed)}"
        )
    return names


def render_check_text(result: CheckResult) -> str:
    lines = [f"Check: {result.label} ({result.mode})"]
    for condition in result.conditions:
        status = "PASS" if condition.passed else "FAIL"
        lines.append(f"  {status} {condition.name}: {condition.detail}")
    total = len(result.conditions)
    if result.passed:
        lines.append(f"RESULT: PASS ({total} condition(s) passed)")
    else:
        lines.append(f"RESULT: FAIL ({result.failed_count} of {total} condition(s) failed)")
    return "\n".join(lines).replace("`", "'") + "\n"
