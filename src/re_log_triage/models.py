"""Data models for re-log-triage."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional


@dataclass
class LogMeta:
    source_path: str
    source_name: str
    sha256: str
    size_bytes: int
    total_lines: int
    non_empty_lines: int
    reframework_lines: int
    first_timestamp: Optional[str] = None
    last_timestamp: Optional[str] = None
    duration_seconds: Optional[float] = None
    level_counts: dict[str, int] = field(default_factory=dict)
    first_info_timestamp: Optional[str] = None
    last_info_timestamp: Optional[str] = None
    info_line_count: int = 0


@dataclass
class FaultGroup:
    kind: str
    rip: str
    method: str
    count: int
    first_seen: Optional[str]
    last_seen: Optional[str]
    sample_frames: list[str] = field(default_factory=list)
    registers: dict[str, str] = field(default_factory=dict)
    avg_block_lines: float = 0.0
    min_block_lines: int = 0
    max_block_lines: int = 0


@dataclass
class SuppressedRepeat:
    rip: str
    count: int
    first_seen: Optional[str]
    last_seen: Optional[str]


@dataclass
class ScriptRun:
    path: str
    first_seen: Optional[str]
    last_seen: Optional[str]
    loads: int


@dataclass
class GlobalException:
    timestamp: Optional[str]
    code: str
    rip: str
    method: str


@dataclass
class TestCase:
    """Final state of one ``[rftest]`` test case (last write wins)."""

    suite: str
    name: str
    status: str  # PASS, FAIL, SKIP or PENDING (a FAIL logged as "pending: ...")
    detail: str = ""


@dataclass
class TestSuiteResult:
    """Aggregated ``[rftest]`` results for one suite."""

    suite: str
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    pending: int = 0
    pending_resolved: int = 0
    done_pass: Optional[int] = None
    done_fail: Optional[int] = None
    done_skip: Optional[int] = None
    done_snapshots: int = 0
    counts_match_done: Optional[bool] = None
    tests: list[TestCase] = field(default_factory=list)

    def by_status(self, status: str) -> list[TestCase]:
        return [t for t in self.tests if t.status == status]


def test_totals(suites: list[TestSuiteResult]) -> dict[str, int]:
    """Sum the final test counts over all suites."""
    return {
        "passed": sum(s.passed for s in suites),
        "failed": sum(s.failed for s in suites),
        "skipped": sum(s.skipped for s in suites),
        "pending": sum(s.pending for s in suites),
        "pending_resolved": sum(s.pending_resolved for s in suites),
    }


@dataclass
class AnalysisResult:
    meta: LogMeta
    call_stack_total: int = 0
    kind_counts: dict[str, int] = field(default_factory=dict)
    fault_groups: list[FaultGroup] = field(default_factory=list)
    invoke_errors: int = 0
    invoke_error_methods: dict[str, int] = field(default_factory=dict)
    managed_exceptions: int = 0
    managed_exception_types: dict[str, int] = field(default_factory=dict)
    suppressed_total: int = 0
    suppressed_repeats: list[SuppressedRepeat] = field(default_factory=list)
    vmcontext_caught: int = 0
    global_exceptions: list[GlobalException] = field(default_factory=list)
    scripts: list[ScriptRun] = field(default_factory=list)
    test_suites: list[TestSuiteResult] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    avg_invoke_block_lines: Optional[float] = None
    median_invoke_block_lines: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class MetricRow:
    key: str
    label: str
    before: Optional[float]
    after: Optional[float]
    delta: Optional[float]
    delta_pct: Optional[float]
    unit: str = ""


@dataclass
class GroupDelta:
    kind: str
    rip: str
    method: str
    before: int
    after: int
    delta: int


@dataclass
class TestCaseDelta:
    """Status change of one test case between the two logs."""

    suite: str
    name: str
    before: Optional[str]
    after: Optional[str]
    change: str  # see TEST_CHANGE_LABELS in compare.py
    before_detail: str = ""
    after_detail: str = ""


@dataclass
class ComparisonResult:
    before: AnalysisResult
    after: AnalysisResult
    metrics: list[MetricRow] = field(default_factory=list)
    groups: list[GroupDelta] = field(default_factory=list)
    new_groups: list[GroupDelta] = field(default_factory=list)
    removed_groups: list[GroupDelta] = field(default_factory=list)
    test_changes: list[TestCaseDelta] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
            "metrics": [asdict(m) for m in self.metrics],
            "groups": [asdict(g) for g in self.groups],
            "new_groups": [asdict(g) for g in self.new_groups],
            "removed_groups": [asdict(g) for g in self.removed_groups],
            "test_changes": [asdict(c) for c in self.test_changes],
        }
