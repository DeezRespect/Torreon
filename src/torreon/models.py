"""Core data model shared by checks, scoring and reporters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .accepted import Acceptance
    from .compare import Comparison


class Severity(str, Enum):
    """Finding severity, ordered from most to least urgent."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @property
    def weight(self) -> int:
        """Points subtracted from a 100-point domain score."""
        return _WEIGHT[self]


_RANK = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
_WEIGHT = {Severity.CRITICAL: 40, Severity.HIGH: 15, Severity.MEDIUM: 5, Severity.LOW: 2, Severity.INFO: 0}


class Category(str, Enum):
    TRANSPORT = "Transport security"
    HEADERS = "HTTP security headers"
    COOKIES = "Cookies"
    EMAIL = "Email authentication"
    DISCLOSURE = "Information disclosure"
    GOVERNANCE = "Security governance"


@dataclass(frozen=True)
class Finding:
    """A single observation produced by a check.

    ``passed`` findings document controls that are in place; they carry
    ``Severity.INFO`` and are shown in reports as evidence of good practice.
    """

    check_id: str
    title: str
    category: Category
    severity: Severity
    passed: bool
    evidence: str
    recommendation: str = ""
    controls: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["severity"] = self.severity.value
        data["controls"] = list(self.controls)
        return data


@dataclass
class DomainReport:
    domain: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    score: int | None = None
    grade: str | None = None
    duration_ms: int = 0
    answered: bool = True
    carried: list[Finding] = field(default_factory=list)  # last known results of checks that could not run

    @property
    def graded(self) -> bool:
        """False when the site did not answer or no check returned a result."""
        return self.score is not None

    @property
    def issues(self) -> list[Finding]:
        return sorted((f for f in self.findings if not f.passed), key=lambda f: f.severity.rank)

    @property
    def ran(self) -> set[str]:
        """IDs of the checks that got an answer."""
        seen = {f.check_id for f in self.findings}
        # Cookies are only reported when the site sets some, so their absence is an answer.
        return seen | {"CKE-001"} if "HDR-001" in seen else seen

    @property
    def passed(self) -> list[Finding]:
        return [f for f in self.findings if f.passed]

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.issues if f.severity is severity)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "answered": self.answered,
            "score": self.score,
            "grade": self.grade,
            "duration_ms": self.duration_ms,
            "summary": {s.value: self.count(s) for s in Severity if s is not Severity.INFO},
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
            "last_known": [f.to_dict() for f in self.carried],
        }


@dataclass(frozen=True)
class Point:
    """One earlier scan, reduced to the numbers that show how things evolve."""

    when: datetime
    average: int | None
    graded: int  # domains behind the average
    totals: dict[str, int]
    cases: int  # scenarios open on at least one domain

    def to_dict(self) -> dict[str, Any]:
        return {
            "started_at": self.when.isoformat(),
            "average_score": self.average,
            "graded_domains": self.graded,
            "totals": self.totals,
            "open_cases": self.cases,
        }


@dataclass
class ScanReport:
    domains: list[DomainReport]
    tool_version: str
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    organization: str | None = None
    accepted: list[Acceptance] = field(default_factory=list)
    comparison: Comparison | None = None
    history: list[Point] = field(default_factory=list)  # earlier scans, oldest first

    @property
    def average_score(self) -> int | None:
        """Mean of the graded domains, or None when there are none."""
        scores = [d.score for d in self.domains if d.score is not None]
        return round(sum(scores) / len(scores)) if scores else None

    def total(self, severity: Severity) -> int:
        return sum(d.count(severity) for d in self.domains)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "torreon",
            "version": self.tool_version,
            "started_at": self.started_at.isoformat(),
            "organization": self.organization,
            "average_score": self.average_score,
            "totals": {s.value: self.total(s) for s in Severity if s is not Severity.INFO},
            "domains": [d.to_dict() for d in self.domains],
            "accepted_risks": [a.to_dict() for a in self.accepted],
            "history": [p.to_dict() for p in self.history],
        }
