"""What changed since an earlier scan.

The evidence decides, not a list of finished tasks. An issue only counts as
fixed when its check ran again and no longer finds it. If the check could not
run, the issue is "unverified", never fixed.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass, field, replace
from datetime import datetime

from .checks import REGISTRY
from .models import DomainReport, Finding, Point, ScanReport, Severity
from .scenarios import SCENARIOS, readings

# Worst news first.
STATUSES = ("new", "worse", "first", "unverified", "better", "fixed", "same")
MAX_POINTS = 100

# A check usually reports one issue at a time, in different degrees: no DMARC
# record, then one that only monitors. These can be present next to others.
INDEPENDENT = {
    "Cookies without the Secure flag",
    "Cookies readable by JavaScript",
    "Cookies without SameSite",
    "DMARC has no reporting address",
}
# Issues that cannot be seen while another one is present.
HIDDEN_BY = {"DMARC has no reporting address": "No DMARC record"}


@dataclass(frozen=True)
class Change:
    """One issue on one domain, before and now.

    ``status`` is "new", "worse", "better", "same", "fixed", "first" (there was
    no earlier result) or "unverified" (the check could not run this time).
    """

    domain: str
    check_id: str
    status: str
    was: Finding | None = None
    now: Finding | None = None
    proof: Finding | None = None  # the passed result that shows the repair

    @property
    def seen(self) -> Finding | None:
        """The result of this scan that decides the status."""
        return self.now or self.proof

    @property
    def title(self) -> str:
        found = self.now or self.was
        assert found is not None
        return found.title

    @property
    def severity(self) -> Severity:
        found = self.now or self.was
        assert found is not None
        return found.severity


@dataclass(frozen=True)
class Comparison:
    before: ScanReport
    changes: list[Change] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)  # domains that were not scanned this time
    stopped: list[tuple[str, str]] = field(default_factory=list)  # scenario id and domain
    opened: list[tuple[str, str]] = field(default_factory=list)

    @property
    def since(self) -> datetime:
        return self.before.started_at

    @property
    def counts(self) -> dict[str, int]:
        return {s: sum(1 for c in self.changes if c.status == s) for s in STATUSES}

    def averages(self, report: ScanReport) -> tuple[int, int, int] | None:
        """Average before and now over the domains graded both times, and how many they are.

        The overall averages are not comparable when a domain is new or stopped answering.
        """
        old = {d.domain: d.score for d in self.before.domains if d.score is not None}
        pairs = [(old[d.domain], d.score) for d in report.domains if d.domain in old and d.score is not None]
        if not pairs:
            return None
        return round(sum(a for a, _b in pairs) / len(pairs)), round(sum(b for _a, b in pairs) / len(pairs)), len(pairs)

    def of(self, status: str) -> list[Change]:
        return [c for c in self.changes if c.status == status]


def point(report: ScanReport) -> Point:
    """The numbers of one scan, small enough to keep for a long time."""
    return Point(
        when=report.started_at,
        average=report.average_score,
        graded=sum(1 for d in report.domains if d.graded),
        totals={s.value: report.total(s) for s in Severity if s is not Severity.INFO},
        cases=sum(1 for rows in readings(report).values() if any(r.state == "open" for r in rows)),
    )


def compare(report: ScanReport, before: ScanReport, only: Collection[str] | None = None) -> None:
    """Attach to ``report`` what changed since ``before``, and the history up to it.

    ``only`` is the filter of the scan: checks left out on purpose are not compared.
    A check that could not run keeps its last known result for the next comparison,
    so one bad day does not erase what was known about a site.
    """
    scope = {c.id for c in REGISTRY if not only or c.id in only or c.category.name.lower() in only}
    known = replace(before, domains=[replace(d, findings=[*d.findings, *d.carried]) for d in before.domains])
    old = {d.domain: d for d in known.domains}
    changes: list[Change] = []
    for d in report.domains:
        last = old.get(d.domain) or DomainReport(d.domain)
        changes += _domain(last, d, scope)
        d.carried = [f for f in last.findings if f.check_id not in d.ran]
    changes.sort(key=lambda c: (STATUSES.index(c.status), c.severity.rank))

    was, now = _open_cases(known), _open_cases(report)
    closed = {(r.scenario.id, r.domain) for rows in readings(report).values() for r in rows if r.state == "closed"}
    shut = {(r.scenario.id, r.domain) for rows in readings(known).values() for r in rows if r.state == "closed"}
    report.comparison = Comparison(
        before=replace(before, comparison=None, history=[]),
        changes=changes,
        missing=[name for name in old if name not in {d.domain for d in report.domains}],
        stopped=[case for case in was if case in closed],
        opened=[case for case in now if case in shut],
    )
    report.history = [*before.history, point(before)][-MAX_POINTS:]


def _open_cases(report: ScanReport) -> list[tuple[str, str]]:
    found = readings(report)
    return [(s.id, r.domain) for s in SCENARIOS for r in found[s.id] if r.state == "open"]


def _known(d: DomainReport, issue: Finding) -> bool:
    """True when that scan can tell whether the issue was there."""
    hidden = HIDDEN_BY.get(str(issue.title))
    return issue.check_id in d.ran and not any(f.title == hidden for f in d.issues)


def _domain(before: DomainReport, now: DomainReport, scope: Collection[str]) -> list[Change]:
    out: list[Change] = []
    for check_id in dict.fromkeys(f.check_id for f in (*now.issues, *before.issues)):
        if check_id not in scope:
            continue
        old = [f for f in before.issues if f.check_id == check_id]
        new = [f for f in now.issues if f.check_id == check_id]
        for was, found in _pairs(old, new):
            out.append(_change(before, now, was, found))
    return out


def _pairs(old: list[Finding], new: list[Finding]) -> list[tuple[Finding | None, Finding | None]]:
    """Match each issue with itself, or with the other degree of the same problem."""
    out: list[tuple[Finding | None, Finding | None]] = []
    for f in list(new):
        same = next((o for o in old if o.title == f.title), None)
        if same:
            out.append((same, f))
            old, new = [o for o in old if o is not same], [n for n in new if n is not f]
    left = [f for f in old if str(f.title) not in INDEPENDENT]
    right = [f for f in new if str(f.title) not in INDEPENDENT]
    n = min(len(left), len(right))
    out += list(zip(left[:n], right[:n], strict=True))
    used = {id(f) for f in (*left[:n], *right[:n])}
    out += [(f, None) for f in old if id(f) not in used]
    out += [(None, f) for f in new if id(f) not in used]
    return out


def _change(before: DomainReport, now: DomainReport, was: Finding | None, found: Finding | None) -> Change:
    if was and found:
        step = found.severity.rank - was.severity.rank
        status = "same" if not step else "better" if step > 0 else "worse"
        return Change(now.domain, found.check_id, status, was, found)
    if found:
        return Change(now.domain, found.check_id, "new" if _known(before, found) else "first", None, found)
    assert was is not None
    if not _known(now, was):
        return Change(now.domain, was.check_id, "unverified", was)
    proof = next((f for f in now.passed if f.check_id == was.check_id), None)
    return Change(now.domain, was.check_id, "fixed", was, None, proof)
