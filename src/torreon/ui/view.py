"""View models shared by the report, the local app and the terminal.

Everything here is derived from a finished ``ScanReport`` or ``DomainReport``.
Scores, severities and the JSON, CSV and Markdown outputs are never changed.

A domain without a score is shown without a grade, with the reason.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from typing import Any

from ..checks import REGISTRY
from ..checks.base import CheckSpec
from ..controls import CATALOG, describe
from ..models import DomainReport, Finding, ScanReport, Severity
from ..net import PRIVATE_NOTE
from .explain import AREA_NAMES, short_name, why

SEVERITIES = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
ISSUE_STATES = tuple(s.value for s in SEVERITIES)


@dataclass(frozen=True)
class Cell:
    """One check on one domain, drawn as one block of the wall.

    ``state`` is "pass", a severity, "unknown" (the check could not run),
    "empty" (there was nothing to check) or "pending" (no result yet).
    """

    check_id: str
    state: str
    label: str
    anchor: str | None = None


@dataclass(frozen=True)
class WallRow:
    domain: str
    areas: list[list[Cell]]
    anchor: str | None = None
    grade: str | None = None
    score: int | None = None
    note: str = ""
    busy: bool = False

    @property
    def cells(self) -> list[Cell]:
        return [c for area in self.areas for c in area]


@dataclass(frozen=True)
class Area:
    """A check category, with the checks that are in scope."""

    key: str
    name: str
    short: str
    checks: list[CheckSpec] = field(default_factory=list)


def plural(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def areas(only: Collection[str] | None = None) -> list[Area]:
    """Registered checks grouped by category. ``only`` follows ``scanner.scan``."""
    out: list[Area] = []
    for spec in REGISTRY:
        key = spec.category.name.lower()
        if only and spec.id not in only and key not in only:
            continue
        if not out or out[-1].key != key:
            out.append(Area(key, spec.category.value, AREA_NAMES.get(spec.category.value, spec.category.value)))
        out[-1].checks.append(spec)
    return out


# --- One domain ---------------------------------------------------------------


def private(d: DomainReport) -> bool:
    """The name points inside a private network, so nothing was contacted."""
    return not d.answered and any(PRIVATE_NOTE in e for e in d.errors)


def no_answer(d: DomainReport) -> str:
    """Why a domain has no grade, in one sentence."""
    if private(d):
        return "Its address is private or local. To check your own network, use torreon scan --allow-private."
    return "The web server did not answer, so most checks could not run. A score would only reflect what is missing."


def _cell(spec: CheckSpec, d: DomainReport, prefix: str | None) -> Cell:
    issues = [f for f in d.issues if f.check_id == spec.id]
    if issues:
        worst = issues[0]
        label = f"{worst.severity.value.capitalize()}: {'; '.join(f.title for f in issues)}"
        return Cell(spec.id, worst.severity.value, label, f"{prefix}-{spec.id}" if prefix else None)
    ok = [f for f in d.passed if f.check_id == spec.id]
    if ok:
        return Cell(spec.id, "pass", f"Passed: {ok[0].title}")
    if spec.id == "CKE-001" and any(f.check_id.startswith("HDR") for f in d.findings):
        return Cell(spec.id, "empty", "Nothing to check: the home page sets no cookies")
    return Cell(spec.id, "unknown", "Could not be checked" if d.errors else "No result")


def wall_row(d: DomainReport, scope: list[Area], prefix: str | None = None) -> WallRow:
    note = "" if d.graded else "Private address" if private(d) else "Did not answer" if not d.answered else "No result"
    return WallRow(
        domain=d.domain,
        areas=[[_cell(c, d, prefix) for c in area.checks] for area in scope],
        anchor=prefix,
        grade=d.grade,
        score=d.score,
        note=note,
    )


def pending_row(domain: str, scope: list[Area], note: str = "", busy: bool = False) -> WallRow:
    cells = [[Cell(c.id, "pending", "No result yet") for c in area.checks] for area in scope]
    return WallRow(domain=domain, areas=cells, note=note, busy=busy)


def ledger(d: DomainReport, row: WallRow) -> dict[str, Any]:
    """How the score was reached, with the weights the scorer uses."""
    lines = [
        {"severity": s.value, "count": d.count(s), "each": s.weight, "points": d.count(s) * s.weight}
        for s in SEVERITIES
        if d.count(s)
    ]
    raw = 100 - sum(int(line["points"]) for line in lines)
    notes = []
    if raw < 0:
        notes.append("Scores stop at 0.")
    elif d.score != raw:
        notes.append(f"A critical issue caps the score at {d.score}.")
    missing = sum(1 for c in row.cells if c.state == "unknown")
    if missing:
        notes.append(f"{plural(missing, 'check')} of {len(row.cells)} could not run and took no points away.")
    return {"lines": lines, "notes": notes}


def control_groups(f: Finding) -> list[dict[str, Any]]:
    groups: dict[str, list[Any]] = {}
    for c in describe(f.controls):
        groups.setdefault(c.framework, []).append(c)
    return [{"framework": k, "controls": v} for k, v in groups.items()]


def _dossier(index: int, d: DomainReport, scope: list[Area]) -> dict[str, Any]:
    prefix = f"d{index}"
    row = wall_row(d, scope, prefix)
    descriptions = {c.id: c.description for area in scope for c in area.checks}
    major: list[dict[str, Any]] = []
    minor: list[dict[str, Any]] = []
    seen: set[str] = set()
    for f in d.issues:
        # Several findings can share a check; only the first one owns the anchor.
        record = {
            "f": f,
            "anchor": None if f.check_id in seen else f"{prefix}-{f.check_id}",
            "why": why(f),
            "check": descriptions.get(f.check_id, ""),
            "controls": control_groups(f),
        }
        seen.add(f.check_id)
        (minor if f.severity is Severity.LOW else major).append(record)
    return {
        "anchor": prefix,
        "d": d,
        "row": row,
        "no_answer": no_answer(d) if not d.answered else "",
        "errors": list(dict.fromkeys(d.errors)),
        "ledger": ledger(d, row),
        "major": major,
        "minor": minor,
        "passed": d.passed,
    }


# --- The whole report ---------------------------------------------------------


def headline(report: ScanReport) -> str:
    """The verdict in one sentence, computed only from the findings."""
    total = len(report.domains)
    if not total:
        return "No domains were assessed"
    silent = [d for d in report.domains if not d.answered]
    if len(silent) == total:
        if total == 1:
            return f"{silent[0].domain} {'points to a private address' if private(silent[0]) else 'did not answer'}"
        return (
            f"None of the {total} domains could be checked"
            if any(private(d) for d in silent)
            else f"None of the {total} domains answered"
        )
    for severity, name in ((Severity.CRITICAL, "critical issue"), (Severity.HIGH, "high-severity issue")):
        count = report.total(severity)
        if count:
            hit = [d.domain for d in report.domains if d.count(severity)]
            where = hit[0] if total == 1 else f"{len(hit)}\u00a0of\u00a0{total} domains"
            return f"{plural(count, name)} on {where}"
    if report.total(Severity.MEDIUM):
        return f"No critical or high issues, {plural(report.total(Severity.MEDIUM), 'medium issue')} to review"
    if report.total(Severity.LOW):
        return f"Only low-severity issues, {report.total(Severity.LOW)} in total"
    return f"No issues found on {plural(total, 'domain')}"


def summary(report: ScanReport) -> str:
    """One or two sentences that put the verdict in context."""
    scored = sorted((d.score, d.domain) for d in report.domains if d.score is not None)
    silent = [d for d in report.domains if not d.answered]
    parts = []
    if len(scored) == 1 and len(report.domains) == 1:
        parts.append(f"The domain scores {scored[0][0]} out of 100, grade {report.domains[0].grade}.")
    elif scored:
        low, weakest = scored[0]
        if low == scored[-1][0]:
            parts.append(f"Every graded domain scores {low} out of 100.")
        else:
            parts.append(f"{weakest} has the lowest score, {low} out of 100. The average is {report.average_score}.")
    if silent and len(silent) < len(report.domains):
        who = silent[0].domain if len(silent) == 1 else plural(len(silent), "domain")
        parts.append(f"{who} did not answer and {'has' if len(silent) == 1 else 'have'} no grade.")
    elif silent and all(private(d) for d in silent):
        parts.append("Torreón only contacts public sites. To check your own network, use torreon scan --allow-private.")
    elif silent:
        parts.append("There is nothing to grade. Check the spelling, the connection and whether the site is online.")
    return " ".join(parts)


def plan(dossiers: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every distinct fix, most severe first, then by how many domains it covers."""
    groups: dict[str, dict[str, Any]] = {}
    for v in dossiers:
        for rec in (*v["major"], *v["minor"]):
            f = rec["f"]
            g = groups.setdefault(
                f.title, {"title": f.title, "severity": f.severity, "check_id": f.check_id, "recs": [], "domains": []}
            )
            g["domains"].append({"name": v["d"].domain, "anchor": rec["anchor"] or f"{v['anchor']}-{f.check_id}"})
            g["recs"].append((f.recommendation, v["d"].domain))
            if f.severity.rank < g["severity"].rank:
                g["severity"] = f.severity
    for g in groups.values():
        texts = {text for text, _ in g["recs"]}
        first, domain = g.pop("recs")[0]
        # Some fixes name the domain. Speak for all of them when several share the fix.
        g["fix"] = first if len(texts) == 1 else first.replace(domain, "each domain")
    return sorted(groups.values(), key=lambda g: (g["severity"].rank, -len(g["domains"])))


def register(report: ScanReport, scope: list[Area]) -> list[dict[str, Any]]:
    """Issues and passed checks per framework control."""
    in_scope = {c.id for area in scope for c in area.checks}
    frameworks: dict[str, list[dict[str, Any]]] = {}
    for key, control in CATALOG.items():
        hits = [(d.domain, f) for d in report.domains for f in d.issues if key in f.controls and f.check_id in in_scope]
        held = [f for d in report.domains for f in d.passed if key in f.controls and f.check_id in in_scope]
        if not hits and not held:
            continue
        frameworks.setdefault(control.framework, []).append(
            {
                "control": control,
                "issues": len(hits),
                "domains": len({domain for domain, _ in hits}),
                "passed": len(held),
                "worst": min((f.severity for _, f in hits), key=lambda s: s.rank).value if hits else None,
                "checks": sorted({f.check_id for _, f in hits}),
            }
        )
    return [{"name": name, "rows": rows} for name, rows in frameworks.items()]


def report_view(report: ScanReport, only: Collection[str] | None = None) -> dict[str, Any]:
    """Everything the report templates need."""
    scope = areas(only)
    # Weakest first, so the top of the wall is where the work is.
    ordered = sorted(report.domains, key=lambda d: 101 if d.score is None else d.score)
    dossiers = [_dossier(i, d, scope) for i, d in enumerate(ordered, 1)]
    rows = [v["row"] for v in dossiers]
    cells = [c for row in rows for c in row.cells]
    fixes = plan(dossiers)
    return {
        "r": report,
        "scope": scope,
        "check_count": sum(len(a.checks) for a in scope),
        "registry_count": len(REGISTRY),
        "headline": headline(report),
        "summary": summary(report),
        "dossiers": dossiers,
        "rows": rows,
        "tally": {
            "issues": [(s.value, report.total(s)) for s in SEVERITIES],
            "passed": sum(c.state == "pass" for c in cells),
            "unknown": sum(c.state == "unknown" for c in cells),
            "empty": sum(c.state == "empty" for c in cells),
        },
        "affected": {
            c.id: sum(1 for x in cells if x.check_id == c.id and x.state in ISSUE_STATES) for area in scope for c in area.checks
        },
        "plan_major": [g for g in fixes if g["severity"] is not Severity.LOW],
        "plan_minor": [g for g in fixes if g["severity"] is Severity.LOW],
        "gaps": fixes[:3],
        "frameworks": register(report, scope),
        "severities": SEVERITIES,
    }


def catalog() -> list[dict[str, Any]]:
    """Every built-in check with the reason behind it."""
    from .explain import WHY

    return [{"area": a, "checks": [{"spec": c, "why": WHY.get(c.id, "")} for c in a.checks]} for a in areas()]


__all__ = [
    "Area",
    "Cell",
    "WallRow",
    "areas",
    "catalog",
    "headline",
    "pending_row",
    "plural",
    "report_view",
    "short_name",
    "summary",
    "wall_row",
]
