"""View models shared by the report, the local app and the terminal.

Everything here is derived from a finished ``ScanReport`` or ``DomainReport``
and comes out in the current language (see ``torreon.i18n``). Scores and
severities are never changed here.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..accepted import acceptance
from ..checks import REGISTRY
from ..checks.base import CheckSpec
from ..compare import Change, point
from ..controls import FRAMEWORK_NOTES, NORMS_READ, NORMS_REVIEWER, catalog, describe, keys_for
from ..i18n import Msg, _, _n
from ..models import DomainReport, Finding, ScanReport, Severity
from ..net import PRIVATE_NOTE
from ..repairs import REPAIRED, repair
from ..scenarios import SCENARIOS, Reading, readings
from ..titles import ISSUES
from .explain import AREA_NAMES, SHORT_NAMES, WHY, why

SEVERITIES = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
ISSUE_STATES = tuple(s.value for s in SEVERITIES)
STATE_NAMES = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "pass": "Passed",
    "fixed": "Repaired",
    "unknown": "Not checked",
    "empty": "Nothing to check",
}


def state_name(state: str) -> str:
    return _(STATE_NAMES[state])


def counted_state(state: str, n: int) -> str:
    """The name next to a number. Some languages change it: 1 alta, 5 altas."""
    return _n(n, STATE_NAMES[state], STATE_NAMES[state]).lower()


@dataclass(frozen=True)
class Cell:
    """One check on one domain, drawn as one block of the wall.

    ``state`` is "pass", a severity, "fixed" (repaired in a simulation),
    "unknown" (the check could not run), "empty" (there was nothing to check)
    or "pending" (no result yet).
    """

    check_id: str
    state: str
    label: str
    anchor: str | None = None
    accepted: bool = False
    issues: tuple[Finding, ...] = ()
    fresh: bool = False  # it appeared or got worse since the scan it is compared with

    @property
    def letter(self) -> str:
        return state_name(self.state)[0] if self.state in ISSUE_STATES else ""


@dataclass(frozen=True)
class WallRow:
    domain: str
    areas: list[list[Cell]]
    anchor: str | None = None
    grade: str | None = None
    score: int | None = None
    note: str = ""
    busy: bool = False
    before: tuple[str, int] | None = None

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
        return _("Its address is private or local. To check your own network, use torreon scan --allow-private.")
    return _("The web server did not answer, so most checks could not run. A score would only reflect what is missing.")


def _cell(
    spec: CheckSpec, d: DomainReport, prefix: str | None, report: ScanReport | None, changes: Collection[Change] = ()
) -> Cell:
    here = [c for c in changes if c.domain == d.domain and c.check_id == spec.id]
    issues = tuple(f for f in d.issues if f.check_id == spec.id)
    if issues:
        state = issues[0].severity.value
        label = f"{state_name(state)}: {'; '.join(_(f.title) for f in issues)}"
        accepted = report is not None and all(acceptance(report, d.domain, f) for f in issues)
        if accepted:
            label += f" ({_('accepted risk')})"
        fresh = any(c.status in ("new", "worse") for c in here)
        if fresh:
            label += f" ({_('new or worse')})"
        return Cell(spec.id, state, label, f"{prefix}-{spec.id}" if prefix else None, accepted, issues, fresh)
    if gone := [_(c.title) for c in here if c.status == "fixed"]:
        return Cell(spec.id, "fixed", f"{_('Fixed')}: {'; '.join(gone)}")
    ok = [f for f in d.passed if f.check_id == spec.id]
    if any(f.title == REPAIRED for f in ok):
        return Cell(spec.id, "fixed", _(REPAIRED))
    if ok:
        return Cell(spec.id, "pass", f"{state_name('pass')}: {_(ok[0].title)}")
    if spec.id == "CKE-001" and any(f.check_id.startswith("HDR") for f in d.findings):
        return Cell(spec.id, "empty", _("Nothing to check: the home page sets no cookies"))
    return Cell(spec.id, "unknown", _("Could not be checked") if d.errors else _("No result"))


def wall_row(
    d: DomainReport,
    scope: list[Area],
    prefix: str | None = None,
    report: ScanReport | None = None,
    before: DomainReport | None = None,
    changes: Collection[Change] = (),
) -> WallRow:
    if d.graded:
        note = ""
    elif private(d):
        note = _("Private address")
    else:
        note = _("No result") if d.answered else _("Did not answer")
    was = None
    if before is not None and before.score is not None and before.grade is not None and before.score != d.score:
        was = (before.grade, before.score)
    return WallRow(
        domain=d.domain,
        areas=[[_cell(c, d, prefix, report, changes) for c in area.checks] for area in scope],
        anchor=prefix,
        grade=d.grade,
        score=d.score,
        note=note,
        before=was,
    )


def pending_row(domain: str, scope: list[Area], note: str = "", busy: bool = False) -> WallRow:
    cells = [[Cell(c.id, "pending", _("No result yet")) for c in area.checks] for area in scope]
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
        notes.append(_("Scores stop at 0."))
    elif d.score != raw:
        notes.append(_("A critical issue caps the score at {score}.", score=d.score))
    missing = sum(1 for c in row.cells if c.state == "unknown")
    if missing:
        notes.append(
            _n(
                missing,
                "{n} check of {total} could not run and took no points away.",
                "{n} checks of {total} could not run and took no points away.",
                total=len(row.cells),
            )
        )
    return {"lines": lines, "notes": notes}


def control_groups(f: Finding, norms: Collection[str] = ()) -> list[dict[str, Any]]:
    groups: dict[str, list[Any]] = {}
    for c in describe(f.check_id, f.controls, norms):
        groups.setdefault(c.framework, []).append(c)
    return [{"framework": k, "controls": v} for k, v in groups.items()]


def _dossier(index: int, d: DomainReport, scope: list[Area], report: ScanReport, norms: Collection[str]) -> dict[str, Any]:
    prefix = f"d{index}"
    old = report.comparison
    before = next((b for b in old.before.domains if b.domain == d.domain), None) if old else None
    row = wall_row(d, scope, prefix, report, before, old.changes if old else ())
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
            "controls": control_groups(f, norms),
            "accepted": acceptance(report, d.domain, f),
        }
        seen.add(f.check_id)
        (minor if f.severity is Severity.LOW else major).append(record)
    return {
        "anchor": prefix,
        "d": d,
        "row": row,
        "no_answer": "" if d.answered else no_answer(d),
        "errors": list(dict.fromkeys(d.errors)),
        "ledger": ledger(d, row),
        "major": major,
        "minor": minor,
        "passed": d.passed,
    }


# --- The whole report ---------------------------------------------------------


def _where(hit: list[str], total: int) -> str:
    """A domain by name when it is the only one, or how many of them."""
    return hit[0] if total == 1 else _("{n}\u00a0of\u00a0{total} domains", n=len(hit), total=total)


def headline(report: ScanReport) -> str:
    """The verdict in one sentence, computed only from the findings."""
    total = len(report.domains)
    if not total:
        return _("No domains were assessed")
    silent = [d for d in report.domains if not d.answered]
    if len(silent) == total:
        first = silent[0]
        if total == 1:
            return _("{domain} points to a private address" if private(first) else "{domain} did not answer", domain=first.domain)
        if any(private(d) for d in silent):
            return _("None of the {total} domains could be checked", total=total)
        return _("None of the {total} domains answered", total=total)
    critical, high, medium, low = (report.total(s) for s in SEVERITIES)
    if critical:
        where = _where([d.domain for d in report.domains if d.count(Severity.CRITICAL)], total)
        return _n(critical, "{n} critical issue on {where}", "{n} critical issues on {where}", where=where)
    if high:
        where = _where([d.domain for d in report.domains if d.count(Severity.HIGH)], total)
        return _n(high, "{n} high-severity issue on {where}", "{n} high-severity issues on {where}", where=where)
    if medium:
        return _n(
            medium,
            "No critical or high issues, {n} medium issue to review",
            "No critical or high issues, {n} medium issues to review",
        )
    if low:
        return _("Only low-severity issues, {n} in total", n=low)
    return _n(total, "No issues found on {n} domain", "No issues found on {n} domains")


def summary(report: ScanReport) -> str:
    """Two or three sentences that put the verdict in context."""
    scored = sorted((d.score, d.domain) for d in report.domains if d.score is not None)
    silent = [d for d in report.domains if not d.answered]
    parts = [since(report), claim(report)]
    if len(scored) == 1 and len(report.domains) == 1:
        parts.append(_("The domain scores {score} out of 100, grade {grade}.", score=scored[0][0], grade=report.domains[0].grade))
    elif scored:
        low, weakest = scored[0]
        if low == scored[-1][0]:
            parts.append(_("Every graded domain scores {score} out of 100.", score=low))
        else:
            parts.append(
                _(
                    "{domain} has the lowest score, {score} out of 100. The average is {average}.",
                    domain=weakest,
                    score=low,
                    average=report.average_score,
                )
            )
    if silent and len(silent) < len(report.domains):
        if len(silent) == 1:
            parts.append(_("{domain} did not answer and has no grade.", domain=silent[0].domain))
        else:
            parts.append(_("{n} domains did not answer and have no grade.", n=len(silent)))
    elif silent and all(private(d) for d in silent):
        parts.append(_("Torreon only contacts public sites. To check your own network, use torreon scan --allow-private."))
    elif silent:
        parts.append(_("There is nothing to grade. Check the spelling, the connection and whether the site is online."))
    return " ".join(p for p in parts if p)


def since(report: ScanReport) -> str:
    """What changed since the scan it is compared with, in one sentence."""
    if not report.comparison:
        return ""
    n = report.comparison.counts
    parts = [
        _n(n["fixed"], "{n} fixed", "{n} fixed"),
        _n(n["better"], "{n} improved", "{n} improved"),
        _n(n["new"], "{n} new", "{n} new"),
        _n(n["worse"], "{n} worse", "{n} worse"),
        _n(n["unverified"], "{n} not verified", "{n} not verified"),
    ]
    told = [text for text, key in zip(parts, ("fixed", "better", "new", "worse", "unverified"), strict=True) if n[key]]
    date = day(report.comparison.since, report.started_at)
    if not told:
        return _("Nothing changed since {date}.", date=date)
    return _("Since {date}: {changes}.", date=date, changes=", ".join(told))


def trend(report: ScanReport) -> str:
    """How the average moved, over the domains that can be compared."""
    averages = report.comparison.averages(report) if report.comparison else None
    if not averages:
        return ""
    was, now, n = averages
    if n == len(report.domains) == 1:
        if was == now:
            return _("The score is still {now}.", now=now)
        return _("The score went from {was} to {now}.", was=was, now=now)
    if was == now:
        return _n(
            n,
            "The {n} domain graded both times still averages {now}.",
            "The {n} domains graded both times still average {now}.",
            now=now,
        )
    return _n(
        n,
        "On the {n} domain graded both times, the average went from {was} to {now}.",
        "On the {n} domains graded both times, the average went from {was} to {now}.",
        was=was,
        now=now,
    )


def day(when: datetime, *others: datetime) -> str:
    """The date, with the time when another scan is from the same day."""
    return f"{when:%Y-%m-%d %H:%M} UTC" if any(when.date() == o.date() for o in others) else f"{when:%Y-%m-%d}"


STATUS_NAMES = {
    "new": "New",
    "worse": "Worse",
    "first": "No earlier result",
    "unverified": "Not verified",
    "better": "Improved",
    "fixed": "Fixed",
}
STATUS_NOTES = {
    "new": "The check ran last time and this was not there.",
    "worse": "It was already there, with less severity.",
    "first": "The domain is new to the list, or last time there was nothing to compare with.",
    "unverified": "It was there last time and the check could not run now, so it does not count as fixed.",
    "better": "It is still there, with less severity.",
    "fixed": "The check ran again and no longer finds it.",
}
GONE = "The check ran again and did not find it."


def change_view(report: ScanReport, anchors: dict[str, str]) -> dict[str, Any] | None:
    """What changed, with the evidence of both scans."""
    old = report.comparison
    if not old:
        return None

    def entry(c: Change) -> dict[str, Any]:
        return {
            "title": c.title,
            "was_title": c.was.title if c.was and c.was.title != c.title else "",
            "domain": c.domain,
            "anchor": f"{anchors[c.domain]}-{c.check_id}" if c.now and c.domain in anchors else "",
            "was": c.was.severity.value if c.was else "",
            "state": "fixed" if c.status == "fixed" else "unknown" if c.status == "unverified" else c.severity.value,
            "before": c.was.evidence if c.was else "",
            "now": c.seen.evidence if c.seen else GONE if c.status == "fixed" else "",
        }

    groups = [
        {"status": s, "name": name, "note": STATUS_NOTES[s], "rows": [entry(c) for c in old.of(s)]}
        for s, name in STATUS_NAMES.items()
        if old.of(s)
    ]
    was = {d.domain: d for d in old.before.domains}
    scores = [
        {"domain": d.domain, "was": was[d.domain], "now": d}
        for d in report.domains
        if d.domain in was and was[d.domain].score != d.score
    ]
    titles = {s.id: s.title for s in SCENARIOS}
    points = [*report.history, point(report)]
    cases = {}
    for key, pairs in (("stopped", old.stopped), ("opened", old.opened)):
        by_case: dict[str, list[str]] = {}
        for id_, domain in pairs:
            by_case.setdefault(id_, []).append(domain)
        cases[key] = [{"title": titles[i], "domains": names} for i, names in by_case.items()]
    return {
        "since": day(old.since, report.started_at),
        "trend": trend(report),
        "groups": groups,
        "same": old.counts["same"],
        "scores": scores,
        **cases,
        "missing": old.missing,
        "version": old.before.tool_version if old.before.tool_version != report.tool_version else "",
        "points": [{"when": day(p.when, *(o.when for o in points if o is not p)), "p": p} for p in points[-MAX_SHOWN:]],
    }


MAX_SHOWN = 12  # scans in the evolution table


def grade_limits(report: ScanReport, only: Collection[str] | None = None) -> str:
    """What a grade does not say. It goes next to the grades, because that is where people overread them."""
    if not any(d.graded for d in report.domains):
        return ""
    return _n(
        sum(len(a.checks) for a in areas(only)),
        "The grade only covers {n} check made from outside. An A does not mean the site is secure, and this is not an audit.",
        "The grade only covers {n} checks made from outside. An A does not mean the site is secure, and this is not an audit.",
    )


def norms_status() -> str:
    """When the cited regulations were read and who, if anyone, reviewed the mapping."""
    if NORMS_REVIEWER:
        return _("The regulations were read on {date}. Mapping reviewed by {name}.", date=NORMS_READ, name=NORMS_REVIEWER)
    return _(
        "The regulations were read on {date}, and no legal or audit professional has reviewed this mapping yet.", date=NORMS_READ
    )


def claim(report: ScanReport) -> str:
    """The first thing someone could do today, in one sentence. Empty if nothing is open."""
    if all(not d.answered for d in report.domains):
        return ""
    for scenario in SCENARIOS:
        hit = [r.domain for r in readings(report)[scenario.id] if r.state == "open"]
        if hit:
            return _(scenario.claim, where=_where(hit, len(report.domains)))
    return ""


def scenario_view(report: ScanReport, anchors: dict[str, str]) -> list[dict[str, Any]]:
    """Each scenario with the domains where it is open, closed or could not be checked."""
    by_domain = {d.domain: d for d in report.domains}

    def block(r: Reading, title: str) -> dict[str, Any]:
        f = next(f for f in by_domain[r.domain].issues if f.title == title)
        anchor = f"{anchors[r.domain]}-{f.check_id}" if r.domain in anchors else ""
        return {"title": f.title, "state": f.severity.value, "anchor": anchor}

    out = []
    for scenario in SCENARIOS:
        rows = readings(report)[scenario.id]
        opened = [r for r in rows if r.state == "open"]
        closed = [r.domain for r in rows if r.state == "closed"]
        if not opened and not closed:
            continue  # out of scope, or nothing answered
        out.append(
            {
                "s": scenario,
                "open": [
                    {
                        "domain": r.domain,
                        "links": [block(r, t) for t in r.links],
                        "cut": list(r.cut),
                        "needs_all": len(r.cut) == len(r.links),
                    }
                    for r in opened
                ],
                "closed": closed,
                "unknown": [r.domain for r in rows if r.state == "unknown"],
            }
        )
    return out


def plan(dossiers: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every distinct fix, most severe first, then by how many domains it covers."""
    groups: dict[str, dict[str, Any]] = {}
    for v in dossiers:
        for rec in (*v["major"], *v["minor"]):
            if rec["accepted"]:
                continue
            f = rec["f"]
            g = groups.setdefault(
                str(f.title), {"title": f.title, "severity": f.severity, "check_id": f.check_id, "recs": [], "domains": []}
            )
            g["domains"].append({"name": v["d"].domain, "anchor": rec["anchor"] or f"{v['anchor']}-{f.check_id}"})
            g["recs"].append(f.recommendation)
            if f.severity.rank < g["severity"].rank:
                g["severity"] = f.severity
    for g in groups.values():
        recs = g.pop("recs")
        fix = recs[0]
        # Some fixes name the domain. Speak for all of them when several share the fix.
        if len(set(recs)) > 1 and isinstance(fix, Msg):
            fix = Msg(fix.template, **{**fix.params, "domain": Msg("each domain")})
        g["fix"] = fix
    return sorted(groups.values(), key=lambda g: (g["severity"].rank, -len(g["domains"])))


def moves(report: ScanReport, major: Collection[str], everything: Collection[str]) -> list[dict[str, Any]]:
    """Grade of each domain now, after the main repairs and after all of them."""
    first, last = repair(report, major), repair(report, everything)
    out = []
    for now, a, b in zip(report.domains, first.domains, last.domains, strict=True):
        if now.graded and b.score != now.score:
            out.append({"domain": now.domain, "now": now, "major": a, "all": b})
    return sorted(out, key=lambda m: m["now"].score)


def register(report: ScanReport, scope: list[Area], norms: Collection[str] = ()) -> list[dict[str, Any]]:
    """Issues and passed checks per framework control."""
    in_scope = {c.id for area in scope for c in area.checks}
    frameworks: dict[str, list[dict[str, Any]]] = {}
    findings = [
        (d.domain, f, keys_for(f.check_id, f.controls, norms))
        for d in report.domains
        for f in d.findings
        if f.check_id in in_scope
    ]
    for key, control in catalog(norms).items():
        hits = [(domain, f) for domain, f, keys in findings if key in keys and not f.passed]
        held = sum(1 for _domain, f, keys in findings if key in keys and f.passed)
        if not hits and not held:
            continue
        frameworks.setdefault(control.framework, []).append(
            {
                "control": control,
                "issues": len(hits),
                "domains": len({domain for domain, _f in hits}),
                "passed": held,
                "worst": min((f.severity for _domain, f in hits), key=lambda s: s.rank).value if hits else None,
                "checks": sorted({f.check_id for _domain, f in hits}),
            }
        )
    return [{"name": name, "note": FRAMEWORK_NOTES.get(name, ""), "rows": rows} for name, rows in frameworks.items()]


def report_view(report: ScanReport, only: Collection[str] | None = None, norms: Collection[str] = ()) -> dict[str, Any]:
    """Everything the report templates need."""
    scope = areas(only)
    # Weakest first, so the top of the wall is where the work is.
    ordered = sorted(report.domains, key=lambda d: 101 if d.score is None else d.score)
    dossiers = [_dossier(i, d, scope, report, norms) for i, d in enumerate(ordered, 1)]
    rows = [v["row"] for v in dossiers]
    cells = [c for row in rows for c in row.cells]
    fixes = plan(dossiers)
    anchors = {v["d"].domain: v["anchor"] for v in dossiers}
    major = [g for g in fixes if g["severity"] is not Severity.LOW]
    return {
        "r": report,
        "scope": scope,
        "norms": sorted(norms),
        "check_count": sum(len(a.checks) for a in scope),
        "registry_count": len(REGISTRY),
        "headline": headline(report),
        "summary": summary(report),
        "grade_limits": grade_limits(report, only),
        "norms_status": norms_status() if norms else "",
        "dossiers": dossiers,
        "rows": rows,
        "tally": {
            "issues": [(s.value, report.total(s)) for s in SEVERITIES],
            "passed": sum(c.state in ("pass", "fixed") for c in cells),
            "unknown": sum(c.state == "unknown" for c in cells),
            "empty": sum(c.state == "empty" for c in cells),
            "accepted": sum(1 for v in dossiers for rec in (*v["major"], *v["minor"]) if rec["accepted"]),
        },
        "affected": {
            c.id: sum(1 for x in cells if x.check_id == c.id and x.state in ISSUE_STATES) for area in scope for c in area.checks
        },
        "scenarios": scenario_view(report, anchors),
        "changes": change_view(report, anchors),
        "plan_major": major,
        "plan_minor": [g for g in fixes if g["severity"] is Severity.LOW],
        "moves": moves(report, {str(g["title"]) for g in major}, {str(g["title"]) for g in fixes}),
        "accepted": report.accepted,
        "gaps": fixes[:3],
        "frameworks": register(report, scope, norms),
        "severities": SEVERITIES,
    }


def repair_view(report: ScanReport, chosen: Collection[str], only: Collection[str] | None = None) -> dict[str, Any]:
    """The simulator: every fix, and the wall as it would look with the chosen ones done."""
    scope = areas(only)
    after = repair(report, chosen)
    fixes = plan([_dossier(i, d, scope, report, ()) for i, d in enumerate(report.domains, 1)])
    pairs = sorted(zip(report.domains, after.domains, strict=True), key=lambda p: 101 if p[0].score is None else p[0].score)
    before_open = {s: {r.domain for r in rs if r.state == "open"} for s, rs in readings(report).items()}
    after_open = {s: {r.domain for r in rs if r.state == "open"} for s, rs in readings(after).items()}
    # The worst issue that keeps each scenario open gives it its colour.
    worst = {
        c["s"].id: min((x["state"] for o in c["open"] for x in o["links"]), key=ISSUE_STATES.index)
        for c in scenario_view(after, {})
        if c["open"]
    }
    return {
        "fixes": fixes,
        "chosen": set(chosen),
        "scope": scope,
        "check_count": sum(len(a.checks) for a in scope),
        "rows": [wall_row(b, scope, None, report, a) for a, b in pairs],
        "before": report.average_score,
        "after": after.average_score,
        "scenarios": [
            {"s": s, "before": len(before_open[s.id]), "after": len(after_open[s.id]), "state": worst.get(s.id, "fixed")}
            for s in SCENARIOS
            if before_open[s.id]
        ],
    }


def check_list() -> list[dict[str, Any]]:
    """Every built-in check with the reason behind it."""
    return [{"area": a, "checks": [{"spec": c, "why": WHY.get(c.id, "")} for c in a.checks]} for a in areas()]


def short_name(check_id: str) -> str:
    return _(SHORT_NAMES[check_id])


def short_issue(title: str) -> str:
    """The column name of the check behind an issue."""
    return short_name(ISSUES[title])


def plural_domains(n: int) -> str:
    return _n(n, "{n} domain", "{n} domains")
