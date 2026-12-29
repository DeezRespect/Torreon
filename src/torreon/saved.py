"""Read back a report that was saved as JSON.

The file may come from an earlier version, or from anywhere, so every field is
checked. Texts recover their template (see ``i18n.restore``), which lets an old
report be read in any language.
"""

from __future__ import annotations

import json
from datetime import date, datetime, timezone
from typing import Any

from .accepted import Acceptance
from .controls import CATALOG
from .i18n import Msg, restore
from .models import Category, DomainReport, Finding, Point, ScanReport, Severity
from .scanner import normalize, score

MAX_DOMAINS = 2000


class InvalidReport(ValueError):
    """Raised with a message that says why the file cannot be used."""


def load(text: str) -> ScanReport:
    try:
        data = json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError) as exc:
        raise InvalidReport("This is not a JSON file.") from exc
    if not isinstance(data, dict) or data.get("tool") != "torreon":
        raise InvalidReport("This JSON file is not a Torreon report.")
    try:
        domains = data["domains"]
        if len(domains) > MAX_DOMAINS:
            raise InvalidReport(Msg("The report has more than {n} domains.", n=MAX_DOMAINS))
        return ScanReport(
            domains=[_domain(d) for d in domains],
            tool_version=str(data["version"])[:40],
            started_at=_when(data["started_at"]),
            organization=str(data["organization"])[:120] if data.get("organization") else None,
            accepted=[_acceptance(a) for a in data.get("accepted_risks", [])],
            history=[_point(p) for p in data.get("history", [])],
        )
    except InvalidReport:
        raise
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise InvalidReport("This Torreon report is incomplete or was changed by hand.") from exc


def _when(value: Any) -> datetime:
    when = datetime.fromisoformat(str(value))
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _domain(raw: dict[str, Any]) -> DomainReport:
    d = DomainReport(
        domain=normalize(raw["domain"]),
        findings=[_finding(f) for f in raw["findings"]],
        errors=[restore(str(e)) for e in raw.get("errors", [])],
        duration_ms=int(raw.get("duration_ms", 0)),
        answered=raw.get("answered", True) is True,
        carried=[_finding(f) for f in raw.get("last_known", [])],
    )
    score(d)  # with today's rules, so both scores can be compared
    return d


def _finding(raw: dict[str, Any]) -> Finding:
    if not isinstance(raw["passed"], bool):
        raise TypeError("passed")
    return Finding(
        check_id=str(raw["check_id"]),
        title=restore(str(raw["title"])),
        category=Category(raw["category"]),
        severity=Severity(raw["severity"]),
        passed=raw["passed"],
        evidence=restore(str(raw["evidence"])),
        recommendation=restore(str(raw.get("recommendation", ""))),
        controls=tuple(k for k in raw.get("controls", []) if k in CATALOG),
    )


def _acceptance(raw: dict[str, Any]) -> Acceptance:
    texts = {k: str(raw[k]) for k in ("domain", "issue", "reason", "owner", "status")}
    return Acceptance(expires=date.fromisoformat(raw["expires"]), **texts)


def _point(raw: dict[str, Any]) -> Point:
    average = raw["average_score"]
    return Point(
        when=_when(raw["started_at"]),
        average=None if average is None else int(average),
        graded=int(raw["graded_domains"]),
        totals={s: int(raw["totals"][s]) for s in ("critical", "high", "medium", "low")},
        cases=int(raw["open_cases"]),
    )
