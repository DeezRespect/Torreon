"""Accepted risks: issues that someone decided to live with, and until when.

The decision is recorded in a TOML file that can sit next to the code:

    [[accepted]]
    domain = "shop.example.com"        # or "*" for every domain
    issue = "Permissions-Policy missing"
    reason = "The shop uses no browser features"
    owner = "Web team"
    expires = 2027-06-30

An accepted risk is still a risk. It stays on the wall and in the score, but it
leaves the repair plan and no longer fails ``--fail-on``. Every entry needs an
owner, a reason and an end date, and once the date passes it counts again.
"""

from __future__ import annotations

import sys
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import date, datetime
from difflib import get_close_matches
from typing import Any

from .i18n import LANGUAGES, Msg, catalog
from .models import Finding, ScanReport
from .scanner import InvalidDomain, normalize
from .titles import ISSUES

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

FIELDS = ("domain", "issue", "reason", "owner", "expires")
MAX_ENTRIES = 1000


class InvalidAcceptance(ValueError):
    """Raised with a message that says which entry is wrong and why."""


@dataclass(frozen=True)
class Acceptance:
    domain: str
    issue: str
    reason: str
    owner: str
    expires: date
    status: str = "active"  # or "expired", "unused" or "unknown" once compared with a report

    def covers(self, domain: str, finding: Finding) -> bool:
        return self.domain in ("*", domain) and self.issue == finding.title

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "issue": self.issue,
            "reason": self.reason,
            "owner": self.owner,
            "expires": self.expires.isoformat(),
            "status": self.status,
        }


def _titles() -> dict[str, str]:
    """Known issue titles in every language, in lower case, pointing at the English one."""
    out = {t.lower(): t for t in ISSUES}
    for lang in LANGUAGES:
        words = catalog(lang)
        out.update({words[t].lower(): t for t in ISSUES if t in words})
    return out


def parse(text: str) -> list[Acceptance]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise InvalidAcceptance(Msg("The accepted risks are not valid TOML: {reason}", reason=str(exc))) from exc
    entries = data.get("accepted", [])
    if not isinstance(entries, list) or set(data) - {"accepted"} or not all(isinstance(e, dict) for e in entries):
        raise InvalidAcceptance("Write each accepted risk under its own [[accepted]] line.")
    if len(entries) > MAX_ENTRIES:
        raise InvalidAcceptance(Msg("There are more than {n} accepted risks.", n=MAX_ENTRIES))
    known = _titles()
    return [_entry(i, e, known) for i, e in enumerate(entries, 1)]


def _entry(n: int, raw: dict[str, Any], known: dict[str, str]) -> Acceptance:
    missing = [f for f in FIELDS if not str(raw.get(f, "")).strip()]
    if missing:
        raise InvalidAcceptance(Msg("Accepted risk {n} needs: {fields}.", n=n, fields=", ".join(missing)))
    unknown = sorted(set(raw) - set(FIELDS))
    if unknown:
        raise InvalidAcceptance(Msg("Accepted risk {n} has unknown fields: {fields}.", n=n, fields=", ".join(unknown)))
    expires = raw["expires"]
    if isinstance(expires, datetime):
        expires = expires.date()
    if not isinstance(expires, date):
        try:
            expires = date.fromisoformat(str(expires))
        except ValueError as exc:
            raise InvalidAcceptance(Msg("Accepted risk {n}: write the end date as 2027-06-30.", n=n)) from exc
    title = str(raw["issue"]).strip()
    issue = known.get(title.lower())
    if issue is None:
        close = get_close_matches(title.lower(), known, n=1, cutoff=0.5)
        if close:
            hint = next(t for t in (*ISSUES, *(w for lang in LANGUAGES for w in catalog(lang).values())) if t.lower() == close[0])
            raise InvalidAcceptance(
                Msg("Accepted risk {n}: there is no issue called “{title}”. Did you mean “{hint}”?", n=n, title=title, hint=hint)
            )
        raise InvalidAcceptance(Msg("Accepted risk {n}: there is no issue called “{title}”.", n=n, title=title))
    domain = str(raw["domain"]).strip()
    if domain != "*":
        try:
            domain = normalize(domain)
        except InvalidDomain as exc:
            raise InvalidAcceptance(Msg("Accepted risk {n}: “{domain}” is not a valid domain.", n=n, domain=domain)) from exc
    return Acceptance(domain, issue, str(raw["reason"]).strip(), str(raw["owner"]).strip(), expires)


def apply(report: ScanReport, entries: Iterable[Acceptance], today: date | None = None) -> None:
    """Attach the accepted risks to a report, with their status at scan time.

    One file can cover more domains than a scan, so entries for other domains are
    left out. An entry is only "unused" when the check ran and found nothing.
    """
    day = today or report.started_at.date()
    out = []
    for a in entries:
        domains = [d for d in report.domains if a.domain in ("*", d.domain)]
        if not domains:
            continue
        if any(a.covers(d.domain, f) for d in domains for f in d.issues):
            status = "expired" if a.expires < day else "active"
        else:
            status = "unused" if all(ISSUES[a.issue] in d.ran for d in domains) else "unknown"
        out.append(replace(a, status=status))
    report.accepted = out


def acceptance(report: ScanReport, domain: str, finding: Finding) -> Acceptance | None:
    """The accepted risk in force for this issue, if there is one."""
    return next((a for a in report.accepted if a.status == "active" and a.covers(domain, finding)), None)
