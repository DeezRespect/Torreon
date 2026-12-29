"""Scan orchestration: input normalisation, concurrency, scoring."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import __version__
from .checks import REGISTRY, ScanContext
from .i18n import Msg
from .models import DomainReport, ScanReport, Severity
from .net import LiveTransport, Transport

_HOST = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")

# No public suffix is a number, so a numeric last label means an IP address (also 127.1 or 0x7f.1).
_NUMERIC = re.compile(r"^(\d+|0x[0-9a-f]*)$")


class InvalidDomain(ValueError):
    pass


def normalize(raw: str) -> str:
    """Turn 'https://Example.com/path' into 'example.com' and validate it."""
    host = raw.strip().lower()
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", host)
    host = host.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    host = host.rsplit("@", 1)[-1].split(":", 1)[0].rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidDomain(Msg("“{domain}” is not a valid domain.", domain=raw)) from exc
    if _HOST.match(host) and _NUMERIC.match(host.rsplit(".", 1)[-1]):
        raise InvalidDomain(Msg("“{domain}” is an IP address. Use a domain name.", domain=raw))
    if not _HOST.match(host):
        raise InvalidDomain(Msg("“{domain}” is not a valid domain.", domain=raw))
    return host


def score(report: DomainReport) -> None:
    """Score 0-100 from issue severities. Any critical issue caps the grade at F.

    A site that did not answer gets no score: checks that could not run take no
    points away, so the number would look better than what was actually seen.
    """
    if not report.answered or not report.findings:
        report.score = report.grade = None
        return
    points = 100 - sum(f.severity.weight for f in report.issues)
    if report.count(Severity.CRITICAL):
        points = min(points, 59)
    points = max(0, points)
    report.score = points
    report.grade = next(g for g, floor in (("A", 90), ("B", 80), ("C", 70), ("D", 60), ("F", 0)) if points >= floor)


def scan_domain(domain: str, transport: Transport, only: set[str] | None = None, now: datetime | None = None) -> DomainReport:
    """Run every check on one domain. ``now`` is the time that expiry dates are compared with."""
    start = time.perf_counter()
    ctx = ScanContext(domain=domain, transport=transport, now=now or datetime.now(timezone.utc))
    report = DomainReport(domain=domain)
    for spec in REGISTRY:
        if only and spec.id not in only and spec.category.name.lower() not in only:
            continue
        try:
            report.findings.extend(spec.fn(ctx))
        except Exception as exc:  # a broken check must never kill the scan
            report.errors.append(Msg("{check} crashed: {reason}", check=spec.id, reason=repr(exc)))
    report.errors.extend(ctx.errors)
    report.answered = not ctx.unanswered
    score(report)
    report.duration_ms = round((time.perf_counter() - start) * 1000)
    return report


def scan(
    domains: Iterable[str],
    transport: Transport | None = None,
    workers: int = 4,
    only: set[str] | None = None,
    organization: str | None = None,
    on_done: Callable[[DomainReport], None] | None = None,
) -> ScanReport:
    """Scan several domains concurrently, preserving input order."""
    transport = transport or LiveTransport()
    targets = list(dict.fromkeys(normalize(d) for d in domains))  # dedupe, keep order
    results: dict[str, DomainReport] = {}

    def run(d: str) -> DomainReport:
        r = scan_domain(d, transport, only)
        if on_done:
            on_done(r)
        return r

    with ThreadPoolExecutor(max_workers=max(1, min(workers, 8))) as pool:
        for r in pool.map(run, targets):
            results[r.domain] = r
    return ScanReport(domains=[results[d] for d in targets], tool_version=__version__, organization=organization)
