"""What someone could do today.

A missing header says little on its own. A scenario joins the issues that,
together, let an outsider do something concrete, and works out the shortest set
of repairs that stops it. It is a fixed set of rules over the findings: nothing
is tried against the site, and each scenario states what else has to be true.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations

from .models import DomainReport, ScanReport
from .titles import ISSUES


@dataclass(frozen=True)
class Scenario:
    """``routes`` are independent ways in. Each one needs all of its issues to be present."""

    id: str
    title: str
    story: str
    condition: str
    claim: str
    routes: tuple[tuple[str, ...], ...]

    @property
    def checks(self) -> set[str]:
        return {ISSUES[title] for route in self.routes for title in route}


SCENARIOS = (
    Scenario(
        "mail",
        "Send email that looks like yours",
        "An invoice or a password request with your address as the sender can land in someone's inbox.",
        "Each mail provider also applies its own filters, so not every message gets through.",
        "Today someone could send email as {where}.",
        (("No DMARC record",), ("DMARC is monitoring only (p=none)",), ("SPF allows any sender (+all)",)),
    ),
    Scenario(
        "copy",
        "Pass off a copy as the real site",
        "Visitors already see a security warning here, so one more on a fake copy raises no suspicion.",
        "The attacker has to lead the visitor to the copy.",
        "Today someone could pass off a copy of {where} as the real one.",
        (("Certificate does not match the hostname",), ("Untrusted certificate chain",), ("Certificate has expired",)),
    ),
    Scenario(
        "visit",
        "Read or change a visit",
        "A visit that starts without encryption can be read, changed or sent to another site on the way.",
        "The attacker has to share the visitor's network, such as an open Wi-Fi. Browsers that try HTTPS first reduce the risk.",
        "Today someone on a visitor's network could read or change a visit to {where}.",
        (("HTTPS not available",), ("HTTP does not redirect to HTTPS",), ("HSTS header missing",)),
    ),
    Scenario(
        "session",
        "Take over an open session",
        "Whoever gets a session cookie can act as that visitor without knowing the password.",
        "It matters if one of the cookies holds a session. The way in through scripts also needs a flaw in the site, "
        "which Torreon does not look for.",
        "Today someone could take over open sessions on {where}.",
        (
            ("Cookies without the Secure flag", "HSTS header missing"),
            ("Cookies without the Secure flag", "HTTP does not redirect to HTTPS"),
            ("Cookies readable by JavaScript", "Content Security Policy missing"),
            ("Cookies readable by JavaScript", "CSP allows inline scripts"),
        ),
    ),
    Scenario(
        "frame",
        "Hide the site inside another page",
        "A visitor thinks they are clicking on one page while the click lands on yours.",
        "The visitor has to open the attacker's page first.",
        "Today someone could hide {where} inside another page.",
        (("Site can be embedded in third-party frames",),),
    ),
    Scenario(
        "version",
        "Look up known flaws for your software",
        "The site states the exact version it runs, so the list of its public flaws is one search away.",
        "A visible version is not a flaw. It saves the attacker a step.",
        "Today someone could look up known flaws for the software on {where}.",
        (("Software versions exposed in headers",),),
    ),
)


@dataclass(frozen=True)
class Reading:
    """One scenario on one domain. ``state`` is "open", "closed" or "unknown"."""

    scenario: Scenario
    domain: str
    state: str
    links: tuple[str, ...] = ()  # issues that make it possible
    cut: tuple[str, ...] = ()  # the fewest repairs that close every route


def read(scenario: Scenario, d: DomainReport) -> Reading:
    present = {str(f.title): f.severity.rank for f in d.issues}
    ways = [route for route in scenario.routes if all(t in present for t in route)]
    if ways:
        links = tuple(sorted({t for route in ways for t in route}, key=lambda t: (present[t], list(ISSUES).index(t))))
        return Reading(scenario, d.domain, "open", links, _cut(ways, links))
    return Reading(scenario, d.domain, "closed" if scenario.checks <= d.ran else "unknown")


def _cut(ways: list[tuple[str, ...]], links: tuple[str, ...]) -> tuple[str, ...]:
    for size in range(1, len(links) + 1):
        for chosen in combinations(links, size):
            if all(set(route) & set(chosen) for route in ways):
                return chosen
    return links


def readings(report: ScanReport) -> dict[str, list[Reading]]:
    """Every scenario read on every domain, in catalogue order."""
    return {s.id: [read(s, d) for d in report.domains] for s in SCENARIOS}
