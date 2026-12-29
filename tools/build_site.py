"""Build the project page in English and Spanish from the same components as the report.

Cloudflare serves the docs folder at SITE_URL (see wrangler.jsonc). This also writes
the security headers of the site and its security.txt, so it passes its own checks.
Run it after any change to the page or the sample reports, and at least once a year,
because security.txt expires:  python tools/build_site.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import sys
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from jinja2 import ChoiceLoader, FileSystemLoader
from markupsafe import Markup

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests"), str(ROOT / "examples")]

from demo_report import ACCEPTED, build  # noqa: E402

from torreon.accepted import acceptance  # noqa: E402
from torreon.controls import NORM_CHECKS, NORMS  # noqa: E402
from torreon.i18n import LANGUAGES, _, _n, catalog, language  # noqa: E402
from torreon.models import ScanReport, Severity  # noqa: E402
from torreon.repairs import REPAIRED  # noqa: E402
from torreon.scenarios import SCENARIOS  # noqa: E402
from torreon.ui import css_markup, environment  # noqa: E402
from torreon.ui.view import SEVERITIES, WallRow, repair_view, report_view, scenario_view, short_name, state_name  # noqa: E402

SITE_URL = "https://torreon.dev/"
REPO_URL = "https://github.com/DeezRespect/Torreon"
SITE = Path(__file__).parent / "site"


def png_size(path: Path) -> tuple[int, int]:
    return struct.unpack(">II", path.read_bytes()[16:24])  # type: ignore[return-value]


def folder(lang: str) -> str:
    return "" if lang == "en" else f"{lang}/"


def demo_data(report: ScanReport, rows: list[WallRow]) -> dict[str, Any]:
    """What the page needs to redraw the demo wall: issues, weights and words, but no HTML."""
    domains = {d.domain: d for d in report.domains}
    titles: dict[str, int] = {}  # "Msg" titles equal their text, so they work as keys
    out = []
    for row in rows:
        d = domains[row.domain]
        columns = {c.check_id: i for i, c in enumerate(row.cells)}
        out.append(
            {
                "score": d.score,
                "issues": [
                    {
                        "title": titles.setdefault(f.title, len(titles)),
                        "check": columns[f.check_id],
                        "state": f.severity.value,
                        "accepted": acceptance(report, d.domain, f) is not None,
                    }
                    for f in d.issues
                ],
            }
        )
    states = [*(s.value for s in SEVERITIES), "fixed"]
    return {
        "domains": out,
        "titles": [_(t) for t in titles],
        "index": titles,
        "cases": [
            [[titles[t] for t in route] for route in s.routes if all(t in titles for t in route)]
            for s in SCENARIOS
            if s.id in {c["s"].id for c in scenario_view(report, {}) if c["open"]}
        ],
        "states": {s: {"name": state_name(s), "letter": "" if s == "fixed" else state_name(s)[0]} for s in states},
        "weights": {s.value: s.weight for s in SEVERITIES},
        "cap": 59,
        "grades": [["A", 90], ["B", 80], ["C", 70], ["D", 60], ["F", 0]],
        "words": {
            "fixed": _(REPAIRED),
            "grade": _("Grade {grade}, {score} of 100", grade="{grade}", score="{score}"),
            "was": _("(was {grade}, {score})", grade="{grade}", score="{score}"),
            "open_one": _("{n} open case", n="{n}"),
            "open_many": _("{n} open cases", n="{n}"),
        },
    }


def render(lang: str) -> str:
    env = environment().overlay(loader=ChoiceLoader([FileSystemLoader(SITE), environment().loader]))  # type: ignore[list-item]
    env.filters["short_check"] = short_name
    report = build(lang, compared=False)
    view = report_view(report)
    # The rows are an illustration here, so their blocks must not link to findings.
    rows = [_unlinked(r) for r in view["rows"]]
    demo = demo_data(report, rows)
    index = demo.pop("index")
    fixes = repair_view(report, set())["fixes"]
    small = [g for g in fixes if g["severity"] is Severity.LOW]
    ticks = [
        {"titles": [index[str(g["title"])]], "name": _(g["title"]), "state": g["severity"].value, "main": True}
        for g in fixes
        if g["severity"] is not Severity.LOW
    ]
    ticks.append(
        {
            "titles": [index[str(g["title"])] for g in small],
            "name": _n(len(small), "{n} low-severity fix", "{n} low-severity fixes"),
            "state": "low",
            "main": False,
        }
    )
    changes = report_view(build(lang))["changes"]
    groups = {g["status"]: g for g in changes["groups"]}
    outcomes = []
    for status, title in (
        ("fixed", "HSTS header missing"),
        ("better", "DMARC is monitoring only (p=none)"),
        ("worse", "Certificate expires in less than 14 days"),
        ("unverified", "Site can be embedded in third-party frames"),
    ):
        row = next(r for r in groups[status]["rows"] if r["title"] == title)
        outcomes.append({"name": groups[status]["name"], "block": row["state"], "row": row})
    opened = [c for c in scenario_view(report, {}) if c["open"]]
    session = next(c for c in opened if c["s"].id == "session")
    reason, owner = ("La tienda no usa cámara", "Equipo web") if lang == "es" else ("The shop uses no camera", "Web team")
    accepted = ACCEPTED.strip().format(reason=reason, owner=owner, expires="2027-06-30")
    root = "" if lang == "en" else "../"
    return env.get_template("index.html.j2").render(
        css=css_markup(),
        site_css=Markup((SITE / "site.css").read_text("utf-8")),
        script=Markup((SITE / "simulator.js").read_text("utf-8")),
        demo=Markup(json.dumps(demo, ensure_ascii=False).replace("<", "\\u003c")),
        root=root,
        urls={code: SITE_URL + folder(code) for code in LANGUAGES},
        paths={code: (root + folder(code)) or "./" for code in LANGUAGES},
        repo_url=REPO_URL,
        scope=view["scope"],
        rows=rows,
        average=report.average_score,
        check_count=view["check_count"],
        fixes=ticks,
        points=changes["points"],
        outcomes=outcomes,
        cases=[{"title": _(c["s"].title), "state": "high"} for c in opened],
        case={**session, "closed": []},
        rec=next(r for v in view["dossiers"] for r in v["major"] if r["f"].title == "SPF allows any sender (+all)"),
        norms=[
            {"control": c, "checks": [check for check, keys in NORM_CHECKS["ar"].items() if key in keys]}
            for key, c in NORMS["ar"].items()
        ],
        accepted=accepted.replace("Permissions-Policy missing", _("Permissions-Policy missing")),
        cli_size=png_size(ROOT / "docs" / "img" / folder(lang) / "cli.png"),
    )


def headers(pages: list[str]) -> str:
    """Response headers for every page. Only the inline code that was built here can run."""

    def hashes(tag: str) -> str:
        """Hashes of the inline blocks. Data blocks, such as the JSON of the demo, never run."""
        found = {
            code
            for page in pages
            for attrs, code in re.findall(rf"<{tag}([^>]*)>(.*?)</{tag}>", page, re.DOTALL)
            if "application/json" not in attrs
        }
        digests = sorted(base64.b64encode(hashlib.sha256(code.encode()).digest()).decode() for code in found)
        return " ".join(f"'sha256-{d}'" for d in digests)

    policy = "; ".join(
        [
            "default-src 'none'",
            f"script-src {hashes('script')}",
            f"style-src {hashes('style')}",
            "img-src 'self'",
            "font-src data:",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        ]
    )
    rules = {
        "Content-Security-Policy": policy,
        "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Content-Type-Options": "nosniff",
    }
    lines = ["/*", *(f"  {name}: {value}" for name, value in rules.items())]
    if any(len(line) > 2000 for line in lines):
        raise ValueError("Cloudflare ignores header lines over 2,000 characters")
    return "\n".join(lines) + "\n"


def security_txt(now: datetime) -> str:
    """RFC 9116 asks for an expiry date of less than a year."""
    return (
        f"Contact: {REPO_URL}/security/advisories/new\n"
        f"Expires: {now + timedelta(days=360):%Y-%m-%dT00:00:00Z}\n"
        "Preferred-Languages: es, en\n"
        f"Canonical: {SITE_URL}.well-known/security.txt\n"
        f"Policy: {REPO_URL}/blob/main/SECURITY.md\n"
    )


def main() -> None:
    for lang in LANGUAGES:
        extra = SITE / f"{lang}.json"
        if extra.exists():  # the texts that only this page uses
            catalog(lang).update(json.loads(extra.read_text("utf-8")))
        target = ROOT / "docs" / folder(lang) / "index.html"
        target.parent.mkdir(exist_ok=True)
        with language(lang):
            target.write_text(render(lang), encoding="utf-8")
        print(f"Wrote {target.relative_to(ROOT)}")
    docs = ROOT / "docs"
    (docs / ".nojekyll").touch()
    (docs / "_headers").write_text(headers([p.read_text("utf-8") for p in sorted(docs.rglob("*.html"))]), encoding="utf-8")
    (docs / ".well-known").mkdir(exist_ok=True)
    (docs / ".well-known" / "security.txt").write_text(security_txt(datetime.now(timezone.utc)), encoding="utf-8")
    print("Wrote docs/_headers and docs/.well-known/security.txt")


def _unlinked(row: WallRow) -> WallRow:
    return replace(row, anchor=None, areas=[[replace(c, anchor=None) for c in area] for area in row.areas])


if __name__ == "__main__":
    main()
