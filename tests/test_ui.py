"""View models, explanations and terminal output."""

from __future__ import annotations

import io
import re
from pathlib import Path

from rich.console import Console

import torreon
from conftest import FakeTransport, bad_site, good_site
from torreon.checks import REGISTRY
from torreon.models import ScanReport
from torreon.net import HTTPResponse, TransportError
from torreon.reporting import render_html
from torreon.scanner import scan_domain
from torreon.terminal import print_checks, print_domain, print_summary
from torreon.ui.explain import AREA_NAMES, SHORT_NAMES, WHY, WHY_FINDING
from torreon.ui.view import areas, report_view, wall_row


def silent() -> FakeTransport:
    return FakeTransport(tls_result=TransportError("connection refused"))


def report(**sites: FakeTransport) -> ScanReport:
    return ScanReport([scan_domain(f"{k}.example", t) for k, t in sites.items()], tool_version="test")


def states(d, only=None) -> dict[str, str]:
    return {c.check_id: c.state for c in wall_row(d, areas(only)).cells}


def test_every_check_has_a_name_and_a_reason():
    ids = {c.id for c in REGISTRY}
    assert ids == set(SHORT_NAMES) == set(WHY)
    assert {c.category.value for c in REGISTRY} == set(AREA_NAMES)


def test_specific_reasons_match_titles_the_checks_really_use():
    source = "".join(p.read_text("utf-8") for p in (Path(torreon.__file__).parent / "checks").glob("*.py"))
    assert [t for t in WHY_FINDING if f'"{t}"' not in source] == []


def test_a_silent_domain_gets_no_grade_and_no_passed_web_checks():
    d = scan_domain("down.example", silent())
    assert {states(d)[k] for k in ("TRN-001", "TRN-004", "HDR-001", "GOV-001")} == {"unknown"}
    html = render_html(ScanReport([d], tool_version="test"))
    assert "<h1>down.example did not answer</h1>" in html
    assert "No grade" in html and "of 100</small>" not in html


def test_a_site_without_https_that_answers_on_http_is_still_graded():
    t = silent()
    t.pages["http://plain.example/"] = HTTPResponse("http://plain.example/", 200, {})
    d = scan_domain("plain.example", t)
    assert d.graded and states(d)["TRN-004"] == "high"


def test_nothing_to_check_differs_from_could_not_check():
    t = good_site()
    page = t.pages["https://example.com/"]
    t.pages["https://example.com/"] = HTTPResponse(page.url, 200, page.headers)
    assert states(scan_domain("example.com", t))["CKE-001"] == "empty"
    assert states(scan_domain("down.example", silent()))["CKE-001"] == "unknown"


def test_average_ignores_domains_without_a_grade():
    v = report_view(report(good=good_site("good.example"), weak=bad_site("weak.example"), down=silent()))
    assert "The average is 50. down.example did not answer and has no grade." in v["summary"]
    assert [x["d"].domain for x in v["dossiers"]] == ["weak.example", "good.example", "down.example"]


def test_counts_match_the_json_output():
    r = report(good=good_site("good.example"), weak=bad_site("weak.example"), down=silent())
    assert dict(report_view(r)["tally"]["issues"]) == r.to_dict()["totals"]


def test_a_shared_fix_does_not_name_a_single_domain():
    from conftest import tls_info

    sites = {k: good_site(f"{k}.example") for k in ("one", "two")}
    for t in sites.values():
        t.tls_result = tls_info(hostname_valid=False)
    fix = next(g for g in report_view(report(**sites))["plan_major"] if g["check_id"] == "TRN-001")
    assert fix["fix"] == "Issue a certificate that covers each domain."


def test_scope_limits_the_wall():
    d = scan_domain("weak.example", bad_site(), {"email"})
    html = render_html(ScanReport([d], tool_version="test"), {"email"})
    assert set(states(d, {"email"})) == {"EML-001", "EML-002", "EML-003"}
    assert "This scan ran 3 of 16 checks" in html and "HSTS" not in html


def printed(encoding: str = "utf-8", width: int = 140, **sites: FakeTransport) -> str:
    raw = io.BytesIO()
    console = Console(file=io.TextIOWrapper(raw, encoding=encoding, errors="replace"), width=width, color_system=None)
    r = report(**sites)
    for d in r.domains:
        print_domain(console, d, r)
    print_summary(console, r)
    console.file.flush()
    return raw.getvalue().decode(encoding)


def test_terminal_summary():
    out = printed(good=good_site("good.example"), weak=bad_site("weak.example"), down=silent())
    assert "█ █ █ █ █" in out and "no grade" in out
    assert "5 high-severity issues on 1 of 3 domains" in out


def test_terminal_summary_fits_eighty_columns():
    out = printed(width=80, weak=bad_site("weak.example"))
    assert re.search(r"weak\.example\s+█ ▂ ▂ ▂ ▄ .*F\s+0", out)


def test_terminal_falls_back_to_letters_on_legacy_encodings():
    out = printed("cp1252", weak=bad_site("weak.example"))
    assert re.search(r"weak\.example\s+# H H H M", out)


def test_terminal_prints_hostile_headers_as_plain_text():
    t = good_site("good.example")
    page = t.pages["https://good.example/"]
    headers = {**page.headers, "server": "[/red]\x1b[2Jx/1.0"}
    t.pages["https://good.example/"] = HTTPResponse(page.url, 200, headers, page.set_cookies)
    out = printed(good=t)
    assert "[/red]" in out and "\x1b" not in out


def test_terminal_lists_every_check():
    buf = io.StringIO()
    print_checks(Console(file=buf, width=120))
    assert all(c.id in buf.getvalue() for c in REGISTRY)
