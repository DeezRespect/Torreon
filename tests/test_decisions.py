"""Scenarios, repairs, accepted risks and national regulations."""

from __future__ import annotations

import csv
import io
import json
from datetime import date

import pytest

from conftest import GOOD_HEADERS, FakeTransport, bad_site, good_site
from torreon.accepted import InvalidAcceptance, acceptance, apply, parse
from torreon.checks import REGISTRY, ScanContext
from torreon.checks.email import dmarc
from torreon.cli import main
from torreon.controls import NORM_CHECKS, NORMS, catalog, describe
from torreon.models import ScanReport, Severity
from torreon.net import HTTPResponse, TransportError
from torreon.repairs import repair
from torreon.reporting import render_csv, render_html, render_json, render_markdown
from torreon.scanner import scan_domain
from torreon.scenarios import SCENARIOS, read, readings
from torreon.titles import ISSUES
from torreon.ui.view import report_view

ENTRY = """
[[accepted]]
domain = "weak.example"
issue = "No security.txt"
reason = "Reports arrive by phone"
owner = "IT"
expires = 2027-06-30
"""


def sample() -> ScanReport:
    return ScanReport([scan_domain("weak.example", bad_site()), scan_domain("example.com", good_site())], tool_version="test")


def reading(id_: str, transport: FakeTransport, domain: str = "example.com", only=None):
    return read(next(s for s in SCENARIOS if s.id == id_), scan_domain(domain, transport, only))


# --- Scenarios ----------------------------------------------------------------


def test_a_healthy_site_stops_every_scenario():
    assert {r[0].state for r in readings(ScanReport([scan_domain("example.com", good_site())], "test")).values()} == {"closed"}


def test_scenarios_only_use_real_issues():
    for s in SCENARIOS:
        assert {t for route in s.routes for t in route} <= set(ISSUES)


def test_a_scenario_needs_every_link_of_a_route():
    t = good_site()
    page = t.pages["https://example.com/"]
    t.pages["https://example.com/"] = HTTPResponse(page.url, 200, page.headers, ("id=1; Secure; SameSite=Lax",))
    assert reading("session", t).state == "closed"  # readable by scripts, but the policy blocks injected ones
    headers = {k: v for k, v in GOOD_HEADERS.items() if k != "content-security-policy"}
    t.pages["https://example.com/"] = HTTPResponse(page.url, 200, headers, ("id=1; Secure; SameSite=Lax",))
    r = reading("session", t)
    assert r.state == "open" and set(r.links) == {"Cookies readable by JavaScript", "Content Security Policy missing"}
    assert len(r.cut) == 1  # either one is enough


def test_repairing_the_cut_closes_the_scenario():
    report = sample()
    for s in SCENARIOS:
        before = read(s, report.domains[0])
        if before.state != "open":
            continue
        after = repair(report, before.cut)
        assert read(s, after.domains[0]).state == "closed", s.id
        for left_out in before.cut:  # and nothing smaller does
            partial = repair(report, [t for t in before.cut if t != left_out])
            assert read(s, partial.domains[0]).state == "open", s.id


def test_what_was_not_checked_is_not_called_safe():
    down = FakeTransport(tls_result=TransportError("refused"))
    assert reading("frame", down).state == "unknown"
    assert reading("mail", good_site(), only={"headers"}).state == "unknown"
    view = report_view(ScanReport([scan_domain("example.com", good_site(), {"headers"})], "test"), {"headers"})
    assert "mail" not in {c["s"].id for c in view["scenarios"]}


# --- Repairs ------------------------------------------------------------------


def test_repairs_score_with_the_same_rules_and_leave_the_report_alone():
    report = sample()
    before = report.to_dict()
    titles = {str(f.title) for f in report.domains[0].issues}
    after = repair(report, titles)
    assert after.domains[0].score == 100 and after.domains[0].grade == "A"
    assert after.domains[1].score == report.domains[1].score
    high = {str(f.title) for f in report.domains[0].issues if f.severity is Severity.HIGH}
    weights = sum(f.severity.weight for f in report.domains[0].issues if str(f.title) not in high)
    assert repair(report, high).domains[0].score == 100 - weights
    assert report.to_dict() == before


def test_the_report_shows_where_the_repairs_lead():
    move = report_view(sample())["moves"]
    assert [m["domain"] for m in move] == ["weak.example"]
    assert move[0]["now"].score < move[0]["major"].score < move[0]["all"].score == 100


# --- Accepted risks -----------------------------------------------------------


def test_an_accepted_risk_stays_in_the_score_and_leaves_the_plan():
    report = sample()
    score = report.domains[0].score
    assert "No security.txt" in {str(g["title"]) for g in report_view(report)["plan_minor"]}
    apply(report, parse(ENTRY), date(2027, 1, 1))
    view = report_view(report)
    assert "No security.txt" not in {str(g["title"]) for g in view["plan_minor"]}
    assert report.domains[0].score == score and view["tally"]["accepted"] == 1
    html = render_html(report)
    assert "Reports arrive by phone" in html and "is-low accepted" in html
    assert "Reports arrive by phone" in render_markdown(report)
    row = next(r for r in csv.DictReader(io.StringIO(render_csv(report))) if r["status"] == "accepted")
    assert (row["accepted_by"], row["accepted_until"]) == ("IT", "2027-06-30")
    assert json.loads(render_json(report))["accepted_risks"][0]["status"] == "active"


def test_an_accepted_risk_expires():
    report = sample()
    issue = next(f for f in report.domains[0].issues if f.title == "No security.txt")
    apply(report, parse(ENTRY), date(2027, 6, 30))
    assert acceptance(report, "weak.example", issue)
    apply(report, parse(ENTRY), date(2027, 7, 1))
    assert not acceptance(report, "weak.example", issue) and report.accepted[0].status == "expired"
    assert "The issue counts again" in render_html(report)


def test_an_entry_without_an_issue_is_pointed_out():
    report = sample()
    apply(report, parse(ENTRY.replace("weak.example", "example.com")), date(2027, 1, 1))
    assert report.accepted[0].status == "unused" and "This entry can go" in render_html(report)


def test_an_entry_is_only_unused_when_its_check_ran():
    entries = parse(ENTRY.replace("weak.example", "other.example") + ENTRY.replace("weak.example", "down.example"))
    down = scan_domain("down.example", FakeTransport(tls_result=TransportError("refused")))
    report = ScanReport([down], "test")
    apply(report, entries, date(2027, 1, 1))
    assert [(a.domain, a.status) for a in report.accepted] == [("down.example", "unknown")]
    assert "Could not be checked in this scan" in render_html(report)
    assert "This entry can go" not in render_html(report) + render_markdown(report)


def test_entries_can_cover_every_domain_and_name_the_issue_in_spanish():
    entry = parse(ENTRY.replace("weak.example", "*").replace("No security.txt", "no hay security.txt"))[0]
    assert entry.domain == "*" and entry.issue == "No security.txt"


@pytest.mark.parametrize(
    "text, message",
    [
        ("[[accepted", "not valid TOML"),
        ("accepted = 3", "under its own"),
        ("domain = 'x.example'", "under its own"),
        (ENTRY.replace('owner = "IT"\n', ""), "needs: owner"),
        (ENTRY.replace('"IT"', '" "'), "needs: owner"),
        (ENTRY + 'note = "x"\n', "unknown fields: note"),
        (ENTRY.replace("2027-06-30", '"soon"'), "write the end date"),
        (ENTRY.replace("No security.txt", "No securty.txt"), "Did you mean “No security.txt”?"),
        (ENTRY.replace("No security.txt", "zzz"), "there is no issue called"),
        (ENTRY.replace("weak.example", "not a domain"), "not a valid domain"),
    ],
)
def test_wrong_entries_say_what_to_correct(text, message):
    with pytest.raises(InvalidAcceptance, match=message.replace("?", r"\?")):
        parse(text)


def test_cli_accepted_risks_do_not_fail_the_gate(tmp_path, monkeypatch, capsys):
    import torreon.scanner as scanner

    monkeypatch.setattr(scanner, "LiveTransport", lambda: bad_site("weak.example"))
    severe = [str(f.title) for f in scan_domain("weak.example", bad_site()).issues if f.severity is Severity.HIGH]
    entries = [ENTRY.replace("No security.txt", t).replace("2027", "2999") for t in severe]
    file = tmp_path / "accepted.toml"
    run = ["scan", "weak.example", "--quiet", "--fail-on", "high", "--accepted", str(file)]
    file.write_text("".join(entries), encoding="utf-8")
    assert main(run) == 0
    file.write_text("".join(entries[1:]), encoding="utf-8")
    assert main(run) == 2
    file.write_text(entries[0].replace("2999", "2001"), encoding="utf-8")
    assert main(run) == 2
    assert "expired and count again" in capsys.readouterr().out
    file.write_text("[[accepted", encoding="utf-8")
    assert main(run) == 1
    assert main([*run[:-1], str(tmp_path / "missing.toml")]) == 1


# --- Regulations --------------------------------------------------------------


@pytest.mark.parametrize("norm", NORMS)
def test_every_check_has_a_place_in_each_regulation(norm):
    assert set(NORM_CHECKS[norm]) == {c.id for c in REGISTRY}
    assert {k for keys in NORM_CHECKS[norm].values() for k in keys} == set(NORMS[norm])


def test_regulations_are_only_cited_on_request():
    f = scan_domain("weak.example", bad_site()).issues[0]
    assert {c.framework for c in describe(f.check_id, f.controls, [])} == {"ISO 27001", "NIST CSF 2.0", "CIS v8"}
    assert {"BCRA", "DA 641/2021"} <= {c.framework for c in describe(f.check_id, f.controls, ["ar"])}
    assert "BCRA" not in render_html(sample()) and "BCRA" not in render_json(sample())
    html = render_html(sample(), norms=["ar"])
    assert "BCRA" in html and "does not mean that the regulation is met" in html
    assert set(json.loads(render_json(sample(), ["ar"]))["domains"][0]["findings"][0]["controls"]) <= set(catalog(["ar"]))


# --- Smaller things fixed on the way -------------------------------------------


def test_dmarc_is_inherited_from_the_parent_domain():
    t = good_site("shop.example.com")
    t.txt_records.pop("_dmarc.shop.example.com", None)
    t.txt_records["_dmarc.example.com"] = ["v=DMARC1; p=reject"]
    found = dmarc(ScanContext("shop.example.com", t))
    assert [f.passed for f in found] == [True] and "Inherited from example.com" in found[0].evidence
    t.txt_records["_dmarc.example.com"] = ["v=DMARC1; p=reject; sp=none"]
    assert [str(f.title) for f in dmarc(ScanContext("shop.example.com", t))] == ["DMARC is monitoring only (p=none)"]


def test_csv_cells_cannot_become_formulas():
    t = good_site()
    page = t.pages["https://example.com/"]
    t.pages["https://example.com/"] = HTTPResponse(
        page.url, 200, {**page.headers, "permissions-policy": "=cmd|x"}, page.set_cookies
    )
    t.pages["https://example.com/.well-known/security.txt"] = HTTPResponse("", 404, {})
    r = ScanReport([scan_domain("example.com", t)], "test")
    apply(r, parse(ENTRY.replace("weak.example", "example.com").replace("Reports", "=Reports")), date(2027, 1, 1))
    assert "'=cmd|x" in render_csv(r) and "'=Reports" in render_csv(r)
    for row in csv.reader(io.StringIO(render_csv(r))):
        assert not any(cell[:1] in "=+-@" for cell in row if cell)


def test_reports_say_which_text_was_cited_and_that_nobody_reviewed_it():
    html, md = render_html(sample(), norms=["ar"]), render_markdown(sample(), norms=["ar"])
    for text in (html, md):
        assert "The regulations were read on 2026-12-29, and no legal or audit professional has reviewed" in text
        assert "Comunicación “A” 8401" in text and "Decisión Administrativa 641/2021" in text
    cited = json.loads(render_json(sample(), ["ar"]))["regulations"]
    assert [c["name"] for c in cited] == ["BCRA", "DA 641/2021"]
    assert all(c["read_on"] == "2026-12-29" and c["mapping_reviewed_by"] is None for c in cited)


def test_reports_without_regulations_do_not_mention_them():
    assert "The regulations were read on" not in render_html(sample()) + render_markdown(sample())
    assert "regulations" not in json.loads(render_json(sample()))
