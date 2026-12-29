"""Two scans side by side: what counts as fixed, new, worse or unverified."""

from __future__ import annotations

import csv
import io
import json
from datetime import timedelta

import pytest

from conftest import GOOD_HEADERS, NOW, FakeTransport, bad_site, good_site, tls_info
from torreon.checks import REGISTRY
from torreon.cli import main
from torreon.compare import HIDDEN_BY, INDEPENDENT, MAX_POINTS, STATUSES, compare
from torreon.i18n import Msg, _, language, restore
from torreon.models import ScanReport, Severity
from torreon.net import HTTPResponse, TransportError
from torreon.reporting import render_csv, render_html, render_json, render_markdown
from torreon.saved import InvalidReport, load
from torreon.scanner import scan_domain
from torreon.titles import ISSUES
from torreon.ui.view import report_view, since, trend

HOME = "https://example.com/"


def scanned(days_ago: int = 0, only=None, version: str = "test", **sites: FakeTransport) -> ScanReport:
    when = NOW - timedelta(days=days_ago)
    names = {"example": "example.com", "weak": "weak.example", "down": "down.example"}
    return ScanReport([scan_domain(names[k], t, only, when) for k, t in sites.items()], version, when)


def silent() -> FakeTransport:
    return FakeTransport(tls_result=TransportError("refused"))


def without(*headers: str, cookies: tuple[str, ...] = ()) -> FakeTransport:
    t = good_site()
    t.pages[HOME] = HTTPResponse(HOME, 200, {k: v for k, v in GOOD_HEADERS.items() if k not in headers}, cookies)
    return t


def changed(before: ScanReport, after: ScanReport, only=None) -> dict[str, str]:
    compare(after, before, only)
    assert after.comparison
    return {str(c.title): c.status for c in after.comparison.changes}


def test_an_issue_is_fixed_only_when_its_check_ran_again():
    before = scanned(9, example=without("content-security-policy"))
    after = scanned(example=good_site())
    assert changed(before, after) == {
        "Content Security Policy missing": "fixed",
        "Site can be embedded in third-party frames": "fixed",
    }
    change = after.comparison.changes[0]
    assert change.seen and change.seen.passed and "default-src" in change.seen.evidence  # the evidence, not a promise


def test_a_site_that_stops_answering_fixes_nothing():
    before = scanned(9, example=bad_site("example.com"))
    after = scanned(example=silent())
    status = changed(before, after)
    web = {t for t in status if not ISSUES[t].startswith("EML")}
    assert web and {status[t] for t in web} == {"unverified"}
    assert "fixed" not in render_csv(after).split("\n", 1)[1].replace("not fixed", "")
    rows = [r for r in csv.DictReader(io.StringIO(render_csv(after))) if r["status"] == "unverified"]
    assert {r["title"] for r in rows} == web  # a risk register must not lose them


def test_one_bad_day_does_not_erase_what_was_known():
    down = scanned(5, weak=silent())
    compare(down, scanned(9, weak=bad_site()))
    assert not {f.check_id for f in down.domains[0].carried} & down.domains[0].ran
    down = load(render_json(down))
    still = changed(down, scanned(weak=bad_site()))
    assert set(still.values()) == {"same", "worse"}  # the certificate is closer to its end; nothing is "first"
    after = scanned(weak=good_site("weak.example"))
    assert set(changed(down, after).values()) == {"fixed"} and after.domains[0].carried == []
    assert ("visit", "weak.example") in after.comparison.stopped


def test_one_failed_lookup_is_unverified_and_not_fixed():
    class Flaky(FakeTransport):
        def txt(self, name):
            raise TransportError("SERVFAIL")

    broken = good_site()
    broken.txt_records.clear()
    flaky = good_site()
    flaky.__class__ = Flaky
    assert set(changed(scanned(1, example=broken), scanned(example=flaky)).values()) == {"unverified"}


def test_a_lesser_degree_of_the_same_problem_is_an_improvement():
    none, monitor = good_site(), good_site()
    del none.txt_records["_dmarc.example.com"]
    monitor.txt_records["_dmarc.example.com"] = ["v=DMARC1; p=none; rua=mailto:a@example.com"]
    assert changed(scanned(1, example=none), scanned(example=monitor)) == {"DMARC is monitoring only (p=none)": "better"}
    assert changed(scanned(1, example=monitor), scanned(example=none)) == {"No DMARC record": "worse"}


def test_a_certificate_that_gets_closer_to_expiry_is_worse():
    soon = good_site()
    soon.tls_result = tls_info(days_left=5)
    assert changed(scanned(20, example=soon), scanned(example=soon)) == {"Certificate expires in less than 14 days": "worse"}
    assert changed(scanned(60, example=soon), scanned(example=soon)) == {"Certificate expires in less than 14 days": "new"}


def test_each_cookie_issue_is_followed_on_its_own():
    before = scanned(1, example=without(cookies=("id=1",)))
    after = scanned(example=without(cookies=("id=1; Secure",)))
    assert changed(before, after) == {
        "Cookies without the Secure flag": "fixed",
        "Cookies readable by JavaScript": "same",
        "Cookies without SameSite": "same",
    }
    assert "The check ran again and did not find it." in render_html(after)


def test_an_issue_hidden_by_another_one_is_not_called_new_or_fixed():
    title = "DMARC has no reporting address"
    none, monitor = good_site(), good_site()
    del none.txt_records["_dmarc.example.com"]
    monitor.txt_records["_dmarc.example.com"] = ["v=DMARC1; p=none"]
    assert changed(scanned(1, example=none), scanned(example=monitor))[title] == "first"
    assert changed(scanned(1, example=monitor), scanned(example=none))[title] == "unverified"
    assert set(HIDDEN_BY) | set(HIDDEN_BY.values()) | INDEPENDENT <= set(ISSUES)


def test_domains_that_come_and_go():
    after = scanned(weak=bad_site())
    assert set(changed(scanned(1, example=good_site()), after).values()) == {"first"}
    assert after.comparison.missing == ["example.com"]
    assert "Not scanned this time: example.com." in render_html(after)


def test_checks_left_out_on_purpose_are_not_compared():
    after = scanned(only={"email"}, weak=bad_site())
    status = changed(scanned(1, weak=bad_site()), after, {"email"})
    assert set(status.values()) == {"same"} and {ISSUES[t][:3] for t in status} == {"EML"}


def test_averages_only_use_domains_graded_both_times():
    before = scanned(1, example=without("x-content-type-options"), down=bad_site("down.example"))
    after = scanned(example=good_site(), down=silent())
    compare(after, before)
    assert after.comparison.averages(after) == (98, 100, 1)
    assert "On the 1 domain graded both times, the average went from 98 to 100." in trend(after)


def test_cases_that_stopped_and_opened():
    framed = without("content-security-policy", cookies=("id=1; Secure; HttpOnly; SameSite=Lax",))
    after = scanned(example=good_site())
    compare(after, scanned(1, example=framed))
    assert after.comparison.stopped == [("frame", "example.com")] and after.comparison.opened == []
    back = scanned(example=framed)
    compare(back, after)
    assert back.comparison.opened == [("frame", "example.com")]
    assert "Now possible:" in render_html(back) and "No longer possible:" in render_html(after)


def test_the_wall_shows_what_changed():
    after = scanned(example=without("referrer-policy", cookies=("id=1; Secure; HttpOnly; SameSite=Lax",)))
    before = scanned(1, example=without("x-content-type-options", cookies=("id=1; Secure; HttpOnly; SameSite=Lax",)))
    compare(after, before)
    view = report_view(after)
    cells = {c.check_id: c for c in view["rows"][0].cells}
    assert cells["HDR-003"].state == "fixed" and cells["HDR-004"].fresh and not cells["HDR-001"].fresh
    assert view["rows"][0].before is None  # one fixed and one new leave the same score
    assert view["tally"]["passed"] == 15
    assert since(after).endswith(": 1 fixed, 1 new.")


def test_nothing_changed_is_said_plainly():
    after = scanned(weak=bad_site())
    compare(after, scanned(3, weak=bad_site()))
    assert set(after.comparison.counts) == set(STATUSES)
    # The certificate has the same date, so time alone can make it worse.
    after = scanned(example=good_site())
    compare(after, scanned(3, example=good_site()))
    assert "Nothing changed since" in render_html(after) and "Nothing changed since" in render_markdown(after)


# --- Saved reports ------------------------------------------------------------


def test_a_saved_report_is_read_back_whole_and_in_any_language():
    report = scanned(4, weak=bad_site(), example=good_site(), down=silent())
    again = load("\ufeff" + render_json(report))
    assert again.started_at == report.started_at
    for a, b in zip(report.domains, again.domains, strict=True):
        assert (a.domain, a.score, a.grade, a.answered, a.findings) == (b.domain, b.score, b.grade, b.answered, b.findings)
        with language("es"):
            for x, y in zip(a.findings, b.findings, strict=True):
                assert (_(x.title), _(x.evidence)) == (_(y.title), _(y.evidence))
            assert [_(e) for e in a.errors] == [_(e) for e in b.errors]


def test_restored_texts_never_change():
    m = restore("GET https://a.example/ failed: timed out")
    assert isinstance(m, Msg) and m == "GET https://a.example/ failed: timed out"
    with language("es"):
        assert _(m) == "Falló GET https://a.example/: se agotó el tiempo de espera"
    for text in ("", "v=spf1 -all", "{0}", "{name}", "Expires on {x} (3 days left).", "x" * 5000):
        assert restore(text) == text and _(restore(text)) == text


def test_history_grows_with_every_comparison():
    old = scanned(30, example=without("x-content-type-options"))
    middle = scanned(10, example=good_site())
    compare(middle, load(render_json(old)))
    last = scanned(example=good_site())
    compare(last, load(render_json(middle)))
    assert [p.average for p in last.history] == [98, 100]
    assert json.loads(render_json(last))["history"][0]["totals"]["low"] == 1
    html = render_html(last)
    assert html.count('class="stones"') == 3
    last.history = last.history * MAX_POINTS
    newer = scanned(example=good_site())
    compare(newer, last)
    assert len(newer.history) == MAX_POINTS


@pytest.mark.parametrize(
    "text, message",
    [
        ("", "not a JSON file"),
        ("[" * 100_000, "not a JSON file"),
        ("[]", "not a Torreon report"),
        ('{"tool": "other"}', "not a Torreon report"),
        ('{"tool": "torreon"}', "incomplete"),
        ('{"tool": "torreon", "version": "1", "started_at": "x", "domains": []}', "incomplete"),
        ('{"tool": "torreon", "version": "1", "started_at": "2026-01-01", "domains": [{"domain": "<b>"}]}', "incomplete"),
        ('{"tool": "torreon", "version": "1", "started_at": "2026-01-01", "domains": 3}', "incomplete"),
    ],
)
def test_other_files_are_refused(text, message):
    with pytest.raises(InvalidReport, match=message):
        load(text)


def test_a_hand_made_report_cannot_inject_anything():
    data = json.loads(render_json(scanned(1, weak=bad_site())))
    for f in data["domains"][0]["findings"]:
        f["title"] = "<script>alert(1)</script>"
        f["evidence"] = "=cmd|x <img src=x>"
    data["version"] = "<b>9</b>"
    after = scanned(weak=bad_site())
    compare(after, load(json.dumps(data)))
    html = render_html(after)
    assert "<script" not in html and "<img" not in html and "<b>9" not in html
    down = scanned(weak=silent())
    compare(down, load(json.dumps(data)))
    assert ",=cmd" not in render_csv(down) and "'=cmd" in render_csv(down)


def test_reports_from_version_1_0_can_be_compared():
    data = json.loads(render_json(scanned(1, weak=bad_site(), down=silent())))
    for key in ("accepted_risks", "history", "comparison", "scenarios"):
        del data[key]
    data["version"] = "1.0.0"
    after = scanned(weak=bad_site(), down=silent())
    compare(after, load(json.dumps(data)))
    assert set(after.comparison.counts) == set(STATUSES)
    assert "The earlier report was made with Torreon 1.0.0." in render_html(after)


# --- Command line -------------------------------------------------------------


@pytest.fixture
def site(monkeypatch):
    import torreon.scanner as scanner

    current: dict[str, FakeTransport] = {}
    monkeypatch.setattr(scanner, "LiveTransport", lambda: current["site"])
    return current


def test_cli_one_file_can_hold_the_history(site, tmp_path, capsys):
    file = str(tmp_path / "last.json")
    site["site"] = bad_site("example.com")
    assert main(["scan", "example.com", "-q", "--json", file]) == 0
    site["site"] = good_site()
    assert main(["scan", "example.com", "-q", "--compare", file, "--json", file, "--fail-on-new", "low"]) == 0
    out = capsys.readouterr().out
    assert "What changed since" in out and "Fixed" in out and "The score went from 0 to 100." in out.replace("\n", " ")
    data = json.loads((tmp_path / "last.json").read_text("utf-8"))
    assert data["comparison"]["counts"]["fixed"] == 16 and len(data["history"]) == 1


def test_cli_fails_only_on_new_issues(site, tmp_path, capsys):
    file = str(tmp_path / "last.json")
    site["site"] = without("x-content-type-options")
    main(["scan", "example.com", "-q", "--json", file])
    run = ["scan", "example.com", "-q", "--compare", file, "--fail-on-new"]
    assert main([*run, "low"]) == 0  # already known
    site["site"] = without("x-content-type-options", "content-security-policy")
    assert main([*run, "high"]) == 0 and main([*run, "medium"]) == 2
    site["site"] = silent()
    assert main([*run, "critical"]) == 2  # a site that is down is not good news
    capsys.readouterr()
    assert main(["scan", "example.com", "--fail-on-new", "high"]) == 1
    assert "needs an earlier report" in capsys.readouterr().err


def test_cli_compares_two_files_in_any_order(tmp_path, capsys):
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    old.write_text(render_json(scanned(9, weak=bad_site())), encoding="utf-8")
    new.write_text(render_json(scanned(weak=good_site("weak.example"))), encoding="utf-8")
    html = tmp_path / "out" / "r.html"
    for pair in ([old, new], [new, old]):
        assert main(["compare", *map(str, pair), "--quiet", "--html", str(html), "--lang", "es"]) == 0
        assert "16 corregidos" in capsys.readouterr().out
    assert "Qué cambió desde el" in html.read_text("utf-8")
    assert main(["compare", str(old), str(old)]) == 1
    assert main(["compare", str(old), str(tmp_path / "missing.json")]) == 1
    (tmp_path / "x.json").write_text("nope", encoding="utf-8")
    assert main(["compare", str(old), str(tmp_path / "x.json")]) == 1
    err = capsys.readouterr().err.replace("\n", "")
    assert "the same scan" in err and "Could not read" in err and "not a JSON file" in err


def test_every_check_can_be_followed():
    before = scanned(1, weak=bad_site())
    after = scanned(weak=good_site("weak.example"))
    status = changed(before, after)
    assert set(status.values()) == {"fixed"}
    assert {ISSUES[t] for t in status} == {c.id for c in REGISTRY} - {"TRN-001", "EML-003"}
    assert all(c.severity is not Severity.INFO for c in after.comparison.changes)
