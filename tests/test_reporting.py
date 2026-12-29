from __future__ import annotations

import csv
import io
import json
import re

from conftest import FakeTransport, bad_site, good_site, tls_info
from torreon.checks import REGISTRY
from torreon.cli import main
from torreon.compare import compare
from torreon.controls import CATALOG
from torreon.models import ScanReport
from torreon.net import HTTPResponse, TransportError
from torreon.reporting import render_csv, render_html, render_json, render_markdown
from torreon.scanner import scan_domain


def sample() -> ScanReport:
    return ScanReport(
        [scan_domain("weak.example", bad_site()), scan_domain("example.com", good_site())],
        tool_version="test",
        organization="ACME <Corp>",
    )


def test_json_roundtrip():
    data = json.loads(render_json(sample()))
    assert data["tool"] == "torreon"
    assert [d["domain"] for d in data["domains"]] == ["weak.example", "example.com"]
    assert data["totals"]["high"] >= 3


def test_html_is_self_contained_and_escaped():
    html = render_html(sample())
    assert "<script" not in html.lower()
    assert "ACME &lt;Corp&gt;" in html
    assert "What to fix, in order" in html and "ISO 27001" in html
    assert "http://" not in html.split("<body>")[0]  # no external assets in <head>


def test_markdown_and_csv():
    md = render_markdown(sample())
    assert "| weak.example |" in md and "## example.com" in md
    rows = list(csv.DictReader(io.StringIO(render_csv(sample()))))
    assert {r["status"] for r in rows} == {"pass", "issue"}
    assert all(r["controls"] for r in rows)


def test_every_check_maps_only_to_known_controls():
    for spec in REGISTRY:
        for d in (good_site(), bad_site()):
            domain = "example.com" if d.pages.get("https://example.com/") else "weak.example"
            for f in spec.fn(__import__("torreon.checks", fromlist=["ScanContext"]).ScanContext(domain, d)):
                assert f.controls, f"{f.check_id} has no controls"
                assert set(f.controls) <= CATALOG.keys()


def test_cli_rejects_bad_domain(capsys):
    assert main(["scan", "not a domain"]) == 1


def test_cli_lists_checks(capsys):
    assert main(["checks"]) == 0
    assert "TRN-001" in capsys.readouterr().out


def test_cli_scan_end_to_end(tmp_path, monkeypatch):
    import torreon.scanner as scanner

    monkeypatch.setattr(scanner, "LiveTransport", lambda: bad_site("weak.example"))
    targets = tmp_path / "domains.txt"
    targets.write_text("# demo\nhttps://weak.example/login\n", encoding="utf-8")
    out = tmp_path / "out"
    code = main(
        [
            "scan",
            "-f",
            str(targets),
            "--org",
            "Demo",
            "--html",
            str(out / "r.html"),
            "--json",
            str(out / "r.json"),
            "--md",
            str(out / "r.md"),
            "--csv",
            str(out / "r.csv"),
            "--fail-on",
            "high",
        ]
    )
    assert code == 2  # high issues present
    assert all((out / n).stat().st_size > 0 for n in ("r.html", "r.json", "r.md", "r.csv"))


def test_cli_fail_on_never_returns_zero(monkeypatch):
    import torreon.scanner as scanner

    monkeypatch.setattr(scanner, "LiveTransport", lambda: bad_site("weak.example"))
    assert main(["scan", "weak.example", "--quiet"]) == 0


def test_cli_requires_targets():
    assert main(["scan"]) == 1


def test_every_format_agrees_on_a_silent_domain():
    r = ScanReport([scan_domain("down.example", FakeTransport(tls_result=TransportError("refused")))], tool_version="test")
    data = json.loads(render_json(r))
    assert data["average_score"] is None
    assert data["domains"][0]["score"] is None and data["domains"][0]["grade"] is None and data["domains"][0]["answered"] is False
    md = render_markdown(r)
    assert "| down.example | **none** |  |" in md and "## down.example: no grade" in md and "did not answer" in md
    assert "No grade" in render_html(r)
    assert "TRN-" not in render_csv(r)


def test_a_silent_domain_fails_the_gate(monkeypatch, capsys):
    import torreon.scanner as scanner

    monkeypatch.setattr(scanner, "LiveTransport", lambda: FakeTransport(tls_result=TransportError("refused")))
    assert main(["scan", "down.example", "--quiet", "--fail-on", "critical"]) == 2
    assert "Could not assess down.example" in capsys.readouterr().err
    assert main(["scan", "down.example", "--quiet"]) == 0


def test_cli_serve_starts_and_reports_a_busy_port(monkeypatch, capsys):
    from torreon.web import Server

    monkeypatch.setattr(Server, "serve_forever", lambda self: (_ for _ in ()).throw(KeyboardInterrupt))
    assert main(["serve", "--port", "0", "--no-browser"]) == 0
    assert "http://127.0.0.1:" in capsys.readouterr().out
    taken = Server(0)
    try:
        assert main(["serve", "--port", str(taken.port), "--no-browser"]) == 1
        assert "--port" in capsys.readouterr().err
    finally:
        taken.server_close()


def one(transport, domain="example.com", only=None) -> str:
    return render_html(ScanReport([scan_domain(domain, transport, only)], tool_version="test"))


def test_html_makes_no_external_requests():
    html = render_html(sample())
    assert re.findall(r'(?:src|srcset)\s*=\s*"|@import|<link', html) == []
    assert all(u.startswith("data:font/woff2") for u in re.findall(r"url\(([^)]{0,30})", html))


def test_html_escapes_text_sent_by_the_scanned_server():
    t = good_site()
    page = t.pages["https://example.com/"]
    payload = "<img src=x onerror=alert(1)>/1.0"
    t.pages["https://example.com/"] = HTTPResponse(page.url, 200, {**page.headers, "server": payload}, page.set_cookies)
    html = one(t)
    assert "<img" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


def test_html_links_resolve_and_ids_are_unique():
    html = render_html(sample())
    ids = re.findall(r'\sid="([^"]+)"', html)
    assert len(ids) == len(set(ids))
    assert set(re.findall(r'href="#([^"]+)"', html)) <= set(ids)


def test_html_headline_follows_the_worst_severity():
    t = good_site()
    assert "<h1>No issues found on 1 domain</h1>" in one(t)
    t.tls_result = tls_info(days_left=-3)
    html = one(t)
    assert "<h1>1 critical issue on example.com</h1>" in html
    assert "A critical issue caps the score at 59." in html


def test_html_does_not_present_missing_results_as_passed():
    html = one(FakeTransport(tls_result=TransportError("connection refused")), "down.example")
    assert "requests failed" in html and "connection refused" in html
    assert html.count('class="block is-unknown" title') >= 11


def test_html_handles_an_empty_report():
    assert "No domains were assessed" in render_html(ScanReport([], tool_version="test"))


HOSTILE = (
    '<script>alert(1)</script>,"x"\r\n=cmd|calc\n| a | b |\n# Fake title\n'
    "[click](javascript:alert(1)) ![i](https://evil.example/p.png) \x1b[31mRED\x1b[0m [red]markup[/red]"
)


def hostile_report() -> ScanReport:
    """A server that puts markup, line breaks and terminal codes everywhere it can."""
    t = good_site()
    home = "https://example.com/"
    headers = dict.fromkeys(("x-frame-options", "permissions-policy", "referrer-policy"), HOSTILE)
    headers |= {"server": f"nginx/1.0 {HOSTILE}", "content-security-policy": f"script-src 'unsafe-inline' {HOSTILE}"}
    headers["strict-transport-security"] = f"max-age=1; {HOSTILE}"
    t.pages[home] = HTTPResponse(home, 200, headers, (f"{HOSTILE}=1",))
    t.txt_records["example.com"] = [f"v=spf1 {HOSTILE} +all"]
    t.txt_records["_dmarc.example.com"] = [f"v=DMARC1; p=none; {HOSTILE}"]
    before = ScanReport([scan_domain("example.com", t)], "test")
    after = ScanReport([scan_domain("example.com", t)], "test", organization=HOSTILE)
    compare(after, before)
    assert any("alert(1)" in f.evidence for f in after.domains[0].issues)
    return after


def test_hostile_values_stay_text_in_html():
    page = render_html(hostile_report())
    assert "<script" not in page and "<img" not in page
    assert not re.search(r'(?:href|src)="(?:javascript|https://evil)', page)


def test_hostile_values_stay_text_in_markdown():
    text = render_markdown(hostile_report())
    unescaped = re.sub(r"\\.", "", text)  # what is left after the escaped characters
    assert not re.search(r"<\w|\]\(|!\[", unescaped)
    assert not any(line.startswith(("# Fake", "| a", "=cmd")) for line in text.splitlines())
    assert "\x1b" not in text
    assert "alert(1)" in text  # it is shown, not hidden


def test_hostile_values_stay_in_their_csv_cell():
    text = render_csv(hostile_report())
    rows = list(csv.reader(io.StringIO(text)))
    assert len({len(r) for r in rows}) == 1 and len(rows) == len(text.splitlines())
    assert "\x1b" not in text and not any(c[:1] in "=+-@" for r in rows for c in r if c)


def test_markdown_keeps_the_placeholders_of_a_recommendation():
    text = render_markdown(ScanReport([scan_domain("weak.example", bad_site())], "test"))
    assert "<domain>" in re.sub(r"\\(.)", r"\1", text) and "<domain>" not in text


def test_the_limits_of_the_grade_are_next_to_it():
    report = sample()
    note = "The grade only covers 16 checks made from outside. An A does not mean the site is secure, and this is not an audit."
    assert note in render_html(report).split('id="wall"')[0]
    assert note in render_markdown(report).split("\n## ")[0]
    assert "La nota solo cubre 16 chequeos" in render_markdown(report, "es")
    assert "The grade only covers 5 checks" in render_html(report, only={"transport"})
    assert "The grade only covers 5 checks" in render_markdown(report, only={"transport"})
    assert "The grade only covers 1 check made" in render_markdown(report, only={"HDR-001"})


def test_a_report_without_grades_has_no_note_about_them():
    report = ScanReport([scan_domain("gone.example", FakeTransport(tls_result=TransportError("no answer")))], tool_version="test")
    assert "The grade only covers" not in render_html(report) + render_markdown(report)
