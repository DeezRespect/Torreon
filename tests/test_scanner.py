from __future__ import annotations

import pytest

from conftest import FakeTransport, bad_site, good_site, tls_info
from torreon.models import ScanReport, Severity
from torreon.net import HTTPResponse, TransportError
from torreon.scanner import InvalidDomain, normalize, scan, scan_domain


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("example.com", "example.com"),
        ("https://Example.COM/path?q=1#x", "example.com"),
        ("http://user@www.example.com:8080/", "www.example.com"),
        ("example.com.", "example.com"),
        ("bücher.de", "xn--bcher-kva.de"),
    ],
)
def test_normalize(raw, expected):
    assert normalize(raw) == expected


@pytest.mark.parametrize("raw", ["", "localhost", "not a domain", "-bad.com", "a..b.com", "http://"])
def test_normalize_rejects(raw):
    with pytest.raises(InvalidDomain):
        normalize(raw)


def test_well_configured_site_gets_an_a(good):
    r = scan_domain("example.com", good)
    assert r.issues == []
    assert r.grade == "A" and r.score == 100
    assert len(r.passed) >= 12
    assert r.errors == []


def test_weak_site_gets_an_f_and_is_ranked_by_severity(bad):
    r = scan_domain("weak.example", bad)
    assert r.grade == "F"
    ranks = [f.severity.rank for f in r.issues]
    assert ranks == sorted(ranks)
    ids = {f.check_id for f in r.issues}
    assert {"TRN-002", "TRN-003", "TRN-004", "TRN-005", "HDR-001", "DSC-001", "EML-001", "EML-002"} <= ids


def test_critical_issue_caps_score():
    t = good_site()
    t.tls_result = tls_info(days_left=-3)
    r = scan_domain("example.com", t)
    assert r.count(Severity.CRITICAL) == 1
    assert r.score <= 59 and r.grade == "F"


def test_each_resource_is_fetched_once(good):
    scan_domain("example.com", good)
    assert good.calls.count("tls:example.com") == 1
    assert good.calls.count("get:https://example.com/") == 1
    assert good.calls.count("mx:example.com") == 1


def test_silent_host_gets_no_score_and_no_web_findings():
    r = scan_domain("down.example", FakeTransport(tls_result=TransportError("connection refused")))
    assert not r.answered and r.score is None and r.grade is None
    assert {f.check_id[:3] for f in r.findings} == {"EML"}  # DNS still says something about the domain
    assert any("connection refused" in e for e in r.errors)


def test_https_is_only_reported_missing_when_the_site_answers_on_http():
    t = FakeTransport(tls_result=TransportError("connection refused"))
    t.pages["http://plain.example/"] = HTTPResponse("http://plain.example/", 200, {})
    r = scan_domain("plain.example", t)
    assert r.answered and r.score is not None
    assert {"HTTPS not available", "HTTP does not redirect to HTTPS"} <= {f.title for f in r.issues}


def test_security_txt_that_cannot_be_fetched_is_not_an_issue(good):
    url = "https://example.com/.well-known/security.txt"
    good.pages.pop(url)
    assert "GOV-001" not in {f.check_id for f in scan_domain("example.com", good).findings}
    good.pages[url] = HTTPResponse(url, 404, {})
    assert "HTTP 404" in next(f for f in scan_domain("example.com", good).issues if f.check_id == "GOV-001").evidence


@pytest.mark.parametrize("only, score", [({"email"}, 90), ({"cookies"}, None), ({"headers"}, None)])
def test_partial_scans_are_graded_only_when_something_was_seen(only, score):
    r = scan_domain("down.example", FakeTransport(tls_result=TransportError("refused")), only)
    assert r.score == score


def test_average_leaves_out_domains_without_a_score(good):
    down = scan_domain("down.example", FakeTransport(tls_result=TransportError("refused")))
    assert ScanReport([scan_domain("example.com", good), down], tool_version="t").average_score == 100
    assert ScanReport([down], tool_version="t").average_score is None


def test_broken_check_does_not_abort_scan(monkeypatch, good):
    from torreon.checks import base

    def boom(ctx):
        raise RuntimeError("bug")

    spec = base.CheckSpec("ZZZ-999", "boom", base.Category.GOVERNANCE, boom, "")
    monkeypatch.setattr(base, "REGISTRY", [*base.REGISTRY, spec])
    import torreon.scanner as scanner

    monkeypatch.setattr(scanner, "REGISTRY", base.REGISTRY)
    r = scan_domain("example.com", good)
    assert any("ZZZ-999 crashed" in e for e in r.errors)
    assert r.passed


def test_only_filter_by_id_and_category(good):
    r = scan_domain("example.com", good, only={"TRN-001"})
    assert {f.check_id for f in r.findings} == {"TRN-001"}
    r = scan_domain("example.com", good, only={"email"})
    assert {f.check_id[:3] for f in r.findings} == {"EML"}


def test_scan_many_preserves_order_and_dedupes():
    class Multi:
        def __init__(self):
            self.sites = {"example.com": good_site("example.com"), "weak.example": bad_site("weak.example")}

        def _t(self, host):
            return self.sites[host]

        def tls(self, host, port=443):
            return self._t(host).tls(host)

        def get(self, url):
            host = url.split("/")[2]
            return self._t(host).get(url)

        def txt(self, name):
            host = name.removeprefix("_dmarc.")
            return self._t(host).txt(name)

        def mx(self, name):
            return self._t(name).mx(name)

    report = scan(["weak.example", "https://example.com", "example.com"], transport=Multi(), workers=2)
    assert [d.domain for d in report.domains] == ["weak.example", "example.com"]
    assert report.average_score == round((report.domains[0].score + 100) / 2)
