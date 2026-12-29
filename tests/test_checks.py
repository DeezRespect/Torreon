from __future__ import annotations

import pytest

from conftest import good_site, tls_info
from torreon.models import Severity
from torreon.net import HTTPResponse
from torreon.scanner import scan_domain


def issues(t, check_id):
    return [f for f in scan_domain("example.com", t, only={check_id}).issues]


def with_headers(**overrides):
    t = good_site()
    page = t.pages["https://example.com/"]
    headers = dict(page.headers)
    for k, v in overrides.items():
        key = k.replace("_", "-")
        if v is None:
            headers.pop(key, None)
        else:
            headers[key] = v
    t.pages["https://example.com/"] = HTTPResponse(page.url, 200, headers, page.set_cookies)
    return t


# --- transport -------------------------------------------------------------
@pytest.mark.parametrize("days, sev", [(-1, Severity.CRITICAL), (5, Severity.HIGH), (20, Severity.MEDIUM)])
def test_expiry_thresholds(days, sev):
    t = good_site()
    t.tls_result = tls_info(days_left=days)
    [f] = issues(t, "TRN-002")
    assert f.severity is sev


def test_hostname_mismatch_and_untrusted_chain():
    t = good_site()
    t.tls_result = tls_info(hostname_valid=False, chain_valid=True, verify_error="Hostname mismatch")
    assert issues(t, "TRN-001")[0].severity is Severity.HIGH
    t.tls_result = tls_info(chain_valid=False, verify_error="self-signed certificate")
    assert issues(t, "TRN-001")[0].severity is Severity.CRITICAL


def test_old_protocol_flagged():
    t = good_site()
    t.tls_result = tls_info(protocol="TLSv1")
    assert issues(t, "TRN-003")[0].severity is Severity.HIGH


def test_http_without_redirect_is_high():
    t = good_site()
    t.pages["http://example.com/"] = HTTPResponse("http://example.com/", 200, {})
    assert issues(t, "TRN-004")[0].severity is Severity.HIGH


def test_closed_port_80_passes():
    t = good_site()
    del t.pages["http://example.com/"]
    assert issues(t, "TRN-004") == []


def test_hsts_short_max_age_is_low():
    t = with_headers(strict_transport_security="max-age=3600")
    assert issues(t, "TRN-005")[0].severity is Severity.LOW


def test_https_redirect_chain_is_followed():
    t = good_site()
    final = t.pages["https://example.com/"]
    t.pages["https://example.com/"] = HTTPResponse("https://example.com/", 301, {}, location="/home")
    t.pages["https://example.com/home"] = final
    assert issues(t, "TRN-005") == []


# --- headers ---------------------------------------------------------------
def test_missing_csp_is_medium():
    assert issues(with_headers(content_security_policy=None), "HDR-001")[0].severity is Severity.MEDIUM


def test_unsafe_inline_is_low():
    t = with_headers(content_security_policy="default-src 'self'; script-src 'self' 'unsafe-inline'")
    assert issues(t, "HDR-001")[0].severity is Severity.LOW


def test_frame_protection_via_xfo():
    t = with_headers(content_security_policy="default-src 'self'", x_frame_options="DENY")
    assert issues(t, "HDR-002") == []


def test_cookie_flags():
    t = good_site()
    page = t.pages["https://example.com/"]
    t.pages["https://example.com/"] = HTTPResponse(page.url, 200, page.headers, ("a=1", "b=2; Secure; HttpOnly"))
    titles = {f.title for f in issues(t, "CKE-001")}
    assert titles == {"Cookies without the Secure flag", "Cookies readable by JavaScript", "Cookies without SameSite"}


def test_version_disclosure():
    t = with_headers(server="nginx/1.18.0", x_powered_by="Express")
    [f] = issues(t, "DSC-001")
    assert "nginx/1.18.0" in f.evidence and "Express" in f.evidence


# --- email -----------------------------------------------------------------
@pytest.mark.parametrize(
    "record, sev",
    [("v=spf1 +all", Severity.HIGH), ("v=spf1 ?all", Severity.MEDIUM), ("v=spf1 include:x.com", Severity.LOW)],
)
def test_spf_qualifiers(record, sev):
    t = good_site()
    t.txt_records["example.com"] = [record]
    assert issues(t, "EML-001")[0].severity is sev


def test_spf_include_named_all_is_not_mistaken_for_all_mechanism():
    t = good_site()
    t.txt_records["example.com"] = ["v=spf1 include:allmail.example -all"]
    assert issues(t, "EML-001") == []


def test_multiple_spf_records():
    t = good_site()
    t.txt_records["example.com"] = ["v=spf1 -all", "v=spf1 include:x -all"]
    assert issues(t, "EML-001")[0].title == "Multiple SPF records"


def test_dmarc_missing_is_high_when_domain_receives_mail():
    t = good_site()
    t.txt_records.pop("_dmarc.example.com")
    assert issues(t, "EML-002")[0].severity is Severity.HIGH
    t.mx_records["example.com"] = []
    assert issues(t, "EML-002")[0].severity is Severity.MEDIUM


def test_dmarc_monitoring_only_and_no_rua():
    t = good_site()
    t.txt_records["_dmarc.example.com"] = ["v=DMARC1; p=none"]
    titles = {f.title for f in issues(t, "EML-002")}
    assert titles == {"DMARC is monitoring only (p=none)", "DMARC has no reporting address"}


# --- governance ------------------------------------------------------------
def test_security_txt_missing_and_expired():
    t = good_site()
    t.pages["https://example.com/.well-known/security.txt"] = HTTPResponse("", 404, {})
    assert issues(t, "GOV-001")[0].title == "No security.txt"
    t.pages["https://example.com/.well-known/security.txt"] = HTTPResponse(
        "", 200, {}, body="Contact: mailto:a@b.c\nExpires: 2001-01-01T00:00:00Z"
    )
    assert issues(t, "GOV-001")[0].title == "security.txt has expired"
