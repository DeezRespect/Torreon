"""Shared fixtures: an in-memory transport so tests never touch the network."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import pytest

from torreon.i18n import Msg
from torreon.net import HTTPResponse, TLSInfo, TransportError

NOW = datetime.now(timezone.utc)


def tls_info(
    days_left: int = 200, protocol: str = "TLSv1.3", hostname_valid: bool = True, chain_valid: bool = True, verify_error: str = ""
) -> TLSInfo:
    return TLSInfo(
        protocol=protocol,
        cipher="TLS_AES_256_GCM_SHA384" if protocol == "TLSv1.3" else "ECDHE-RSA-AES128-SHA",
        not_after=NOW + timedelta(days=days_left),
        not_before=NOW - timedelta(days=60),
        issuer="Let's Encrypt",
        subject_cn="example.com",
        san=("example.com", "www.example.com"),
        hostname_valid=hostname_valid,
        chain_valid=chain_valid,
        verify_error=verify_error,
    )


GOOD_HEADERS = {
    "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
    "content-security-policy": "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'self'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "server": "nginx",
}


@dataclass
class FakeTransport:
    tls_result: TLSInfo | Exception | None = field(default_factory=tls_info)
    pages: dict[str, HTTPResponse | Exception] = field(default_factory=dict)
    txt_records: dict[str, list[str]] = field(default_factory=dict)
    mx_records: dict[str, list[str]] = field(default_factory=dict)
    calls: list[str] = field(default_factory=list)

    def tls(self, host: str, port: int = 443) -> TLSInfo:
        self.calls.append(f"tls:{host}")
        if isinstance(self.tls_result, Exception):
            raise self.tls_result
        if self.tls_result is None:
            raise TransportError("no tls")
        return self.tls_result

    def get(self, url: str) -> HTTPResponse:
        self.calls.append(f"get:{url}")
        page = self.pages.get(url)
        if page is None:
            raise TransportError(Msg("GET {target} failed: {reason}", target=url, reason=Msg("timed out")))
        if isinstance(page, Exception):
            raise page
        return page

    def txt(self, name: str) -> list[str]:
        self.calls.append(f"txt:{name}")
        return self.txt_records.get(name, [])

    def mx(self, name: str) -> list[str]:
        self.calls.append(f"mx:{name}")
        return self.mx_records.get(name, [])


def good_site(domain: str = "example.com") -> FakeTransport:
    return FakeTransport(
        pages={
            f"https://{domain}/": HTTPResponse(
                f"https://{domain}/", 200, dict(GOOD_HEADERS), ("sid=1; Secure; HttpOnly; SameSite=Lax",)
            ),
            f"http://{domain}/": HTTPResponse(f"http://{domain}/", 301, {}, location=f"https://{domain}/"),
            f"https://{domain}/.well-known/security.txt": HTTPResponse(
                "", 200, {}, body="Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n"
            ),
        },
        txt_records={
            domain: ["v=spf1 include:_spf.google.com -all"],
            f"_dmarc.{domain}": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        },
        mx_records={domain: ["aspmx.l.google.com"]},
    )


def bad_site(domain: str = "weak.example") -> FakeTransport:
    return FakeTransport(
        tls_result=tls_info(days_left=5, protocol="TLSv1.1"),
        pages={
            f"https://{domain}/": HTTPResponse(
                f"https://{domain}/",
                200,
                {"server": "Apache/2.4.29 (Ubuntu)", "x-powered-by": "PHP/7.2.24"},
                ("PHPSESSID=abc; path=/",),
            ),
            f"http://{domain}/": HTTPResponse(f"http://{domain}/", 200, {}),
            f"https://{domain}/.well-known/security.txt": HTTPResponse("", 404, {}),
        },
        txt_records={domain: ["v=spf1 +all"]},
        mx_records={domain: ["mail.weak.example"]},
    )


@pytest.fixture
def good() -> FakeTransport:
    return good_site()


@pytest.fixture
def bad() -> FakeTransport:
    return bad_site()
