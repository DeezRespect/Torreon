"""Transport security: certificate, protocol, HTTPS enforcement and HSTS."""

from __future__ import annotations

import re

from ..controls import TRANSPORT
from ..models import Category, Finding, Severity
from .base import ScanContext, check, finding, ok

C = Category.TRANSPORT
HSTS_MIN_AGE = 15_552_000  # 180 days, the commonly recommended minimum


@check("TRN-001", "Valid TLS certificate", C, "The certificate chains to a trusted root and matches the hostname.")
def certificate_validity(ctx: ScanContext) -> list[Finding]:
    tls = ctx.tls
    if tls is None:
        if ctx.silent:
            return []
        return [
            finding(
                "TRN-001",
                "HTTPS not available",
                C,
                Severity.HIGH,
                "Could not complete a TLS handshake on port 443.",
                "Serve the site over HTTPS with a certificate from a trusted CA (e.g. Let's Encrypt).",
                TRANSPORT,
            )
        ]
    if not tls.hostname_valid:
        return [
            finding(
                "TRN-001",
                "Certificate does not match the hostname",
                C,
                Severity.HIGH,
                f"Certificate subject '{tls.subject_cn}', SANs: {', '.join(tls.san[:6]) or 'none'}. {tls.verify_error}",
                f"Issue a certificate that covers {ctx.domain}.",
                TRANSPORT,
            )
        ]
    if not tls.chain_valid:
        return [
            finding(
                "TRN-001",
                "Untrusted certificate chain",
                C,
                Severity.CRITICAL,
                f"Verification failed: {tls.verify_error or 'unknown reason'}.",
                "Install a certificate from a publicly trusted CA and serve the full intermediate chain.",
                TRANSPORT,
            )
        ]
    return [ok("TRN-001", "Trusted certificate that matches the hostname", C, f"Issued by {tls.issuer}.", TRANSPORT)]


@check("TRN-002", "Certificate expiry", C, "Flags expired certificates and those expiring within 30 days.")
def certificate_expiry(ctx: ScanContext) -> list[Finding]:
    tls = ctx.tls
    if tls is None or tls.not_after.year < 1971:
        return []
    days = (tls.not_after - ctx.now).days
    date = tls.not_after.date().isoformat()
    rec = "Automate renewal (ACME/certbot) and alert at least 30 days before expiry."
    if days < 0:
        return [
            finding(
                "TRN-002",
                "Certificate has expired",
                C,
                Severity.CRITICAL,
                f"Expired on {date} ({-days} days ago).",
                rec,
                TRANSPORT,
            )
        ]
    if days < 14:
        return [
            finding(
                "TRN-002",
                "Certificate expires in less than 14 days",
                C,
                Severity.HIGH,
                f"Expires on {date} ({days} days left).",
                rec,
                TRANSPORT,
            )
        ]
    if days < 30:
        return [
            finding(
                "TRN-002",
                "Certificate expires in less than 30 days",
                C,
                Severity.MEDIUM,
                f"Expires on {date} ({days} days left).",
                rec,
                TRANSPORT,
            )
        ]
    return [ok("TRN-002", "Certificate is not close to expiry", C, f"Valid until {date} ({days} days left).", TRANSPORT)]


@check("TRN-003", "Modern TLS protocol", C, "The server negotiates TLS 1.2 or newer.")
def tls_protocol(ctx: ScanContext) -> list[Finding]:
    tls = ctx.tls
    if tls is None:
        return []
    if tls.protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        return [
            finding(
                "TRN-003",
                f"Outdated protocol negotiated ({tls.protocol})",
                C,
                Severity.HIGH,
                f"Best protocol offered to a modern client: {tls.protocol}, cipher {tls.cipher}.",
                "Enable TLS 1.2 and 1.3 and disable TLS 1.0/1.1 (deprecated by RFC 8996).",
                TRANSPORT,
            )
        ]
    return [ok("TRN-003", f"Negotiates {tls.protocol}", C, f"Cipher suite: {tls.cipher}.", TRANSPORT)]


@check("TRN-004", "HTTP redirects to HTTPS", C, "Plain-HTTP requests are redirected to HTTPS.")
def https_redirect(ctx: ScanContext) -> list[Finding]:
    resp = ctx.http
    if resp is None:
        if ctx.silent:
            return []
        return [
            ok("TRN-004", "Plain HTTP is not served", C, "Port 80 did not answer, so no cleartext content is exposed.", TRANSPORT)
        ]
    loc = resp.location or ""
    if resp.status in (301, 302, 307, 308) and loc.startswith("https://"):
        sev_note = "" if resp.status in (301, 308) else " (temporary redirect; prefer 301/308)"
        return [ok("TRN-004", "HTTP redirects to HTTPS", C, f"HTTP {resp.status} → {loc}{sev_note}", TRANSPORT)]
    return [
        finding(
            "TRN-004",
            "HTTP does not redirect to HTTPS",
            C,
            Severity.HIGH,
            f"http://{ctx.domain}/ answered {resp.status}" + (f" → {loc}" if loc else " without redirecting."),
            "Return a 301 redirect from every HTTP URL to its HTTPS equivalent.",
            TRANSPORT,
        )
    ]


@check("TRN-005", "HTTP Strict Transport Security", C, "HSTS is enabled with a max-age of at least 180 days.")
def hsts(ctx: ScanContext) -> list[Finding]:
    resp = ctx.https
    if resp is None:
        return []
    value = resp.header("strict-transport-security")
    rec = "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."
    if not value:
        return [
            finding(
                "TRN-005",
                "HSTS header missing",
                C,
                Severity.MEDIUM,
                "No Strict-Transport-Security header on the HTTPS response.",
                rec,
                TRANSPORT,
            )
        ]
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    age = int(m.group(1)) if m else 0
    if age < HSTS_MIN_AGE:
        return [
            finding(
                "TRN-005", "HSTS max-age is too short", C, Severity.LOW, f"Strict-Transport-Security: {value}", rec, TRANSPORT
            )
        ]
    return [ok("TRN-005", "HSTS enabled", C, f"Strict-Transport-Security: {value}", TRANSPORT)]
