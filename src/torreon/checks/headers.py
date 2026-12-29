"""HTTP response hardening headers, cookies and information disclosure."""

from __future__ import annotations

import re

from ..controls import DISCLOSURE, HARDENING
from ..i18n import Msg
from ..models import Category, Finding, Severity
from .base import ScanContext, check, finding, ok

H = Category.HEADERS


@check("HDR-001", "Content Security Policy", H, "A CSP is defined and does not allow inline scripts.")
def csp(ctx: ScanContext) -> list[Finding]:
    resp = ctx.https
    if resp is None:
        return []
    value = resp.header("content-security-policy")
    if not value:
        report_only = resp.header("content-security-policy-report-only")
        return [
            finding(
                "HDR-001",
                "Content Security Policy missing",
                H,
                Severity.MEDIUM,
                "No Content-Security-Policy header. A report-only policy exists, which does not block anything."
                if report_only
                else "No Content-Security-Policy header.",
                "Define a CSP starting with \"default-src 'self'\" and tighten it per page; "
                "roll it out in report-only mode first.",
                HARDENING,
            )
        ]
    script = _directive(value, "script-src") or _directive(value, "default-src") or ""
    if "'unsafe-inline'" in script and "'nonce-" not in script and "'strict-dynamic'" not in script:
        return [
            finding(
                "HDR-001",
                "CSP allows inline scripts",
                H,
                Severity.LOW,
                f"script-src: {script}",
                "Replace 'unsafe-inline' with nonces or hashes so injected scripts cannot run.",
                HARDENING,
            )
        ]
    return [ok("HDR-001", "Content Security Policy defined", H, _short(value), HARDENING)]


@check("HDR-002", "Clickjacking protection", H, "Framing is restricted by X-Frame-Options or CSP frame-ancestors.")
def clickjacking(ctx: ScanContext) -> list[Finding]:
    resp = ctx.https
    if resp is None:
        return []
    xfo = (resp.header("x-frame-options") or "").upper()
    fa = _directive(resp.header("content-security-policy") or "", "frame-ancestors")
    if fa:
        return [ok("HDR-002", "Framing restricted by CSP", H, f"frame-ancestors {fa}", HARDENING)]
    if xfo in ("DENY", "SAMEORIGIN"):
        return [ok("HDR-002", "Framing restricted by X-Frame-Options", H, f"X-Frame-Options: {xfo}", HARDENING)]
    return [
        finding(
            "HDR-002",
            "Site can be embedded in third-party frames",
            H,
            Severity.MEDIUM,
            "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            "Add \"Content-Security-Policy: frame-ancestors 'self'\" (or X-Frame-Options: SAMEORIGIN).",
            HARDENING,
        )
    ]


@check("HDR-003", "MIME sniffing protection", H, "X-Content-Type-Options is set to nosniff.")
def nosniff(ctx: ScanContext) -> list[Finding]:
    resp = ctx.https
    if resp is None:
        return []
    if (resp.header("x-content-type-options") or "").lower() == "nosniff":
        return [ok("HDR-003", "X-Content-Type-Options: nosniff", H, "Browsers will not guess content types.", HARDENING)]
    return [
        finding(
            "HDR-003",
            "X-Content-Type-Options missing",
            H,
            Severity.LOW,
            "Browsers may MIME-sniff responses.",
            "Send 'X-Content-Type-Options: nosniff'.",
            HARDENING,
        )
    ]


@check("HDR-004", "Referrer policy", H, "A Referrer-Policy limits what URLs leak to other sites.")
def referrer(ctx: ScanContext) -> list[Finding]:
    resp = ctx.https
    if resp is None:
        return []
    value = resp.header("referrer-policy")
    if value and value.lower() not in ("unsafe-url", "no-referrer-when-downgrade"):
        return [ok("HDR-004", "Referrer-Policy set", H, f"Referrer-Policy: {value}", HARDENING)]
    return [
        finding(
            "HDR-004",
            "Weak or missing Referrer-Policy",
            H,
            Severity.LOW,
            f"Referrer-Policy: {value}" if value else "No Referrer-Policy header.",
            "Send 'Referrer-Policy: strict-origin-when-cross-origin'.",
            HARDENING,
        )
    ]


@check("HDR-005", "Permissions policy", H, "Powerful browser features are explicitly restricted.")
def permissions(ctx: ScanContext) -> list[Finding]:
    resp = ctx.https
    if resp is None:
        return []
    value = resp.header("permissions-policy")
    if value:
        return [ok("HDR-005", "Permissions-Policy set", H, _short(value), HARDENING)]
    return [
        finding(
            "HDR-005",
            "Permissions-Policy missing",
            H,
            Severity.LOW,
            "Camera, microphone, geolocation and other features are not restricted.",
            "Send e.g. 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.",
            HARDENING,
        )
    ]


K = Category.COOKIES


@check("CKE-001", "Cookie security attributes", K, "Cookies set on the homepage use Secure, HttpOnly and SameSite.")
def cookies(ctx: ScanContext) -> list[Finding]:
    resp = ctx.https
    if resp is None or not resp.set_cookies:
        return []
    no_secure, no_httponly, no_samesite = [], [], []
    for raw in resp.set_cookies:
        name = raw.split("=", 1)[0].strip()
        attrs = {a.strip().split("=", 1)[0].lower() for a in raw.split(";")[1:]}
        if "secure" not in attrs:
            no_secure.append(name)
        if "httponly" not in attrs:
            no_httponly.append(name)
        if "samesite" not in attrs:
            no_samesite.append(name)
    out: list[Finding] = []
    if no_secure:
        out.append(
            finding(
                "CKE-001",
                "Cookies without the Secure flag",
                K,
                Severity.MEDIUM,
                Msg("Without Secure: {names}", names=", ".join(no_secure)),
                "Mark every cookie Secure so it is never sent over plain HTTP.",
                HARDENING,
            )
        )
    if no_httponly:
        out.append(
            finding(
                "CKE-001",
                "Cookies readable by JavaScript",
                K,
                Severity.LOW,
                Msg("Without HttpOnly: {names}", names=", ".join(no_httponly)),
                "Add HttpOnly to session and authentication cookies.",
                HARDENING,
            )
        )
    if no_samesite:
        out.append(
            finding(
                "CKE-001",
                "Cookies without SameSite",
                K,
                Severity.LOW,
                Msg("Without SameSite: {names}", names=", ".join(no_samesite)),
                "Set SameSite=Lax (or Strict) to reduce CSRF exposure.",
                HARDENING,
            )
        )
    if not out:
        out.append(
            ok(
                "CKE-001",
                "Cookies are hardened",
                K,
                Msg("Cookies with Secure, HttpOnly and SameSite: {n}", n=len(resp.set_cookies)),
                HARDENING,
            )
        )
    return out


D = Category.DISCLOSURE
_VERSION = re.compile(r"\d+\.\d+")


@check("DSC-001", "Server version disclosure", D, "Response headers do not reveal software versions.")
def server_banner(ctx: ScanContext) -> list[Finding]:
    resp = ctx.https
    if resp is None:
        return []
    leaks = []
    server = resp.header("server")
    if server and _VERSION.search(server):
        leaks.append(f"Server: {server}")
    for h in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if resp.header(h):
            leaks.append(f"{h}: {resp.header(h)}")
    if leaks:
        return [
            finding(
                "DSC-001",
                "Software versions exposed in headers",
                D,
                Severity.LOW,
                "; ".join(leaks),
                "Remove version details from Server/X-Powered-By so attackers cannot match known CVEs.",
                DISCLOSURE,
            )
        ]
    return [
        ok("DSC-001", "No software versions in headers", D, f"Server: {server}" if server else "No Server header.", DISCLOSURE)
    ]


def _directive(policy: str, name: str) -> str:
    for part in policy.split(";"):
        bits = part.strip().split(None, 1)
        if bits and bits[0].lower() == name:
            return bits[1] if len(bits) > 1 else ""
    return ""


def _short(value: str, n: int = 160) -> str:
    return value if len(value) <= n else value[: n - 1] + "…"
