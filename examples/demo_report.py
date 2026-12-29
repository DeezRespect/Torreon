"""Build the sample reports in docs/sample from synthetic data (no network).

The Spanish one also cites the Argentine regulations.


The domains use the reserved .example TLD, so they cannot be confused with
real organisations. Run:  python examples/demo_report.py
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

from conftest import GOOD_HEADERS, NOW, FakeTransport, bad_site, good_site, tls_info  # noqa: E402
from torreon import __version__  # noqa: E402
from torreon.accepted import apply, parse  # noqa: E402
from torreon.compare import compare  # noqa: E402
from torreon.i18n import Msg  # noqa: E402
from torreon.models import ScanReport  # noqa: E402
from torreon.net import HTTPResponse, TransportError  # noqa: E402
from torreon.reporting import render_csv, render_html, render_json, render_markdown  # noqa: E402
from torreon.scanner import scan_domain  # noqa: E402


def middling(domain: str) -> FakeTransport:
    t = good_site(domain)
    headers = {k: v for k, v in GOOD_HEADERS.items() if k not in ("content-security-policy", "permissions-policy")}
    headers["strict-transport-security"] = "max-age=86400"
    t.pages[f"https://{domain}/"] = HTTPResponse(f"https://{domain}/", 200, headers, ("cart=xyz; Secure; Path=/",))
    t.pages[f"https://{domain}/.well-known/security.txt"] = HTTPResponse("", 404, {})
    t.txt_records[f"_dmarc.{domain}"] = ["v=DMARC1; p=none"]
    t.tls_result = tls_info(days_left=24)
    return t


def silent(domain: str) -> FakeTransport:
    return FakeTransport(
        tls_result=TransportError(
            Msg("TLS handshake with {target} failed: {reason}", target=f"{domain}:443", reason=Msg("timed out"))
        )
    )


ACCEPTED = """
[[accepted]]
domain = "shop.acme.example"
issue = "Permissions-Policy missing"
reason = "{reason}"
owner = "{owner}"
expires = {expires}
"""


def unprotected(domain: str) -> FakeTransport:
    """The portal before its first repairs."""
    t = good_site(domain)
    headers = {k: v for k, v in GOOD_HEADERS.items() if k != "strict-transport-security"}
    headers["content-security-policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'"
    t.pages[f"https://{domain}/"] = HTTPResponse(f"https://{domain}/", 200, headers, ("sid=1; Secure; HttpOnly; SameSite=Lax",))
    return t


def unsigned(domain: str) -> FakeTransport:
    """The shop when its email had no policy at all."""
    t = middling(domain)
    del t.txt_records[f"_dmarc.{domain}"]
    page = t.pages[f"https://{domain}/"]
    headers = {k: v for k, v in page.headers.items() if k != "x-content-type-options"}
    t.pages[f"https://{domain}/"] = HTTPResponse(page.url, 200, headers, page.set_cookies)
    return t


def abandoned(domain: str) -> FakeTransport:
    """The old site while it still answered."""
    t = bad_site(domain)
    t.txt_records.clear()
    t.mx_records.clear()
    return t


SCANS = (  # how many days ago, and what each site looked like
    (76, {"portal": unprotected, "shop": bad_site, "legacy": bad_site, "old": abandoned}),
    (20, {"portal": unprotected, "shop": unsigned, "legacy": bad_site, "old": abandoned}),
    (0, {"portal": good_site, "shop": middling, "legacy": bad_site, "old": silent}),
)


def one_scan(days_ago: int, sites: dict[str, Callable[[str], FakeTransport]], lang: str) -> ScanReport:
    when = NOW - timedelta(days=days_ago)
    return ScanReport(
        [scan_domain(f"{name}.acme.example", site(f"{name}.acme.example"), now=when) for name, site in sites.items()],
        tool_version=__version__,
        started_at=when,
        organization="ACME (datos de ejemplo)" if lang == "es" else "ACME (demo data)",
    )


def build(lang: str = "en", compared: bool = True) -> ScanReport:
    scans = [one_scan(days_ago, sites, lang) for days_ago, sites in SCANS]
    report = scans[-1]
    if compared:
        for before, after in zip(scans, scans[1:], strict=False):
            compare(after, before)
    words = {
        "en": ("The shop uses no camera, microphone or location", "Web team"),
        "es": ("La tienda no usa cámara, micrófono ni ubicación", "Equipo web"),
    }
    reason, owner = words[lang]
    expires = report.started_at.date() + timedelta(days=180)
    apply(report, parse(ACCEPTED.format(reason=reason, owner=owner, expires=expires)))
    return report


def write(out: Path, lang: str, norms: tuple[str, ...]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    report = build(lang)
    (out / "report.html").write_text(render_html(report, lang=lang, norms=norms), encoding="utf-8")
    (out / "report.json").write_text(render_json(report, norms), encoding="utf-8")
    (out / "report.md").write_text(render_markdown(report, lang, norms), encoding="utf-8")
    (out / "findings.csv").write_text(render_csv(report, lang, norms), encoding="utf-8")
    print(f"Wrote sample reports to {out}")


def main() -> None:
    sample = ROOT / "docs" / "sample"
    write(sample, "en", ())
    write(sample / "es", "es", ("ar",))


if __name__ == "__main__":
    main()
