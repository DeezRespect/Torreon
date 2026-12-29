"""Email authentication (anti-spoofing) and security governance checks."""

from __future__ import annotations

import re

from ..controls import EMAIL, GOVERNANCE
from ..models import Category, Finding, Severity
from .base import ScanContext, check, finding, ok

E = Category.EMAIL


@check("EML-001", "SPF record", E, "A single SPF record exists and ends in a restrictive 'all' mechanism.")
def spf(ctx: ScanContext) -> list[Finding]:
    records = ctx.txt(ctx.domain)
    if records is None:
        return []
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    rec = "Publish one TXT record like 'v=spf1 include:<your-provider> -all'."
    if not spf:
        return [
            finding(
                "EML-001",
                "No SPF record",
                E,
                Severity.MEDIUM,
                f"No v=spf1 TXT record on {ctx.domain}; anyone can claim to send mail from it.",
                rec,
                EMAIL,
            )
        ]
    if len(spf) > 1:
        return [
            finding(
                "EML-001",
                "Multiple SPF records",
                E,
                Severity.MEDIUM,
                f"{len(spf)} SPF records found, which is a permanent error (RFC 7208 §3.2).",
                "Merge them into a single record.",
                EMAIL,
            )
        ]
    value = spf[0]
    m = re.search(r"(?:^|\s)([+\-~?]?)all\b", value, re.I)
    qualifier = m.group(1) if m else None
    if qualifier in ("+", ""):
        return [
            finding(
                "EML-001",
                "SPF allows any sender (+all)",
                E,
                Severity.HIGH,
                value,
                "Replace '+all' with '-all' (or '~all' while testing).",
                EMAIL,
            )
        ]
    if qualifier == "?":
        return [
            finding(
                "EML-001",
                "SPF is neutral (?all)",
                E,
                Severity.MEDIUM,
                value,
                "Use '-all' or '~all' so receivers can reject spoofed mail.",
                EMAIL,
            )
        ]
    if qualifier is None:
        return [
            finding(
                "EML-001", "SPF has no 'all' mechanism", E, Severity.LOW, value, "End the record with '-all' or '~all'.", EMAIL
            )
        ]
    return [ok("EML-001", f"SPF record ends in {qualifier}all", E, value, EMAIL)]


@check("EML-002", "DMARC policy", E, "A DMARC record exists with an enforcing policy (quarantine or reject).")
def dmarc(ctx: ScanContext) -> list[Finding]:
    records = ctx.txt(f"_dmarc.{ctx.domain}")
    if records is None:
        return []
    dmarc = [r for r in records if r.lower().startswith("v=dmarc1")]
    has_mx = bool(ctx.mx())
    rec = "Publish 'v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>' and move to p=reject once reports are clean."
    if not dmarc:
        sev = Severity.HIGH if has_mx else Severity.MEDIUM
        return [
            finding(
                "EML-002",
                "No DMARC record",
                E,
                sev,
                f"No v=DMARC1 record at _dmarc.{ctx.domain}." + (" The domain receives email (MX present)." if has_mx else ""),
                rec,
                EMAIL,
            )
        ]
    tags = _tags(dmarc[0])
    policy = tags.get("p", "").lower()
    out: list[Finding] = []
    if policy in ("quarantine", "reject"):
        out.append(ok("EML-002", f"DMARC enforced (p={policy})", E, dmarc[0], EMAIL))
    else:
        out.append(
            finding(
                "EML-002",
                "DMARC is monitoring only (p=none)",
                E,
                Severity.MEDIUM,
                dmarc[0],
                "Move to p=quarantine, then p=reject, after reviewing aggregate reports.",
                EMAIL,
            )
        )
    if "rua" not in tags:
        out.append(
            finding(
                "EML-002",
                "DMARC has no reporting address",
                E,
                Severity.LOW,
                "No rua= tag, so you receive no aggregate reports.",
                "Add rua=mailto:<address> to see who sends mail as your domain.",
                EMAIL,
            )
        )
    return out


@check("EML-003", "Mail exchangers", E, "Records whether the domain receives email (context for other checks).")
def mx(ctx: ScanContext) -> list[Finding]:
    hosts = ctx.mx()
    if hosts is None:
        return []
    if hosts:
        return [ok("EML-003", "Domain receives email", E, "MX: " + ", ".join(hosts[:5]), EMAIL)]
    return [
        ok(
            "EML-003",
            "Domain has no MX records",
            E,
            "No inbound mail. Consider 'v=spf1 -all' and DMARC p=reject to block spoofing anyway.",
            EMAIL,
        )
    ]


G = Category.GOVERNANCE


@check("GOV-001", "security.txt", G, "A security.txt file (RFC 9116) tells researchers how to report vulnerabilities.")
def security_txt(ctx: ScanContext) -> list[Finding]:
    resp = ctx.security_txt
    rec = "Publish /.well-known/security.txt with Contact: and Expires: fields (RFC 9116)."
    if resp is None:
        return []
    if resp.status != 200 or "contact:" not in resp.body.lower():
        return [
            finding(
                "GOV-001",
                "No security.txt",
                G,
                Severity.LOW,
                f"/.well-known/security.txt answered HTTP {resp.status}"
                + (" but has no Contact field." if resp.status == 200 else "."),
                rec,
                GOVERNANCE,
            )
        ]
    expires = re.search(r"^expires:\s*(\S+)", resp.body, re.I | re.M)
    if expires and expires.group(1)[:10] < ctx.now.date().isoformat():
        return [
            finding(
                "GOV-001",
                "security.txt has expired",
                G,
                Severity.LOW,
                f"Expires: {expires.group(1)}",
                "Update the Expires field.",
                GOVERNANCE,
            )
        ]
    contact = re.search(r"^contact:\s*(.+)$", resp.body, re.I | re.M)
    return [ok("GOV-001", "security.txt published", G, f"Contact: {contact.group(1).strip() if contact else '?'}", GOVERNANCE)]


def _tags(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out
