"""Email authentication (anti-spoofing) and security governance checks."""

from __future__ import annotations

import re

from ..controls import EMAIL, GOVERNANCE
from ..i18n import Msg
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
                Msg("No v=spf1 TXT record on {domain}; anyone can claim to send mail from it.", domain=ctx.domain),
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
                Msg("{n} SPF records found, which is a permanent error (RFC 7208 §3.2).", n=len(spf)),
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
    return [ok("EML-001", Msg("SPF record ends in {ending}", ending=f"{qualifier}all"), E, value, EMAIL)]


@check("EML-002", "DMARC policy", E, "A DMARC record exists with an enforcing policy (quarantine or reject).")
def dmarc(ctx: ScanContext) -> list[Finding]:
    found = _dmarc_record(ctx)
    if found is None:
        return []
    record, owner = found
    has_mx = bool(ctx.mx())
    rec = "Publish 'v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>' and move to p=reject once reports are clean."
    if not record:
        sev = Severity.HIGH if has_mx else Severity.MEDIUM
        return [
            finding(
                "EML-002",
                "No DMARC record",
                E,
                sev,
                Msg("No v=DMARC1 record at {name}. The domain receives email (MX present).", name=f"_dmarc.{ctx.domain}")
                if has_mx
                else Msg("No v=DMARC1 record at {name}.", name=f"_dmarc.{ctx.domain}"),
                rec,
                EMAIL,
            )
        ]
    tags = _tags(record)
    inherited = owner != ctx.domain
    # A parent record can set a separate policy for subdomains in sp=.
    policy = (tags.get("sp") if inherited and tags.get("sp") else tags.get("p", "")).lower()  # type: ignore[union-attr]
    seen = Msg("Inherited from {owner}: {record}", owner=owner, record=record) if inherited else record
    out: list[Finding] = []
    if policy in ("quarantine", "reject"):
        out.append(ok("EML-002", Msg("DMARC enforced (p={policy})", policy=policy), E, seen, EMAIL))
    else:
        out.append(
            finding(
                "EML-002",
                "DMARC is monitoring only (p=none)",
                E,
                Severity.MEDIUM,
                seen,
                "Move to p=quarantine, then p=reject, after reviewing aggregate reports.",
                EMAIL,
            )
        )
    if "rua" not in tags and not inherited:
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


def _dmarc_record(ctx: ScanContext) -> tuple[str, str] | None:
    """The record that applies to the domain and who publishes it.

    A subdomain without its own record uses the one of a parent domain, so walk
    up to the last two labels. ("", "") means that nobody publishes one, and None
    that a lookup failed before an answer was found.
    """
    labels = ctx.domain.split(".")
    for i in range(max(1, len(labels) - 1)):
        owner = ".".join(labels[i:])
        records = ctx.txt(f"_dmarc.{owner}")
        if records is None:
            return None
        for r in records:
            if r.lower().startswith("v=dmarc1"):
                return r, owner
    return "", ""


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
                "The file exists but has no Contact field."
                if resp.status == 200
                else Msg("/.well-known/security.txt answered HTTP {status}.", status=resp.status),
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
