"""Plain-language text shown next to check results.

Checks state *what* was observed. This module adds the two things a reader
needs around that: a name short enough for a column heading, and why the issue
matters. It is presentation copy: nothing here affects findings or scores.
"""

from __future__ import annotations

from ..models import Finding

AREA_NAMES = {
    "Transport security": "Transport",
    "HTTP security headers": "Headers",
    "Cookies": "Cookies",
    "Information disclosure": "Disclosure",
    "Email authentication": "Email",
    "Security governance": "Governance",
}

SHORT_NAMES = {
    "TRN-001": "Certificate",
    "TRN-002": "Expiry",
    "TRN-003": "TLS version",
    "TRN-004": "HTTPS redirect",
    "TRN-005": "HSTS",
    "HDR-001": "Content policy",
    "HDR-002": "Framing",
    "HDR-003": "MIME type",
    "HDR-004": "Referrer",
    "HDR-005": "Browser features",
    "CKE-001": "Cookie flags",
    "DSC-001": "Version leaks",
    "EML-001": "SPF",
    "EML-002": "DMARC",
    "EML-003": "Mail servers",
    "GOV-001": "security.txt",
}

# Why a control matters, used when a finding has no more specific text below.
WHY = {
    "TRN-001": "Browsers cannot confirm who runs the server, so visitors cannot tell the real site from an imitation.",
    "TRN-002": "When the date passes, browsers block the site and integrations that verify the certificate stop working.",
    "TRN-003": "TLS 1.0 and 1.1 rely on weak cryptography and current browsers refuse them, so visitors "
    "lose access or protection.",
    "TRN-004": "The first visit travels in clear text. Someone on the same network can read it or send the visitor "
    "to a fake copy.",
    "TRN-005": "A browser will still try plain HTTP when a link says so, which gives an attacker on the network a chance to "
    "remove the encryption.",
    "HDR-001": "If someone manages to inject a script into a page, nothing in the browser stops it from running.",
    "HDR-002": "Another site can load this one in an invisible frame and trick visitors into clicking on it.",
    "HDR-003": "A browser may treat a response as a different type than declared, which can turn an uploaded file into a "
    "running script.",
    "HDR-004": "Without a strict policy the browser decides how much of the page address to share with other sites. "
    "It can include identifiers.",
    "HDR-005": "If a script on the page is compromised, nothing limits which browser features it may ask for.",
    "CKE-001": "Cookies often hold a session. Whoever copies or replays one can act as that user.",
    "DSC-001": "An attacker can match the exact version against public lists of known flaws before touching the site.",
    "EML-001": "Receiving servers have no reliable list of who may send mail for this domain, so forged messages are harder "
    "to reject.",
    "EML-002": "Receivers are not told what to do with mail that fails authentication, so messages that forge this domain can "
    "reach inboxes.",
    "EML-003": "Domains that receive mail are more useful to impersonate, so a missing DMARC record weighs more on them.",
    "GOV-001": "Someone who finds a flaw has no published way to report it, so the news may arrive late or not at all.",
}

# Keyed by the finding title produced by the check.
WHY_FINDING = {
    "HTTPS not available": "Visitors can only reach the site, if at all, over an unencrypted connection. Anyone on the way can "
    "read or change it.",
    "Certificate does not match the hostname": "Browsers show a full-page warning. People who learn to click through it will "
    "also click through a real interception.",
    "Untrusted certificate chain": "Browsers block the page with a warning, and a visitor cannot tell this certificate from "
    "one made by an attacker.",
    "Certificate has expired": "Browsers block the site with a full-page warning until the certificate is replaced, and "
    "integrations that verify it stop working.",
    "HSTS max-age is too short": "The browser forgets the rule soon after the last visit, so occasional visitors are "
    "unprotected again.",
    "CSP allows inline scripts": "The policy exists but still lets injected inline scripts run, which is the attack it is most "
    "useful against.",
    "Cookies without the Secure flag": "The browser also sends these cookies over plain HTTP, where someone on the network can "
    "copy them.",
    "Cookies readable by JavaScript": "A script injected into the page can read these cookies. If one holds a session, that is "
    "enough to take it over.",
    "Cookies without SameSite": "Other sites can trigger requests that carry these cookies, which is how cross-site request "
    "forgery works.",
    "Multiple SPF records": "Receivers treat several records as an error, so the protection does not apply.",
    "SPF allows any sender (+all)": "The record authorises every server on the internet, so forged messages pass the check.",
    "SPF is neutral (?all)": "The record takes no position on servers that are not listed, so forged messages are not flagged.",
    "SPF has no 'all' mechanism": "The record takes no position on servers that are not listed, so forged messages are not "
    "flagged.",
    "DMARC is monitoring only (p=none)": "Messages that forge this domain may be reported, but the policy still asks receivers "
    "to deliver them.",
    "DMARC has no reporting address": "Nobody sees who is sending mail as this domain, so misuse and misconfigured senders go "
    "unnoticed.",
    "security.txt has expired": "The standard tells researchers not to rely on expired contact details.",
}


def why(f: Finding) -> str:
    return WHY_FINDING.get(f.title) or WHY.get(f.check_id, "")


def short_name(check_id: str, title: str) -> str:
    return SHORT_NAMES.get(check_id, title)
