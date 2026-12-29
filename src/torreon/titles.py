"""Titles of every issue a check can report, and the check that reports it.

Accepted risks, scenarios and repairs refer to issues by title. A test keeps
this list in step with the checks.
"""

from __future__ import annotations

ISSUES: dict[str, str] = {
    "HTTPS not available": "TRN-001",
    "Certificate does not match the hostname": "TRN-001",
    "Untrusted certificate chain": "TRN-001",
    "Certificate has expired": "TRN-002",
    "Certificate expires in less than 14 days": "TRN-002",
    "Certificate expires in less than 30 days": "TRN-002",
    "Outdated protocol negotiated (TLSv1)": "TRN-003",
    "Outdated protocol negotiated (TLSv1.1)": "TRN-003",
    "Outdated protocol negotiated (SSLv3)": "TRN-003",
    "Outdated protocol negotiated (SSLv2)": "TRN-003",
    "HTTP does not redirect to HTTPS": "TRN-004",
    "HSTS header missing": "TRN-005",
    "HSTS max-age is too short": "TRN-005",
    "Content Security Policy missing": "HDR-001",
    "CSP allows inline scripts": "HDR-001",
    "Site can be embedded in third-party frames": "HDR-002",
    "X-Content-Type-Options missing": "HDR-003",
    "Weak or missing Referrer-Policy": "HDR-004",
    "Permissions-Policy missing": "HDR-005",
    "Cookies without the Secure flag": "CKE-001",
    "Cookies readable by JavaScript": "CKE-001",
    "Cookies without SameSite": "CKE-001",
    "Software versions exposed in headers": "DSC-001",
    "No SPF record": "EML-001",
    "Multiple SPF records": "EML-001",
    "SPF allows any sender (+all)": "EML-001",
    "SPF is neutral (?all)": "EML-001",
    "SPF has no 'all' mechanism": "EML-001",
    "No DMARC record": "EML-002",
    "DMARC is monitoring only (p=none)": "EML-002",
    "DMARC has no reporting address": "EML-002",
    "No security.txt": "GOV-001",
    "security.txt has expired": "GOV-001",
}
