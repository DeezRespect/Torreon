"""Mapping of Torreón checks to recognised control frameworks.

References:
    * ISO/IEC 27001:2022, Annex A
    * NIST Cybersecurity Framework (CSF) 2.0
    * CIS Critical Security Controls v8

The mappings are intentionally conservative: each check points to the
controls an auditor would most likely cite as the requirement behind it.
They support a conversation with risk and compliance teams; they are not a
certification statement.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Control:
    framework: str
    ref: str
    name: str

    @property
    def label(self) -> str:
        return f"{self.framework} {self.ref}"


CATALOG: dict[str, Control] = {
    # ISO/IEC 27001:2022 Annex A
    "ISO-A.5.14": Control("ISO 27001", "A.5.14", "Information transfer"),
    "ISO-A.6.8": Control("ISO 27001", "A.6.8", "Information security event reporting"),
    "ISO-A.8.9": Control("ISO 27001", "A.8.9", "Configuration management"),
    "ISO-A.8.12": Control("ISO 27001", "A.8.12", "Data leakage prevention"),
    "ISO-A.8.20": Control("ISO 27001", "A.8.20", "Networks security"),
    "ISO-A.8.24": Control("ISO 27001", "A.8.24", "Use of cryptography"),
    "ISO-A.8.26": Control("ISO 27001", "A.8.26", "Application security requirements"),
    # NIST CSF 2.0
    "CSF-PR.DS-02": Control("NIST CSF 2.0", "PR.DS-02", "Data-in-transit is protected"),
    "CSF-PR.PS-01": Control("NIST CSF 2.0", "PR.PS-01", "Configuration management practices are applied"),
    "CSF-ID.RA-08": Control("NIST CSF 2.0", "ID.RA-08", "Processes for vulnerability disclosures are established"),
    # CIS Controls v8
    "CIS-3.10": Control("CIS v8", "3.10", "Encrypt sensitive data in transit"),
    "CIS-4.1": Control("CIS v8", "4.1", "Establish and maintain a secure configuration process"),
    "CIS-9.5": Control("CIS v8", "9.5", "Implement DMARC"),
}

# Control sets reused by several checks.
TRANSPORT = ("ISO-A.8.24", "ISO-A.8.20", "CSF-PR.DS-02", "CIS-3.10")
HARDENING = ("ISO-A.8.9", "ISO-A.8.26", "CSF-PR.PS-01", "CIS-4.1")
EMAIL = ("ISO-A.5.14", "CSF-PR.PS-01", "CIS-9.5")
DISCLOSURE = ("ISO-A.8.9", "ISO-A.8.12", "CSF-PR.PS-01")
GOVERNANCE = ("ISO-A.6.8", "CSF-ID.RA-08")


def describe(keys: tuple[str, ...]) -> list[Control]:
    return [CATALOG[k] for k in keys]
