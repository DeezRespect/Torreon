"""Mapping of Torreon checks to recognised control frameworks.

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

from collections.abc import Collection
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


# --- National regulations, added on request ------------------------------------
#
# Each entry was read in the official text. ``docs/normas-argentinas.md`` says what
# each point asks for, where to read it and why the check relates to it. Names stay in
# Spanish because that is how the regulation is cited.

BCRA = "BCRA"
DA641 = "DA 641/2021"

# Which text the references were taken from. The reports print it, so nobody has to guess the version.
NORMS_READ = "2026-12-29"
NORMS_REVIEWER = ""  # name and role of the professional who checked the mapping. Empty means nobody has.

FRAMEWORK_NOTES = {
    BCRA: "Requisitos mínimos para la gestión y control de los riesgos de tecnología y seguridad de la información, "
    "texto ordenado por Comunicación “A” 8401 (vigencia 06/02/2026)",
    DA641: "Requisitos mínimos de seguridad de la información para los organismos del Sector Público Nacional, Anexo I "
    "de la Decisión Administrativa 641/2021",
}

NORMS: dict[str, dict[str, Control]] = {
    "ar": {
        "BCRA-5.3": Control(BCRA, "5.3", "Normas y procedimientos: configuraciones seguras"),
        "BCRA-5.7.4": Control(BCRA, "5.7.4", "Controles sobre la información: cifrado en tránsito"),
        "BCRA-5.8.2": Control(BCRA, "5.8.2", "Gestión de amenazas y vulnerabilidades"),
        "DA641-6": Control(DA641, "Directriz 6", "Uso de herramientas criptográficas"),
        "DA641-8": Control(DA641, "Directriz 8", "Seguridad operativa"),
        "DA641-9": Control(DA641, "Directriz 9", "Seguridad en las comunicaciones"),
        "DA641-10": Control(DA641, "Directriz 10", "Adquisición, desarrollo y mantenimiento de sistemas de información"),
    }
}

_CERTIFICATE = ("BCRA-5.7.4", "DA641-6")
_IN_TRANSIT = ("BCRA-5.7.4", "DA641-9")
_WEB_APP = ("BCRA-5.3", "DA641-10")
_MAIL = ("BCRA-5.3", "DA641-9")

NORM_CHECKS: dict[str, dict[str, tuple[str, ...]]] = {
    "ar": {
        "TRN-001": _CERTIFICATE,
        "TRN-002": _CERTIFICATE,
        "TRN-003": _CERTIFICATE,
        "TRN-004": _IN_TRANSIT,
        "TRN-005": _IN_TRANSIT,
        "HDR-001": _WEB_APP,
        "HDR-002": _WEB_APP,
        "HDR-003": _WEB_APP,
        "HDR-004": _WEB_APP,
        "HDR-005": _WEB_APP,
        "CKE-001": _WEB_APP,
        "DSC-001": ("BCRA-5.8.2", "DA641-8"),
        "EML-001": _MAIL,
        "EML-002": _MAIL,
        "EML-003": _MAIL,
        "GOV-001": ("BCRA-5.8.2", "DA641-8"),
    }
}


def norm_texts(norms: Collection[str] = ()) -> dict[str, str]:
    """The regulations cited, with the exact text each reference comes from."""
    return {c.framework: FRAMEWORK_NOTES[c.framework] for n in sorted(norms) for c in NORMS[n].values()}


def catalog(norms: Collection[str] = ()) -> dict[str, Control]:
    """Every control that can be cited, with the chosen national regulations."""
    out = dict(CATALOG)
    for n in sorted(norms):
        out.update(NORMS[n])
    return out


def keys_for(check_id: str, controls: tuple[str, ...], norms: Collection[str] = ()) -> tuple[str, ...]:
    extra = tuple(k for n in sorted(norms) for k in NORM_CHECKS[n].get(check_id, ()))
    return controls + extra


def describe(check_id: str, controls: tuple[str, ...], norms: Collection[str] = ()) -> list[Control]:
    known = catalog(norms)
    return [known[k] for k in keys_for(check_id, controls, norms)]
