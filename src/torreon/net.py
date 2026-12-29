"""Network access layer.

Every check talks to the network only through a :class:`Transport`. The real
implementation performs *passive, public* requests (one TLS handshake, a few
GET requests, DNS lookups). Tests inject a fake transport, so the suite never
touches the network.

Torreon assesses public sites, so :class:`LiveTransport` only connects to public
addresses. The check runs on the resolved address right before connecting to it,
which also covers redirects and names that change their answer between lookups.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol
from urllib.parse import urlsplit

from . import __version__
from .i18n import Msg

USER_AGENT = f"Torreon/{__version__} (+https://github.com/DeezRespect/Torreon; passive security posture check)"


class TransportError(Exception):
    """Raised when a host cannot be reached or a lookup fails."""


def _reason(exc: Exception) -> str:
    # The most common failure, and the only one worded the same on every system.
    return Msg("timed out") if isinstance(exc, TimeoutError) else str(exc)


def _tls_failure(host: str, port: int, exc: Exception) -> TransportError:
    return TransportError(Msg("TLS handshake with {target} failed: {reason}", target=f"{host}:{port}", reason=_reason(exc)))


PRIVATE_NOTE = "is a private or local address, so Torreon did not contact it"


class PrivateAddress(TransportError):
    """Raised instead of connecting to a host inside a private network."""


def is_public(address: str) -> bool:
    """True for addresses reachable on the internet, looking inside IPv6 wrappers."""
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address):
        inner = ip.ipv4_mapped or ip.sixtofour
        if inner is None and ip in _NAT64:
            inner = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if inner is not None:
            return is_public(str(inner))
    return ip.is_global and not ip.is_multicast


_NAT64 = ipaddress.ip_network("64:ff9b::/96")


@dataclass(frozen=True)
class TLSInfo:
    protocol: str
    cipher: str
    not_after: datetime
    not_before: datetime
    issuer: str
    subject_cn: str
    san: tuple[str, ...]
    hostname_valid: bool
    chain_valid: bool
    verify_error: str = ""


@dataclass(frozen=True)
class HTTPResponse:
    url: str
    status: int
    headers: dict[str, str]
    set_cookies: tuple[str, ...] = ()
    location: str | None = None
    body: str = ""

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


class Transport(Protocol):
    def tls(self, host: str, port: int = 443) -> TLSInfo: ...
    def get(self, url: str) -> HTTPResponse: ...
    def txt(self, name: str) -> list[str]: ...
    def mx(self, name: str) -> list[str]: ...


Opener = Callable[[str, int], socket.socket]


class _HTTPConnection(http.client.HTTPConnection):
    """Plain HTTP over a socket opened by the transport."""

    def __init__(self, host: str, port: int, opener: Opener) -> None:
        super().__init__(host, port)
        self._opener = opener

    def connect(self) -> None:
        self.sock = self._opener(self.host, self.port)


class _HTTPSConnection(_HTTPConnection):
    default_port = http.client.HTTPS_PORT

    def connect(self) -> None:
        super().connect()
        raw = self.sock
        try:
            self.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


@dataclass
class LiveTransport:
    """Real network transport with conservative timeouts."""

    timeout: float = 8.0
    max_body: int = 32_768
    allow_private: bool = False
    _resolver: object = field(default=None, repr=False)

    def _open(self, host: str, port: int) -> socket.socket:
        """Resolve once, then connect to that same address if it is public."""
        found = [(family, addr) for family, *_, addr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
        usable = [x for x in found if self.allow_private or is_public(str(x[1][0]))]
        if found and not usable:
            raise PrivateAddress(Msg("{host}: {address} " + PRIVATE_NOTE, host=host, address=found[0][1][0]))
        error: OSError = OSError("no address found")
        for family, addr in usable:
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            try:
                sock.connect(addr)
                return sock
            except OSError as exc:
                sock.close()
                error = exc
        raise error

    # --- TLS -----------------------------------------------------------------
    def tls(self, host: str, port: int = 443) -> TLSInfo:
        verify_error = ""
        chain_valid = hostname_valid = True
        try:
            ctx = ssl.create_default_context()
            with (
                self._open(host, port) as sock,
                ctx.wrap_socket(sock, server_hostname=host) as tls,
            ):
                return self._describe(tls, chain_valid, hostname_valid, verify_error)
        except ssl.SSLCertVerificationError as exc:
            verify_error = exc.verify_message or str(exc)
            # 62 = X509_V_ERR_HOSTNAME_MISMATCH; anything else is a chain/validity problem.
            hostname_valid = exc.verify_code != 62
            chain_valid = exc.verify_code == 62
        except (OSError, ssl.SSLError) as exc:
            raise _tls_failure(host, port, exc) from exc

        # Retry without verification to still collect certificate details.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with (
                self._open(host, port) as sock,
                ctx.wrap_socket(sock, server_hostname=host) as tls,
            ):
                der = tls.getpeercert(binary_form=True)
                return self._describe_der(tls, der, chain_valid, hostname_valid, verify_error)
        except (OSError, ssl.SSLError) as exc:
            raise _tls_failure(host, port, exc) from exc

    @staticmethod
    def _describe(tls: ssl.SSLSocket, chain_valid: bool, hostname_valid: bool, err: str) -> TLSInfo:
        cert: dict[str, Any] = dict(tls.getpeercert() or {})
        cipher = tls.cipher()
        issuer = _rdn(cert.get("issuer", ()), "organizationName") or _rdn(cert.get("issuer", ()), "commonName")
        return TLSInfo(
            protocol=tls.version() or "unknown",
            cipher=cipher[0] if cipher else "unknown",
            not_after=_parse_cert_time(cert.get("notAfter")),
            not_before=_parse_cert_time(cert.get("notBefore")),
            issuer=issuer or "unknown",
            subject_cn=_rdn(cert.get("subject", ()), "commonName") or "",
            san=tuple(v for k, v in cert.get("subjectAltName", ()) if k == "DNS"),
            hostname_valid=hostname_valid,
            chain_valid=chain_valid,
            verify_error=err,
        )

    @staticmethod
    def _describe_der(tls: ssl.SSLSocket, der: bytes | None, chain_valid: bool, hostname_valid: bool, err: str) -> TLSInfo:
        # Without verification the stdlib does not decode the certificate, so we
        # load it through a temporary PEM file using the private test helper.
        decoded: dict[str, Any] = {}
        if der:
            import os
            import tempfile

            pem = ssl.DER_cert_to_PEM_cert(der)
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
                fh.write(pem)
                path = fh.name
            try:
                decoded = ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
            except Exception:  # pragma: no cover - best effort only
                decoded = {}
            finally:
                os.unlink(path)
        cipher = tls.cipher()
        return TLSInfo(
            protocol=tls.version() or "unknown",
            cipher=cipher[0] if cipher else "unknown",
            not_after=_parse_cert_time(decoded.get("notAfter")),
            not_before=_parse_cert_time(decoded.get("notBefore")),
            issuer=_rdn(decoded.get("issuer", ()), "organizationName")
            or _rdn(decoded.get("issuer", ()), "commonName")
            or "unknown",
            subject_cn=_rdn(decoded.get("subject", ()), "commonName") or "",
            san=tuple(v for k, v in decoded.get("subjectAltName", ()) if k == "DNS"),
            hostname_valid=hostname_valid,
            chain_valid=chain_valid,
            verify_error=err,
        )

    # --- HTTP ----------------------------------------------------------------
    def get(self, url: str) -> HTTPResponse:
        try:  # a redirect can point anywhere, including to an address that makes no sense
            parts = urlsplit(url)
            conn_cls = _HTTPSConnection if parts.scheme == "https" else _HTTPConnection
            conn = conn_cls(parts.hostname or "", parts.port or conn_cls.default_port, self._open)
        except (ValueError, http.client.InvalidURL) as exc:
            raise TransportError(Msg("GET {target} failed: {reason}", target=url, reason=str(exc))) from exc
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        try:
            conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*"})
            resp = conn.getresponse()
            body = resp.read(self.max_body).decode("utf-8", "replace")
            headers = {k.lower(): v for k, v in resp.getheaders()}
            cookies = tuple(v for k, v in resp.getheaders() if k.lower() == "set-cookie")
            return HTTPResponse(url, resp.status, headers, cookies, resp.getheader("Location"), body)
        except (OSError, http.client.HTTPException, ssl.SSLError, UnicodeError) as exc:
            raise TransportError(Msg("GET {target} failed: {reason}", target=url, reason=_reason(exc))) from exc
        finally:
            conn.close()

    # --- DNS -----------------------------------------------------------------
    def _dns(self):  # lazy import keeps startup fast
        import dns.resolver

        if self._resolver is None:
            r = dns.resolver.Resolver()
            r.lifetime = self.timeout
            self._resolver = r
        return self._resolver

    def txt(self, name: str) -> list[str]:
        import dns.exception
        import dns.resolver

        try:
            answer = self._dns().resolve(name, "TXT")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as exc:
            raise TransportError(Msg("TXT lookup for {target} failed: {reason}", target=name, reason=str(exc))) from exc
        return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]

    def mx(self, name: str) -> list[str]:
        import dns.exception
        import dns.resolver

        try:
            answer = self._dns().resolve(name, "MX")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as exc:
            raise TransportError(Msg("MX lookup for {target} failed: {reason}", target=name, reason=str(exc))) from exc
        return sorted(str(r.exchange).rstrip(".") for r in answer)


def _rdn(rdns: tuple, key: str) -> str:
    for rdn in rdns:
        for k, v in rdn:
            if k == key:
                return v
    return ""


def _parse_cert_time(value: str | None) -> datetime:
    if not value:
        return datetime.fromtimestamp(0, tz=timezone.utc)
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), tz=timezone.utc)
