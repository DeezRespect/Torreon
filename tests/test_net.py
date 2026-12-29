"""The live transport: address rules, and real sockets on this computer."""

from __future__ import annotations

import http.server
import socket
import threading
from collections.abc import Iterator

import pytest

from torreon.net import LiveTransport, PrivateAddress, TransportError, is_public
from torreon.scanner import InvalidDomain, normalize, scan_domain
from torreon.ui.view import private, report_view


@pytest.mark.parametrize("address", ["93.184.215.14", "2606:4700::1111", "::ffff:93.184.215.14", "64:ff9b::5db8:d70e"])
def test_public_addresses(address):
    assert is_public(address)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.169.254",  # cloud metadata
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1%eth0",
        "fd00::1",
        "::ffff:127.0.0.1",
        "2002:7f00:1::",
        "64:ff9b::a00:5",
    ],
)
def test_private_addresses(address):
    assert not is_public(address)


@pytest.mark.parametrize("raw", ["127.0.0.1", "http://192.168.0.1/admin", "127.1", "0x7f.0x1", "8.8.8.8"])
def test_ip_addresses_are_not_domains(raw):
    with pytest.raises(InvalidDomain):
        normalize(raw)


def resolves_to(monkeypatch, *addresses: str) -> list[str]:
    asked: list[str] = []

    def fake(host, port, *a, **k):
        asked.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in addresses]

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return asked


@pytest.fixture
def dialled(monkeypatch) -> list[tuple[str, int]]:
    """Record connection attempts and refuse them all."""
    seen: list[tuple[str, int]] = []

    class NoSocket:
        def __init__(self, *a):
            pass

        def settimeout(self, value):
            pass

        def connect(self, address):
            seen.append(address)
            raise ConnectionRefusedError("refused")

        def close(self):
            pass

    monkeypatch.setattr(socket, "socket", NoSocket)
    return seen


def test_a_private_host_is_never_contacted(monkeypatch, dialled):
    resolves_to(monkeypatch, "10.0.0.5")
    t = LiveTransport()
    for call in (
        lambda: t.tls("intranet.example"),
        lambda: t.get("https://intranet.example/"),
        lambda: t.get("http://intranet.example/"),
    ):
        with pytest.raises(PrivateAddress, match="10.0.0.5"):
            call()
    assert dialled == []


def test_only_the_public_address_is_used_and_the_name_is_resolved_once(monkeypatch, dialled):
    asked = resolves_to(monkeypatch, "192.168.0.9", "93.184.215.14")
    with pytest.raises(TransportError, match="refused"):
        LiveTransport().get("http://mixed.example/")
    assert dialled == [("93.184.215.14", 80)] and asked == ["mixed.example"]


@pytest.mark.parametrize("url", ["https://[bad/", "https://x.example:notaport/", "https:///"])
def test_nonsense_redirects_are_ordinary_failures(monkeypatch, url):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: (_ for _ in ()).throw(socket.gaierror("no such name")))
    with pytest.raises(TransportError):
        LiveTransport().get(url)


def test_a_private_domain_is_explained_and_not_graded(monkeypatch, dialled):
    resolves_to(monkeypatch, "10.0.0.5")
    transport = LiveTransport()
    monkeypatch.setattr(transport, "txt", lambda name: [], raising=False)
    monkeypatch.setattr(transport, "mx", lambda name: [], raising=False)
    d = scan_domain("intranet.example", transport)
    assert private(d) and not d.graded and dialled == []
    from torreon.models import ScanReport

    view = report_view(ScanReport([d], tool_version="test"))
    assert view["headline"] == "intranet.example points to a private address"
    assert "--allow-private" in view["summary"] and view["rows"][0].note == "Private address"
    assert len(view["dossiers"][0]["errors"]) == 1  # one line, not one per request


@pytest.fixture
def local_site() -> Iterator[int]:
    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Set-Cookie", "a=1")
            self.send_header("Set-Cookie", "b=2")
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"hello")

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def test_allow_private_reads_a_real_page(local_site):
    url = f"http://127.0.0.1:{local_site}/"
    page = LiveTransport(allow_private=True).get(url)
    assert page.status == 200 and page.body == "hello" and page.set_cookies == ("a=1", "b=2")
    with pytest.raises(PrivateAddress):
        LiveTransport().get(url)


def test_a_server_without_tls_is_an_ordinary_failure(local_site):
    with pytest.raises(TransportError, match="TLS handshake"):
        LiveTransport(allow_private=True).tls("127.0.0.1", local_site)
