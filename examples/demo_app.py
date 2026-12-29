"""Open the local app with made-up sites instead of the network.

Every domain you type gets one of four synthetic results, so you can try the
whole flow offline. Nothing it shows describes a real site.
Run:  python examples/demo_app.py
"""

from __future__ import annotations

import argparse
import sys
import time
import webbrowser
from collections.abc import Callable, Iterator
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests"), str(ROOT / "examples")]

from demo_report import abandoned, middling, silent, unprotected, unsigned  # noqa: E402

from conftest import FakeTransport, bad_site, good_site  # noqa: E402
from torreon.net import HTTPResponse, TLSInfo  # noqa: E402
from torreon.web import Server  # noqa: E402

KINDS = (good_site, middling, bad_site, silent)
NAMES = {"portal": good_site, "shop": middling, "legacy": bad_site, "old": silent}
# With --story, the first scan finds the sites as they were some time ago.
EARLIER = {"portal": unprotected, "shop": unsigned, "legacy": bad_site, "old": abandoned}


class DemoTransport:
    """Answers like a network would, with a short delay per request."""

    def __init__(self, delay: float, names: dict[str, Callable[[str], FakeTransport]] = NAMES) -> None:
        self.delay = delay
        self.names = names

    def _site(self, host: str) -> FakeTransport:
        time.sleep(self.delay * (1 + sum(host.encode()) % 5 / 4))
        build = self.names.get(host.split(".")[0]) or KINDS[sum(host.encode()) % len(KINDS)]
        return build(host)

    def tls(self, host: str, port: int = 443) -> TLSInfo:
        return self._site(host).tls(host, port)

    def get(self, url: str) -> HTTPResponse:
        return self._site(urlsplit(url).hostname or "").get(url)

    def txt(self, name: str) -> list[str]:
        if name == "_dmarc.acme.example":
            return []  # the made-up company has no policy for its subdomains to inherit
        return self._site(name.removeprefix("_dmarc.")).txt(name)

    def mx(self, name: str) -> list[str]:
        return self._site(name).mx(name)


def story(delay: float) -> Iterator[DemoTransport]:
    """Sites that changed between the first scan and the next ones."""
    yield DemoTransport(delay, EARLIER)
    while True:
        yield DemoTransport(delay)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port", type=int, default=8322)
    p.add_argument("--delay", type=float, default=0.4, help="seconds per simulated request")
    p.add_argument("--lang", choices=("en", "es"), help="language to start in (default: the browser's)")
    p.add_argument("--story", action="store_true", help="the sites change after the first scan, to try the comparison")
    p.add_argument("--no-browser", action="store_true")
    args = p.parse_args()
    sites = story(args.delay)
    factory = (lambda: next(sites)) if args.story else (lambda: DemoTransport(args.delay))
    server = Server(args.port, transport_factory=factory, lang=args.lang)
    print(f"Torreon demo with synthetic data at {server.url} (Ctrl+C to stop)")
    if not args.no_browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
