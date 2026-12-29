"""Check registry and the per-domain scan context."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..models import Category, Finding, Severity
from ..net import HTTPResponse, TLSInfo, Transport, TransportError

CheckFn = Callable[["ScanContext"], list[Finding]]


@dataclass(frozen=True)
class CheckSpec:
    id: str
    title: str
    category: Category
    fn: CheckFn
    description: str


REGISTRY: list[CheckSpec] = []


def check(id: str, title: str, category: Category, description: str) -> Callable[[CheckFn], CheckFn]:
    """Register a check. Order of registration is the order of execution."""

    def wrap(fn: CheckFn) -> CheckFn:
        if any(c.id == id for c in REGISTRY):
            raise ValueError(f"duplicate check id {id}")
        REGISTRY.append(CheckSpec(id, title, category, fn, description))
        return fn

    return wrap


_UNSET = object()


@dataclass
class ScanContext:
    """Lazily fetches and caches everything the checks need for one domain.

    Each network resource is requested at most once per domain, no matter how
    many checks read it. Failures are cached too, so an unreachable host does
    not get hammered.
    """

    domain: str
    transport: Transport
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    errors: list[str] = field(default_factory=list)
    _cache: dict[str, object] = field(default_factory=dict)

    def _memo(self, key: str, loader: Callable[[], object]) -> object:
        if key not in self._cache:
            try:
                self._cache[key] = loader()
            except TransportError as exc:
                self._cache[key] = None
                self.errors.append(exc.args[0] if exc.args else str(exc))  # keeps a Msg translatable
        return self._cache[key]

    @property
    def tls(self) -> TLSInfo | None:
        return self._memo("tls", lambda: self.transport.tls(self.domain))  # type: ignore[return-value]

    @property
    def https(self) -> HTTPResponse | None:
        """Final HTTPS response for the site root (follows same-site redirects)."""
        return self._memo("https", lambda: self._follow(f"https://{self.domain}/"))  # type: ignore[return-value]

    @property
    def http(self) -> HTTPResponse | None:
        """First response for plain-HTTP root (redirects are *not* followed)."""
        return self._memo("http", lambda: self.transport.get(f"http://{self.domain}/"))  # type: ignore[return-value]

    @property
    def security_txt(self) -> HTTPResponse | None:
        return self._memo("security_txt", lambda: self.transport.get(f"https://{self.domain}/.well-known/security.txt"))  # type: ignore[return-value]

    def txt(self, name: str) -> list[str] | None:
        return self._memo(f"txt:{name}", lambda: self.transport.txt(name))  # type: ignore[return-value]

    def mx(self) -> list[str] | None:
        return self._memo("mx", lambda: self.transport.mx(self.domain))  # type: ignore[return-value]

    @property
    def silent(self) -> bool:
        """True when neither HTTPS nor HTTP answered, so nothing can be said about the site."""
        return self.tls is None and self.http is None

    @property
    def unanswered(self) -> bool:
        """True when web requests were made and none of them got an answer."""
        made = [k for k in ("tls", "https", "http", "security_txt") if k in self._cache]
        return bool(made) and all(self._cache[k] is None for k in made)

    def _follow(self, url: str, hops: int = 4) -> HTTPResponse:
        resp = self.transport.get(url)
        seen = {url}
        while resp.status in (301, 302, 303, 307, 308) and resp.location and hops > 0:
            nxt = resp.location
            if nxt.startswith("/"):
                nxt = f"https://{self.domain}{nxt}"
            if not nxt.startswith("https://") or nxt in seen:
                break
            seen.add(nxt)
            resp = self.transport.get(nxt)
            hops -= 1
        return resp


def finding(
    spec_id: str,
    title: str,
    category: Category,
    severity: Severity,
    evidence: str,
    recommendation: str = "",
    controls: tuple[str, ...] = (),
) -> Finding:
    return Finding(spec_id, title, category, severity, False, evidence, recommendation, controls)


def ok(spec_id: str, title: str, category: Category, evidence: str, controls: tuple[str, ...] = ()) -> Finding:
    return Finding(spec_id, title, category, Severity.INFO, True, evidence, "", controls)
