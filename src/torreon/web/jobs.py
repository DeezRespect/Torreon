"""Scans started from the local app, kept in memory while it runs."""

from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import TypeVar

from ..accepted import Acceptance, apply
from ..compare import compare
from ..i18n import _
from ..models import DomainReport, ScanReport
from ..net import HTTPResponse, TLSInfo, Transport, TransportError
from ..scanner import scan
from ..ui.view import Area, WallRow, areas, headline, pending_row, plural_domains, wall_row

T = TypeVar("T")
MAX_KEPT = 50
MAX_ACTIVE = 3
LOG_LINES = 12


@dataclass
class Event:
    """One request made during a scan."""

    kind: str
    target: str
    host: str
    state: str = "open"  # "open", "ok" or "failed"
    ms: int = 0


class Busy(Exception):
    """Raised when the most scans allowed at once are already running."""


class ObservedTransport:
    """Passes every call to the real transport and records that it happened.

    Once ``stop`` is set it makes no more requests, so the scan ends as soon as
    the ones already sent are answered or time out.
    """

    def __init__(self, inner: Transport, events: list[Event], stop: threading.Event) -> None:
        self._inner = inner
        self._events = events
        self._stop = stop

    def _watch(self, kind: str, target: str, host: str, call: Callable[[], T]) -> T:
        if self._stop.is_set():
            raise TransportError("the scan was stopped")
        event = Event(kind, target, host)
        self._events.append(event)
        start = time.perf_counter()
        try:
            result = call()
        except Exception:
            event.state = "failed"
            raise
        else:
            event.state = "ok"
            return result
        finally:
            event.ms = round((time.perf_counter() - start) * 1000)

    def tls(self, host: str, port: int = 443) -> TLSInfo:
        return self._watch("TLS", f"{host}:{port}", host, lambda: self._inner.tls(host, port))

    def get(self, url: str) -> HTTPResponse:
        return self._watch("GET", url, url.split("/")[2], lambda: self._inner.get(url))

    def txt(self, name: str) -> list[str]:
        return self._watch("TXT", name, name.removeprefix("_dmarc."), lambda: self._inner.txt(name))

    def mx(self, name: str) -> list[str]:
        return self._watch("MX", name, name, lambda: self._inner.mx(name))


@dataclass
class Job:
    targets: list[str]
    organization: str | None = None
    only: set[str] | None = None
    norms: tuple[str, ...] = ()
    accepted: list[Acceptance] = field(default_factory=list)
    before: ScanReport | None = None  # an earlier scan to compare with
    id: str = field(default_factory=lambda: secrets.token_urlsafe(8))
    started: datetime = field(default_factory=datetime.now)
    report: ScanReport | None = None
    error: str | None = None
    seconds: float = 0.0
    finished: bool = False
    events: list[Event] = field(default_factory=list)
    _results: dict[str, DomainReport] = field(default_factory=dict)
    _stop: threading.Event = field(default_factory=threading.Event)

    def run(self, transport: Transport) -> None:
        start = time.perf_counter()
        try:
            report = scan(
                self.targets,
                transport=ObservedTransport(transport, self.events, self._stop),
                only=self.only,
                organization=self.organization,
                on_done=lambda d: self._results.__setitem__(d.domain, d),
            )
            apply(report, self.accepted)
            if self.before:
                compare(report, self.before, self.only)
            if not self._stop.is_set():
                self.report = report
        except Exception as exc:  # shown on the page; the server must keep running
            self.error = f"{type(exc).__name__}: {exc}"
        finally:
            self.seconds = time.perf_counter() - start
            self.finished = True  # last, so nobody sees a result that is still being filled in

    def again(self) -> Job:
        """The same scan, to be compared with this one."""
        return Job(self.targets, self.organization, self.only, self.norms, self.accepted, self.report)

    def stop(self) -> None:
        if not self.finished:
            self._stop.set()

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    @property
    def done(self) -> int:
        return len(self._results)

    @property
    def requests(self) -> int:
        return len(self.events)

    @property
    def scope(self) -> list[Area]:
        return areas(self.only)

    @property
    def recent(self) -> list[Event]:
        """Requests still waiting come first, then the latest answers."""
        events = list(self.events)[::-1]
        return sorted(events, key=lambda e: e.state != "open")[:LOG_LINES]

    @property
    def rows(self) -> list[WallRow]:
        scope = self.scope
        started = {e.host for e in list(self.events)}
        rows = []
        for t in self.targets:
            result = self._results.get(t)
            if result:
                rows.append(wall_row(result, scope))
            else:
                busy = t in started
                rows.append(pending_row(t, scope, _("Checking") if busy else _("Waiting"), busy))
        return rows

    @property
    def verdict(self) -> str:
        if self.report:
            return headline(self.report)
        if self.error:
            return _("This scan stopped with an error")
        if self.stopping:
            return _("This scan was stopped")
        return _("Checking {what}", what=plural_domains(len(self.targets)))


class JobStore:
    """The latest scans, newest first. Finished ones make room; running ones are limited."""

    def __init__(self, transport_factory: Callable[[], Transport], max_active: int = MAX_ACTIVE) -> None:
        self.max_active = max_active
        self._transport_factory = transport_factory
        self._jobs: OrderedDict[str, Job] = OrderedDict()
        self._lock = threading.Lock()

    def start(self, job: Job) -> Job:
        with self._lock:
            finished = [j.id for j in self._jobs.values() if j.finished]
            if len(self._jobs) - len(finished) >= self.max_active:
                raise Busy
            while len(self._jobs) >= MAX_KEPT:  # never empty: at most max_active are running
                del self._jobs[finished.pop(0)]
            self._jobs[job.id] = job
        threading.Thread(target=job.run, args=(self._transport_factory(),), daemon=True).start()
        return job

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(job_id)

    def all(self) -> list[Job]:
        with self._lock:
            return list(reversed(self._jobs.values()))
