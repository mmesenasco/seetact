# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Network context of an address, worked out when read (ADR 0070).

- The organisation that announces it, from DB-IP IP to ASN Lite (``teufelsberg.geoip``).
- Whether it is a research scanner, from forward-confirmed reverse DNS against the list
  in ``data/research_scanners.yaml``.

Nothing here is stored, and nothing here changes the level, the confidence or a
correlation. Private, documentation and the site's own public addresses are never
looked up. DNS lookups are bounded (timeout, a per-minute cap, a few at a time) and can
be turned off; off or failed, the answer is "unknown", never "not a scanner".
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import TYPE_CHECKING, Literal

from teufelsberg.geoip import Organisation
from teufelsberg.logging import get_logger
from teufelsberg.proxy_ranges import Operator
from teufelsberg.yamlload import safe_load

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

log = get_logger(__name__)

TIMEOUT_S = 2.0
PER_MINUTE = 60  # new lookups a minute; beyond, "unknown" until the next minute
AT_ONCE = 4
CACHE_SIZE = 10_000
KEEP_S = 24 * 3600  # an answer, either way
KEEP_UNKNOWN_S = 600  # a timeout or a failure: try again later
_NAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def organisation_of(runtime: Runtime, site_id: str, address: str | None) -> Organisation | None:
    """The organisation of a public address, or None: no database, no answer, a private
    address (the database refuses those) or one of the site's own public addresses."""
    orgs = runtime.organisations
    if orgs is None or not address:
        return None
    if runtime.ingest.indicators.is_own(site_id, address):
        return None
    return orgs.organisation(address)


# --- research scanners (ADR 0070, point 2) ------------------------------------------------------


@dataclass(frozen=True)
class Scanner:
    suffix: str
    operator: str
    url: str


@dataclass(frozen=True)
class ScannerAnswer:
    """``scanner``: the address is a listed research scanner, confirmed both ways;
    ``none``: it is not (no PTR, or a name off the list, or one that does not resolve
    back); ``unknown``: lookups are off, failed or were not made."""

    state: Literal["scanner", "none", "unknown"]
    scanner: Scanner | None = None
    name: str | None = None  # the confirmed PTR name, for a scanner


UNKNOWN = ScannerAnswer("unknown")
NONE = ScannerAnswer("none")


@lru_cache(maxsize=1)
def scanners() -> tuple[Scanner, ...]:
    """The list shipped with seetact; a bad entry is a programming error (tests read it)."""
    text = resources.files("teufelsberg.data").joinpath("research_scanners.yaml").read_text()
    out = []
    for item in (safe_load(text) or {}).get("scanners") or []:
        suffix = str(item["suffix"]).lower().strip(".")
        if not _NAME.match(suffix):
            raise ValueError(f"research_scanners.yaml: bad suffix {suffix!r}")
        out.append(Scanner(suffix, str(item["operator"]), str(item["url"])))
    return tuple(out)


def match(name: str) -> Scanner | None:
    """The listed scanner whose suffix ends the name, as a whole label (``.shodan.io``,
    never ``evilshodan.io`` nor ``shodan.io`` itself)."""
    name = name.lower().rstrip(".")
    for s in scanners():
        if name.endswith("." + s.suffix):
            return s
    return None


Ptr = Callable[[str], Awaitable[str | None]]
Forward = Callable[[str], Awaitable[set[str]]]


async def _ptr(ip: str) -> str | None:
    try:
        name, _aliases, _addrs = await asyncio.to_thread(socket.gethostbyaddr, ip)
    except (OSError, UnicodeError):
        return None
    return name


async def _forward(name: str) -> set[str]:
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(name, None)
    except (OSError, UnicodeError):
        return set()
    return {str(info[4][0]) for info in infos}


class ScannerLookup:
    """Forward-confirmed reverse DNS with a cache, a timeout, a per-minute cap and a few
    lookups at a time. ``enabled=False``: no query at all, every answer unknown."""

    def __init__(
        self,
        enabled: bool,
        *,
        ptr: Ptr = _ptr,
        forward: Forward = _forward,
        only_global: bool = True,
    ) -> None:
        self.enabled = enabled
        self.ptr, self.forward = ptr, forward
        self.only_global = only_global  # tests use documentation ranges
        self._cache: dict[str, tuple[float, ScannerAnswer]] = {}
        self._gate = asyncio.Semaphore(AT_ONCE)
        self._minute = 0
        self._spent = 0

    def cached(self, ip: str) -> ScannerAnswer:
        """The answer already known, without a query: for pages that show many
        addresses at once (the live display)."""
        found = self._cache.get(ip)
        if found is None or found[0] < time.monotonic():
            return UNKNOWN
        return found[1]

    async def lookup(self, ip: str) -> ScannerAnswer:
        if not self.enabled:
            return UNKNOWN
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return NONE
        if self.only_global and not addr.is_global:
            return NONE
        now = time.monotonic()
        found = self._cache.get(ip)
        if found is not None and found[0] >= now:
            return found[1]
        minute = int(now // 60)
        if minute != self._minute:
            self._minute, self._spent = minute, 0
        if self._spent >= PER_MINUTE:
            return UNKNOWN
        self._spent += 1
        try:
            async with self._gate:
                answer = await asyncio.wait_for(self._confirm(str(addr)), TIMEOUT_S)
        except TimeoutError:
            answer = UNKNOWN
        except Exception:  # a resolver fault never breaks a page
            log.warning("reverse_dns_failed")
            answer = UNKNOWN
        if len(self._cache) >= CACHE_SIZE:
            self._cache.clear()
        keep = KEEP_UNKNOWN_S if answer.state == "unknown" else KEEP_S
        self._cache[ip] = (now + keep, answer)
        return answer

    async def _confirm(self, ip: str) -> ScannerAnswer:
        name = await self.ptr(ip)
        if not name:
            return NONE
        name = name.lower().rstrip(".")
        scanner = match(name)
        if scanner is None:
            return NONE  # only listed names are worth the forward query
        if ip not in await self.forward(name):
            return NONE  # a PTR anyone could write: not confirmed
        return ScannerAnswer("scanner", scanner, name[:253])


def proxy_of(runtime: Runtime, address: str | None) -> Operator | None:
    """The CDN or reverse proxy whose published range holds the address (ADR 0070,
    point 3); None when none does, or when no list was ever read."""
    proxies = runtime.proxies
    return proxies.operator_of(address) if proxies is not None else None


async def scanner_of(runtime: Runtime, site_id: str, address: str | None) -> ScannerAnswer:
    """Whether a public actor address is a listed research scanner; the site's own
    addresses are never looked up."""
    lookup = runtime.scanners
    if lookup is None or not address:
        return UNKNOWN
    if runtime.ingest.indicators.is_own(site_id, address):
        return NONE
    return await lookup.lookup(address)
