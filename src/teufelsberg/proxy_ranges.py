# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""CDN and reverse-proxy address ranges (ADR 0070, point 3).

When a site sits behind a CDN and its origin does not take the client address from the
proxy's header, every tool at the origin reports the proxy's addresses as attackers.
seetact reads the ranges each operator publishes, at run time, once a day, under the
operator's terms (they are not shipped), and keeps the last good copy in
``data_dir/network/proxies.json``. An event whose actor is in such a range is not
matched against indicator lists, not counted as an attacker on the live display, and
the source is pointed out. Nothing here changes the level or the confidence.

First operator: Cloudflare (``GET https://api.cloudflare.com/client/v4/ips``, no key).
Others (Fastly, Amazon CloudFront, Bunny) follow, each checked in the PR that adds it.
"""

from __future__ import annotations

import ipaddress
import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx

from teufelsberg.feeds.http import FeedError, fetch
from teufelsberg.logging import get_logger

log = get_logger(__name__)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
MAX_DOWNLOAD = 256 * 1024
MAX_RANGES = 500
MIN_PREFIX = {4: 8, 6: 16}  # a range wider than this is no CDN's: refused
TIMEOUT_S = 30.0
NOTICE_DAYS = 7  # Needs attention closes after this long without such events


@dataclass(frozen=True)
class Operator:
    key: str
    name: str
    url: str
    header: str  # where the origin finds the visitor's address
    parse: Callable[[Any], list[str]]


def _cloudflare(doc: Any) -> list[str]:
    result = doc.get("result") if isinstance(doc, dict) else None
    if not isinstance(result, dict) or doc.get("success") is not True:
        raise FeedError("Cloudflare's answer has no list", code="invalid_list")
    out: list[str] = []
    for key in ("ipv4_cidrs", "ipv6_cidrs"):
        values = result.get(key)
        if not isinstance(values, list):
            raise FeedError("Cloudflare's answer has no list", code="invalid_list")
        out += [str(v) for v in values]
    return out


OPERATORS: dict[str, Operator] = {
    "cloudflare": Operator(
        "cloudflare",
        "Cloudflare",
        "https://api.cloudflare.com/client/v4/ips",
        "CF-Connecting-IP",
        _cloudflare,
    ),
}


def checked(values: list[str], only_global: bool = True) -> tuple[IPNetwork, ...]:
    """An operator's ranges, refused whole when any entry is not a plausible CDN range:
    a list that could cover half the internet would hide real attackers."""
    if not values or len(values) > MAX_RANGES:
        raise FeedError(f"{len(values)} ranges", code="invalid_list")
    nets: list[IPNetwork] = []
    for value in values:
        try:
            net = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError as exc:
            raise FeedError("an entry is not an address range", code="invalid_list") from exc
        if net.prefixlen < MIN_PREFIX[net.version]:
            raise FeedError(f"a range is too wide: /{net.prefixlen}", code="invalid_list")
        if only_global and not net.is_global:
            raise FeedError("a range is not a public one", code="invalid_list")
        nets.append(net)
    return tuple(nets)


class ProxyRanges:
    """The ranges in memory, with the last good copy on disk."""

    def __init__(self, data_dir: Path, *, only_global: bool = True) -> None:
        self.path = data_dir / "network" / "proxies.json"
        self.only_global = only_global  # tests use documentation ranges
        self.ranges: dict[str, tuple[IPNetwork, ...]] = {}
        self.state: dict[str, dict[str, Any]] = {}
        self._notices: dict[str, tuple[datetime, list[tuple[str, str]]]] = {}

    def load(self) -> None:
        """The last good copy, if any; a bad file is ignored (the next read replaces it)."""
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        for key, entry in (doc if isinstance(doc, dict) else {}).items():
            if key not in OPERATORS or not isinstance(entry, dict):
                continue
            try:
                self.ranges[key] = checked(list(entry.get("ranges") or []), self.only_global)
            except FeedError:
                log.warning("proxy_ranges_file_bad", operator=key)
                continue
            self.state[key] = {"read_at": entry.get("read_at"), "last_error": None}

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        doc = {
            key: {
                "read_at": self.state.get(key, {}).get("read_at"),
                "ranges": [str(n) for n in nets],
            }
            for key, nets in self.ranges.items()
        }
        tmp = self.path.with_suffix(".part")
        tmp.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)

    def operator_of(self, address: str | None) -> Operator | None:
        """The CDN or proxy whose published range holds the address; None when none does
        or no list was ever read ("unknown": nothing is excluded then)."""
        if not address or not self.ranges:
            return None
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None
        for key, nets in self.ranges.items():
            if any(ip in n for n in nets):
                return OPERATORS[key]
        return None

    def status(self) -> dict[str, Any]:
        return {
            key: {
                "name": op.name,
                "ranges": len(self.ranges.get(key, ())),
                "read_at": self.state.get(key, {}).get("read_at"),
                "last_error": self.state.get(key, {}).get("last_error"),
            }
            for key, op in OPERATORS.items()
        }

    async def update(self, http: httpx.AsyncClient, now: datetime) -> None:
        """Read every operator's list; a failure keeps its last good copy."""
        changed = False
        for key, op in OPERATORS.items():
            entry = self.state.setdefault(key, {"read_at": None, "last_error": None})
            try:
                done = await fetch(http, op.url, MAX_DOWNLOAD, follow_redirects=False)
                try:
                    doc = json.loads(done.body)
                except ValueError as exc:
                    raise FeedError("the answer is not JSON", code="invalid_list") from exc
                nets = checked(op.parse(doc), self.only_global)
            except FeedError as exc:
                entry["last_error"] = exc.code
                log.warning("proxy_ranges_failed", operator=key, code=exc.code)
                continue
            self.ranges[key] = nets
            entry.update(read_at=now.isoformat(), last_error=None)
            changed = True
        if changed:
            self._save()
        self._notices.clear()

    # --- Needs attention (ADR 0070, point 3) --------------------------------------------------

    def notices_cached(self, site_id: str, now: datetime) -> list[tuple[str, str]] | None:
        found = self._notices.get(site_id)
        if found is None or found[0] < now:
            return None
        return found[1]

    def remember(self, site_id: str, now: datetime, notices: list[tuple[str, str]]) -> None:
        self._notices[site_id] = (now + timedelta(minutes=5), notices)


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=TIMEOUT_S, headers={"User-Agent": "teufelsberg-proxies"})


async def run_loop(ranges: ProxyRanges, pause: Any, interval_h: float = 24.0) -> None:
    """Read once a day; the first read waits a little after start (restart loops)."""
    if await pause(120.0):
        return
    async with client() as http:
        while True:
            try:
                await ranges.update(http, datetime.now(UTC))
            except Exception:
                log.exception("proxy_ranges_crashed")
            if await pause(interval_h * 3600):
                return
