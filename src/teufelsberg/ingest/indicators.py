# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Indicator lists of the user's feeds, in memory, for matching at ingest (ADR 0040).

Each ``ioc-feed`` source holds the current list its provider publishes: addresses and
networks. The ingest pipeline asks whether an event's actor or peer is listed; the
answer names the feeds and whether one of them lists command-and-control servers.

Lists are replaced whole by their feed. A feed that is retired or paused stops
matching at once: lookups only consult feeds that are active sources.
"""

from __future__ import annotations

import bisect
import ipaddress
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

Kind = Literal["malicious", "c2"]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


MAX_LABELS = 8
MAX_NAMES = 5
_LABEL = re.compile(r"[^a-z0-9_.:-]+")
_NAME = re.compile(r"[^A-Za-z0-9 ._()/&+-]+")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")


@dataclass(frozen=True)
class Context:
    """What a source says about an indicator, beyond the address (ADR 0052): shown on a
    matching event and given to the AI triage as data; the level never depends on it.
    Third-party text: bounded and reduced to safe characters here, escaped when shown."""

    confidence: int | None = None  # 0-100
    labels: tuple[str, ...] = ()  # lower-case words: c2, cobalt-strike, tlp:green
    names: tuple[str, ...] = ()  # the actor, malware or campaign it indicates
    title: str | None = None  # free text: shown, never sent to a model
    first_seen: str | None = None  # YYYY-MM-DD

    @classmethod
    def of(
        cls,
        *,
        confidence: Any = None,
        labels: Iterable[Any] = (),
        names: Iterable[Any] = (),
        title: Any = None,
        first_seen: Any = None,
    ) -> Context:
        level = (
            confidence
            if isinstance(confidence, int)
            and not isinstance(confidence, bool)
            and 0 <= confidence <= 100
            else None
        )
        tidy_labels = sorted(
            {
                _LABEL.sub("-", str(x)[:64].strip().lower()).strip("-")
                for x in list(labels)[:50]
                if str(x).strip()
            }
            - {""}
        )[:MAX_LABELS]
        tidy_names = sorted(
            {" ".join(_NAME.sub(" ", str(x)[:64]).split()) for x in list(names)[:50]} - {""}
        )[:MAX_NAMES]
        text = " ".join(str(title).split())[:120] if isinstance(title, str) else ""
        seen = str(first_seen)[:10] if isinstance(first_seen, str) else ""
        return cls(
            level,
            tuple(tidy_labels),
            tuple(tidy_names),
            text or None,
            seen if _DATE.match(seen) else None,
        )

    def merge(self, other: Context) -> Context:
        """Two indicators for one address: the higher confidence, both sets of words."""
        return Context.of(
            confidence=max(
                (c for c in (self.confidence, other.confidence) if c is not None), default=None
            ),
            labels=[*self.labels, *other.labels],
            names=[*self.names, *other.names],
            title=self.title or other.title,
            first_seen=min(
                (d for d in (self.first_seen, other.first_seen) if d is not None), default=None
            ),
        )

    def dump(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.confidence is not None:
            out["confidence"] = self.confidence
        if self.labels:
            out["labels"] = list(self.labels)
        if self.names:
            out["names"] = list(self.names)
        if self.title:
            out["title"] = self.title
        if self.first_seen:
            out["first_seen"] = self.first_seen
        return out

    @classmethod
    def load(cls, data: Any) -> Context | None:
        if not isinstance(data, Mapping) or not data:
            return None
        return cls.of(
            **{k: data.get(k) for k in ("confidence", "title", "first_seen")},
            labels=data.get("labels") or (),
            names=data.get("names") or (),
        )


@dataclass(frozen=True)
class FeedList:
    """One feed's indicators: exact addresses, and networks merged into disjoint ranges."""

    kind: Kind
    exact: frozenset[tuple[int, int]]  # (version, address as int)
    starts: Mapping[int, tuple[int, ...]]  # version -> sorted range starts
    ends: Mapping[int, tuple[int, ...]]  # version -> matching range ends
    size: int
    # the part a feed names as command-and-control servers, when it says so per indicator
    # (TAXII, MISP; ADR 0052); the rest has the list's own kind
    c2_part: FeedList | None = None
    # what the source says about each indicator, by canonical network (ADR 0052)
    contexts: Mapping[str, Context] = field(default_factory=dict)

    def is_c2(self, ip: IPAddress) -> bool:
        return self.kind == "c2" or (self.c2_part is not None and ip in self.c2_part)

    def context(self, ip: IPAddress) -> Context | None:
        """The context of the indicator that lists ``ip``: its own address first, then
        the networks that hold it (merged)."""
        if not self.contexts:
            return None
        exact = self.contexts.get(f"{ip}/{ip.max_prefixlen}")
        if exact is not None:
            return exact
        found: Context | None = None
        for text, context in self.contexts.items():
            if text.endswith(f"/{ip.max_prefixlen}"):
                continue
            net = ipaddress.ip_network(text)
            if net.version == ip.version and ip in net:
                found = context if found is None else found.merge(context)
        return found

    @classmethod
    def mixed(
        cls,
        kind: Kind,
        networks: Iterable[IPNetwork],
        c2: Iterable[IPNetwork],
        contexts: Mapping[str, Context] | None = None,
    ) -> FeedList:
        """All ``networks``, of which ``c2`` are command-and-control servers."""
        c2 = list(c2)
        whole = cls.of(kind, [*networks, *c2])
        part = cls.of("c2", c2) if c2 and kind != "c2" else None
        return cls(
            whole.kind,
            whole.exact,
            whole.starts,
            whole.ends,
            whole.size,
            part,
            dict(contexts or {}),
        )

    @classmethod
    def of(cls, kind: Kind, networks: Iterable[IPNetwork]) -> FeedList:
        exact: set[tuple[int, int]] = set()
        ranges: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        size = 0
        for net in networks:
            size += 1
            if net.num_addresses == 1:
                exact.add((net.version, int(net.network_address)))
            else:
                ranges[net.version].append((int(net.network_address), int(net.broadcast_address)))
        starts: dict[int, tuple[int, ...]] = {}
        ends: dict[int, tuple[int, ...]] = {}
        for version, items in ranges.items():
            merged: list[list[int]] = []
            for start, end in sorted(items):
                if merged and start <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([start, end])
            starts[version] = tuple(r[0] for r in merged)
            ends[version] = tuple(r[1] for r in merged)
        return cls(kind, frozenset(exact), starts, ends, size)

    def __contains__(self, ip: IPAddress) -> bool:
        value = int(ip)
        if (ip.version, value) in self.exact:
            return True
        starts = self.starts.get(ip.version, ())
        i = bisect.bisect_right(starts, value) - 1
        return i >= 0 and value <= self.ends[ip.version][i]


@dataclass(frozen=True)
class Match:
    feeds: tuple[str, ...]  # feed (source) names, sorted
    c2: bool  # one of them lists command-and-control servers
    contexts: tuple[tuple[str, Context], ...] = ()  # (feed, what it says), when it says


@dataclass
class IndicatorIndex:
    """Lists by site and feed name; ``active`` says which feeds may match now."""

    active: Callable[[str], bool] = lambda name: True
    # an address in a CDN's or proxy's published range (ADR 0070): never an attacker
    # matched against the lists; set by the core when the ranges are read
    proxy: Callable[[str], bool] = lambda address: False
    _lists: dict[str, dict[str, FeedList]] = field(default_factory=dict)
    # site_id -> the site's own public addresses (ADR 0057): never an attacker at ingest,
    # and checked against each list as it is read
    _own: dict[str, tuple[IPNetwork, ...]] = field(default_factory=dict)

    def set_own(self, site_id: str, networks: tuple[IPNetwork, ...]) -> None:
        self._own[site_id] = networks

    def own(self, site_id: str) -> tuple[IPNetwork, ...]:
        return self._own.get(site_id, ())

    def is_own(self, site_id: str, address: str | None) -> bool:
        nets = self._own.get(site_id)
        if not nets or address is None:
            return False
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(ip in n for n in nets)

    def replace(self, site_id: str, feed: str, listed: FeedList) -> None:
        self._lists.setdefault(site_id, {})[feed] = listed

    def drop(self, site_id: str, feed: str) -> None:
        self._lists.get(site_id, {}).pop(feed, None)

    def has_lists(self, site_id: str) -> bool:
        return any(self.active(f) for f in self._lists.get(site_id, {}))

    def kinds(self, site_id: str) -> dict[str, Kind]:
        """What each active list of the site holds: ``malicious`` or ``c2``."""
        return {
            name: listed.kind
            for name, listed in self._lists.get(site_id, {}).items()
            if self.active(name)
        }

    def match(self, site_id: str, address: str | None) -> Match | None:
        if address is None:
            return None
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None
        found = [
            (name, listed)
            for name, listed in self._lists.get(site_id, {}).items()
            if self.active(name) and ip in listed
        ]
        if not found:
            return None
        found.sort(key=lambda f: f[0])
        contexts = tuple(
            (name, context) for name, listed in found if (context := listed.context(ip)) is not None
        )
        return Match(
            tuple(name for name, _ in found),
            any(listed.is_c2(ip) for _, listed in found),
            contexts,
        )
