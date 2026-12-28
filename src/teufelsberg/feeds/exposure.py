# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Exposure check (ADR 0058): what the internet sees on the site's own public addresses.

Once a day the feed asks Shodan or Censys, with the user's own key (ADR 0023), what their
internet-wide scans found on the addresses of the site (ADR 0057): open ports, the service
behind each, and the vulnerabilities the provider reports. seetact sends no packet to the
addresses and never asks the provider to scan them (no on-demand scan, no live rescan): it
reads data the provider already holds (ADR 0025).

- The first good read is a baseline: one ``exposure.baseline`` summary, plus one
  ``exposure.cve_new`` for each reported vulnerability that is on the KEV catalogue.
- Afterwards: ``exposure.service_new`` for a port that appears, ``exposure.service_gone``
  when one disappears, ``exposure.cve_new`` for a new vulnerability, or for a known one that
  KEV now lists. A KEV-listed vulnerability on a public address raises the level to at least
  3 (trigger ``exposure.kev_on_public_address``).
- An address the provider has no data on is said as such, never as "nothing exposed"
  (silence is not safety), and the services seen before are kept, not reported gone.
- At most ``MAX_LOOKUPS`` addresses a read: blocks are expanded up to that, and the rest is
  counted as not checked.
- The source's state keeps digests of the addresses with their ports and CVE ids: never an
  address (``check_state``), never the provider's text.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any, ClassVar, Literal

import httpx2 as httpx
from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.feeds import CoreFeed, FeedCore
from teufelsberg.feeds.http import FeedError, get
from teufelsberg.i18n import N_
from teufelsberg.ingest.indicators import IPNetwork
from teufelsberg.plugins.api import MAIN, EventIn, FileRef, PluginContext, choices_in_words

MAX_LOOKUPS = 32
MAX_ANSWER = 4 * 1024 * 1024
MAX_SERVICES = 200  # per address
MAX_CVES = 500  # per address
MAX_EVENTS = 50  # per read; beyond, one summary
TIMEOUT_S = 60.0
GAP_S = {"shodan": 1.1, "censys": 0.5}  # between lookups: the providers' request rates
STATE_KEY = "exposure"
PROVIDER_NAMES = {"shodan": "Shodan", "censys": "Censys"}
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_TRANSPORTS = frozenset({"tcp", "udp"})
# tests replace them with mock transports; None is the real network
TRANSPORT: httpx.AsyncBaseTransport | None = None


class ExposureOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["shodan", "censys"] = Field(
        default="shodan",
        title=N_("Data from"),
        description=N_("The service whose scans of the internet seetact reads."),
        json_schema_extra={
            **MAIN,
            **choices_in_words(
                {
                    "shodan": (
                        N_("Shodan"),
                        N_(
                            "A free account's API key is enough: looking up an address "
                            "uses no credits."
                        ),
                    ),
                    "censys": (
                        N_("Censys"),
                        N_("A personal access token; a free account has a monthly allowance."),
                    ),
                }
            ),
        },
    )
    key_file: FileRef = Field(
        title=N_("API key"),
        description=N_("Your Shodan API key, or your Censys personal access token."),
    )
    organization_id: Annotated[str, Field(pattern=r"^[0-9a-fA-F-]{8,64}$")] | None = Field(
        default=None,
        title=N_("Censys organization"),
        description=N_("Censys only: the organization ID, when your token belongs to one."),
    )
    interval_h: int = Field(
        default=24,
        ge=12,
        le=168,
        title=N_("Check every"),
        description=N_("How often seetact asks again, in hours."),
    )


# --- what a provider says ---------------------------------------------------------------


@dataclass(frozen=True)
class Service:
    port: int
    transport: str
    label: str | None  # product and version, as the provider names them; display only

    @property
    def key(self) -> str:
        return f"{self.port}/{self.transport}"


@dataclass(frozen=True)
class Seen:
    services: tuple[Service, ...]
    cves: frozenset[str]
    cve_port: Mapping[str, str] = field(default_factory=dict)  # CVE -> "port/transport"


def _text(value: Any, limit: int = 60) -> str | None:
    if not isinstance(value, str):
        return None
    clean = " ".join("".join(c if c.isprintable() else " " for c in value).split())
    return clean[:limit] or None


def _port(value: Any) -> int | None:
    return (
        value
        if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 65536
        else None
    )


def _cves(value: Any) -> set[str]:
    """CVE ids from a provider's vulns: a mapping keyed by id, a list of ids or of objects."""
    found: set[str] = set()
    items: Iterable[Any] = (
        value.keys() if isinstance(value, Mapping) else value if isinstance(value, list) else ()
    )
    for item in list(items)[:MAX_CVES]:
        text = (
            item.get("id") or item.get("cve_id") or item.get("cve")
            if isinstance(item, Mapping)
            else item
        )
        if isinstance(text, str) and _CVE.fullmatch(text.strip().upper()):
            found.add(text.strip().upper())
    return found


def _seen(services: list[Service], cve_port: dict[str, str], extra: set[str]) -> Seen:
    unique: dict[str, Service] = {}
    for s in services[:MAX_SERVICES]:
        unique.setdefault(s.key, s)
    cves = set(cve_port) | extra
    return Seen(tuple(unique.values()), frozenset(sorted(cves)[:MAX_CVES]), cve_port)


def parse_shodan(data: Any) -> Seen:
    """``GET /shodan/host/{ip}``: ``data`` holds one banner per service."""
    if not isinstance(data, Mapping):
        raise FeedError("the answer is not a host record", code="exposure_invalid")
    services: list[Service] = []
    cve_port: dict[str, str] = {}
    found = data.get("data")
    banners: list[Any] = found if isinstance(found, list) else []
    for banner in banners[:MAX_SERVICES]:
        if not isinstance(banner, Mapping):
            continue
        port = _port(banner.get("port"))
        if port is None:
            continue
        transport = str(banner.get("transport") or "tcp").lower()
        transport = transport if transport in _TRANSPORTS else "tcp"
        product, version = _text(banner.get("product"), 40), _text(banner.get("version"), 20)
        label = " ".join(p for p in (product, version) if p) or None
        service = Service(port, transport, label)
        services.append(service)
        for cve in _cves(banner.get("vulns")):
            cve_port.setdefault(cve, service.key)
    known = {s.key for s in services}
    for port in data.get("ports") or []:
        if _port(port) is not None and f"{port}/tcp" not in known and f"{port}/udp" not in known:
            services.append(Service(port, "tcp", None))
    return _seen(services, cve_port, _cves(data.get("vulns")))


def parse_censys(data: Any) -> Seen:
    """``GET /v3/global/asset/host/{ip}``: ``result.resource.services``."""
    result = data.get("result") if isinstance(data, Mapping) else None
    host = result.get("resource") if isinstance(result, Mapping) else None
    if not isinstance(host, Mapping):
        raise FeedError("the answer is not a host record", code="exposure_invalid")
    services: list[Service] = []
    cve_port: dict[str, str] = {}
    found = host.get("services")
    listed: list[Any] = found if isinstance(found, list) else []
    for item in listed[:MAX_SERVICES]:
        if not isinstance(item, Mapping):
            continue
        port = _port(item.get("port"))
        if port is None:
            continue
        transport = str(item.get("transport_protocol") or "tcp").lower()
        transport = transport if transport in _TRANSPORTS else "tcp"
        label = None
        software = item.get("software")
        if isinstance(software, list) and software and isinstance(software[0], Mapping):
            first = software[0]
            label = (
                " ".join(
                    p
                    for p in (_text(first.get("product"), 40), _text(first.get("version"), 20))
                    if p
                )
                or None
            )
        label = label or _text(item.get("protocol"), 20)
        service = Service(port, transport, label)
        services.append(service)
        for cve in _cves(item.get("vulns")):
            cve_port.setdefault(cve, service.key)
    return _seen(services, cve_port, _cves(host.get("vulns")))


async def lookup(
    http: httpx.AsyncClient, options: ExposureOptions, key: str, address: str
) -> Seen | None:
    """What the provider holds on ``address``; None when it has no data on it (404). The
    request carries the key: it never follows a redirect, and no message repeats the URL."""
    if options.provider == "shodan":
        url = f"https://api.shodan.io/shodan/host/{address}?key={key}"
        headers: dict[str, str] = {}
    else:
        url = f"https://api.platform.censys.io/v3/global/asset/host/{address}"
        if options.organization_id:
            url += f"?organization_id={options.organization_id}"
        headers = {"Authorization": f"Bearer {key}", "Accept": "application/json"}
    try:
        raw = await get(http, url, MAX_ANSWER, headers=headers, follow_redirects=False)
    except FeedError as exc:
        if exc.status == 404:
            return None
        raise
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FeedError("the answer is not JSON", code="exposure_invalid") from exc
    return parse_shodan(data) if options.provider == "shodan" else parse_censys(data)


# --- which addresses ---------------------------------------------------------------------


def _size(net: IPNetwork) -> int:
    """How many addresses of a block are looked up: an IPv4 block's network and broadcast
    addresses are not hosts."""
    if net.num_addresses == 1:
        return 1
    return max(net.num_addresses - 2, 1) if net.version == 4 else net.num_addresses


def addresses(own: Iterable[IPNetwork], cap: int = MAX_LOOKUPS) -> tuple[list[str], int]:
    """The single addresses to look up, at most ``cap``, and how many are left out."""
    nets = sorted(own, key=lambda n: (n.version, int(n.network_address)))
    out: list[str] = []
    for net in nets:
        hosts: Iterable[Any] = [net.network_address] if net.num_addresses == 1 else net.hosts()
        for ip in hosts:
            if len(out) >= cap:
                break
            out.append(str(ip))
    return out, max(sum(_size(n) for n in nets) - len(out), 0)


def digest(address: str) -> str:
    return hashlib.sha256(address.encode()).hexdigest()[:20]


# --- comparing reads ---------------------------------------------------------------------


@dataclass
class Read:
    seen: dict[str, Seen | None]  # address -> what the provider holds (None: no data)
    not_checked: int
    failed: int = 0


def _event(
    category: str, kind: str, severity: int, now: datetime, target: str | None, **attributes: Any
) -> EventIn:
    return EventIn(
        category=category,
        type=kind,
        observed_at=now,
        severity=severity,
        target=target,
        attributes={k: v for k, v in attributes.items() if v is not None},
    )


def compare(
    read: Read,
    state: Mapping[str, Any],
    provider: str,
    kev: Any,
    now: datetime,
) -> tuple[list[EventIn], dict[str, Any]]:
    """The events this read raises against the stored state, and the new state."""
    stored = state.get("hosts")
    before: Mapping[str, Any] = stored if isinstance(stored, Mapping) else {}
    first = not state.get("baseline")
    hosts: dict[str, Any] = {k: v for k, v in before.items() if isinstance(v, Mapping)}
    events: list[EventIn] = []
    name = PROVIDER_NAMES[provider]
    totals = {"services": 0, "cves": 0, "kev": 0, "no_data": 0}

    def listed(cve: str) -> bool | None:
        try:
            status = kev(cve) if kev is not None else "unknown"
        except Exception:
            status = "unknown"
        return True if status == "listed" else False if status == "absent" else None

    for address, seen in sorted(read.seen.items()):
        d = digest(address)
        old = hosts.get(d) or {}
        if seen is None:  # no data: keep what was seen before, say nothing is gone
            totals["no_data"] += 1
            continue
        ports_before = set(old.get("p") or [])
        cves_before = set(old.get("c") or [])
        kev_before = set(old.get("k") or [])
        ports_now = {s.key for s in seen.services}
        kev_now = {c for c in seen.cves if listed(c) is True}
        totals["services"] += len(ports_now)
        totals["cves"] += len(seen.cves)
        totals["kev"] += len(kev_now)
        hosts[d] = {"p": sorted(ports_now), "c": sorted(seen.cves), "k": sorted(kev_now)}
        if not first:
            for s in seen.services:
                if s.key not in ports_before:
                    events.append(
                        _event(
                            "network",
                            "exposure.service_new",
                            40,
                            now,
                            address,
                            exposure_address=address,
                            exposure_port=s.port,
                            exposure_transport=s.transport,
                            exposure_service=s.label,
                            exposure_provider=name,
                        )
                    )
            for key in sorted(ports_before - ports_now):
                port, _, transport = key.partition("/")
                events.append(
                    _event(
                        "network",
                        "exposure.service_gone",
                        10,
                        now,
                        address,
                        exposure_address=address,
                        exposure_port=int(port) if port.isdigit() else None,
                        exposure_transport=transport or None,
                        exposure_provider=name,
                    )
                )
        for cve in sorted(seen.cves):
            is_kev = cve in kev_now
            new = cve not in cves_before
            newly_listed = is_kev and cve not in kev_before
            if (first and not is_kev) or not (new or newly_listed):
                continue
            port = seen.cve_port.get(cve)
            events.append(
                _event(
                    "vulnerability",
                    "exposure.cve_new",
                    80 if is_kev else 50,
                    now,
                    address,
                    cve=cve,
                    exposed=True,
                    kev_listed=is_kev,
                    exposure_address=address,
                    exposure_port=int(port.partition("/")[0]) if port else None,
                    exposure_provider=name,
                )
            )
    if first:
        events.insert(
            0,
            _event(
                "network",
                "exposure.baseline",
                20,
                now,
                None,
                exposure_provider=name,
                exposure_checked=len(read.seen),
                exposure_no_data=totals["no_data"],
                exposure_not_checked=read.not_checked,
                exposure_services=totals["services"],
                exposure_cves=totals["cves"],
                exposure_kev=totals["kev"],
            ),
        )
    if len(events) > MAX_EVENTS:
        rest = len(events) - (MAX_EVENTS - 1)
        events = events[: MAX_EVENTS - 1]
        events.append(
            _event(
                "network",
                "exposure.more",
                20,
                now,
                None,
                exposure_provider=name,
                exposure_more=rest,
            )
        )
    kept = {digest(a) for a in read.seen}
    hosts = {k: v for k, v in hosts.items() if k in kept}  # an address removed is forgotten
    return events, {"baseline": True, "hosts": hosts}


# --- the feed ----------------------------------------------------------------------------


class ExposureFeed(CoreFeed):
    name: ClassVar[str] = "exposure-check"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    source_class: ClassVar[str] = "exposure"
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"cve", "exposed", "kev_listed"}
    )
    title: ClassVar[str] = "Exposure check (Shodan or Censys)"
    short_title: ClassVar[str] = "Exposure check"
    tagline: ClassVar[str] = "What the internet sees on your public addresses"
    summary: ClassVar[str] = (
        "Once a day, seetact asks Shodan or Censys, with your own key, which ports, services "
        "and known vulnerabilities their scans found on your site's public addresses (set "
        "under Settings, Site). seetact sends nothing to your addresses: it reads what the "
        "provider already knows, and tells you when something new appears."
    )
    options_model = ExposureOptions

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return (3 * int(options.get("interval_h", 24)) + 1) * 3600

    async def run_feed(self, ctx: PluginContext, core: FeedCore) -> None:
        options = ExposureOptions.model_validate(dict(ctx.options))
        interval_s = options.interval_h * 3600
        async with httpx.AsyncClient(
            timeout=TIMEOUT_S,
            follow_redirects=False,
            transport=TRANSPORT,
            headers={"User-Agent": "teufelsberg-exposure-check"},
        ) as http:
            if await core.wait_first(ctx, interval_s):
                return
            while True:
                await self.poll(ctx, core, http, options)
                if await core.wait_next(ctx, interval_s):
                    return

    def _key(self, ctx: PluginContext) -> str:
        try:
            key = ctx.secret("key_file").strip()
        except (OSError, KeyError) as exc:
            raise FeedError("the key cannot be read", code="key_unreadable") from exc
        if not key or len(key) > 512 or any(not c.isprintable() or c.isspace() for c in key):
            raise FeedError("the key file holds no usable key", code="key_invalid")
        return key

    async def poll(
        self,
        ctx: PluginContext,
        core: FeedCore,
        http: httpx.AsyncClient,
        options: ExposureOptions,
        now: datetime | None = None,
        gap_s: float | None = None,
    ) -> None:
        now = now or datetime.now(UTC)
        own = core.indicators.own(core.site_id) if core.indicators is not None else ()
        wanted, not_checked = addresses(own)
        if not wanted:
            await ctx.report_error(
                "the site has no public addresses: set them under Settings, Site",
                code="no_public_addresses",
            )
            return
        try:
            key = self._key(ctx)
        except FeedError as exc:
            await core.report(ctx, exc)
            return
        read = Read({}, not_checked)
        failures: list[FeedError] = []
        gap = GAP_S[options.provider] if gap_s is None else gap_s
        for i, address in enumerate(wanted):
            if i and gap:
                await asyncio.sleep(gap)
            try:
                read.seen[address] = await lookup(http, options, key, address)
            except FeedError as exc:
                if exc.code == "rate_limited" or exc.status in (401, 403):
                    await core.report(ctx, exc)  # the rest would fail the same way
                    return
                failures.append(exc)
        if not read.seen:
            await core.report(ctx, failures[0])
            return
        state = await ctx.load_state()
        found = state.get(STATE_KEY)
        saved: Mapping[str, Any] = found if isinstance(found, Mapping) else {}
        events, new_state = compare(read, saved, options.provider, core.kev, now)
        await ctx.save_state({**state, STATE_KEY: new_state})
        if events:
            await ctx.submit(events)
        if failures:  # after the events: a failed address never hides another's findings
            await core.report(ctx, failures[0])
        elif not events:
            await ctx.heartbeat()
