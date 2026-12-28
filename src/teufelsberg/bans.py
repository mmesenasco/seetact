# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""An active CrowdSec ban on the address of an event, shown beside the event.

A sensor on the perimeter may only watch while CrowdSec stops the same address further
along, and a ban from the community list makes no alert. seetact asks the Local API when
a person opens the event. What it learns is context: it does not prove that a bouncer was
on the path, nor that the ban was there when the event happened, so the outcome the
source reported stays, and nothing counts as blocked because of it."""

from __future__ import annotations

import ipaddress
import time
from collections import OrderedDict
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, ClassVar, Literal

import httpx2

from teufelsberg.collectors.crowdsec.decisions import Ban, LookupFailed, active_ban
from teufelsberg.ingest.limits import SlidingWindow
from teufelsberg.logging import get_logger

if TYPE_CHECKING:
    from teufelsberg.db.models import Event
    from teufelsberg.runtime import Runtime

log = get_logger(__name__)
PLUGIN = "crowdsec"
KEEP_S = 120.0
MAX_KEPT = 500
PER_MINUTE = 60  # questions to one Local API; past it, the answer is "not known"

Status = Literal["banned", "none", "unknown", "not_set_up"]


class ActiveBans:
    # tests replace it with a fake Local API
    transport: ClassVar[httpx2.AsyncBaseTransport | None] = None

    def __init__(self, runtime: Runtime) -> None:
        self.runtime = runtime
        self._kept: OrderedDict[tuple[str, str], tuple[float, Ban | None]] = OrderedDict()
        self._rates: dict[str, SlidingWindow] = {}

    def sources(self, site_id: str) -> list[str]:
        """The site's CrowdSec sources seetact can ask."""
        return sorted(
            name
            for name, src in self.runtime.sources.items()
            if src.site_id == site_id
            and src.plugin.name == PLUGIN
            and src.options.get("lapi_url")
            and src.options.get("bouncer_key_file")
        )

    def applies(self, event: Event) -> bool:
        """An address from outside, on a site with a CrowdSec to ask."""
        if not event.actor or event.actor_internal or not self.sources(event.site_id):
            return False
        try:
            ipaddress.ip_address(event.actor)
        except ValueError:
            return False
        return True

    async def of(self, event: Event) -> dict[str, Any]:
        out: dict[str, Any] = {"status": "not_set_up", "until": None, "scenario": None}
        out |= {"origin": None, "source": None}
        if not self.applies(event):
            return out
        failed = False
        best: tuple[str, Ban] | None = None
        for name in self.sources(event.site_id):
            try:
                ban = await self._ask(name, str(event.actor))
            except LookupFailed as exc:
                log.info("crowdsec_ban_lookup_failed", source=name, reason=str(exc))
                failed = True
                continue
            if ban is not None and (best is None or ban.until > best[1].until):
                best = (name, ban)
        if best is not None:
            name, ban = best
            return {
                "status": "banned",
                "until": ban.until.isoformat(),
                "scenario": ban.scenario,
                "origin": ban.origin,
                "source": name,
            }
        # one that did not answer may hold a ban: never said as "none"
        return {**out, "status": "unknown" if failed else "none"}

    async def _ask(self, name: str, address: str) -> Ban | None:
        now = datetime.now(UTC)
        kept = self._kept.get((name, address))
        if kept is not None and time.monotonic() - kept[0] < KEEP_S:
            ban = kept[1]
            return ban if ban is None or ban.until > now else None
        rate = self._rates.setdefault(name, SlidingWindow(PER_MINUTE))
        if not rate.hit(now):
            raise LookupFailed("too many questions")
        src = self.runtime.sources[name]
        try:
            key = self.runtime.plugin_host.context(name).secret("bouncer_key_file")
        except (KeyError, OSError) as exc:
            raise LookupFailed("no key") from exc
        ban = await active_ban(
            str(src.options["lapi_url"]), key, address, now, transport=self.transport
        )
        self._kept[(name, address)] = (time.monotonic(), ban)
        self._kept.move_to_end((name, address))
        while len(self._kept) > MAX_KEPT:
            self._kept.popitem(last=False)
        return ban
