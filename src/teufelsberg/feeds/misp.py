# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""MISP indicator source (ADR 0052).

The user names a MISP instance and the key of a user account there. The feed asks
``/attributes/restSearch`` for address attributes (``ip-src``, ``ip-dst`` and their
``|port`` forms) that are published, not deleted and marked for detection (``to_ids``),
from the last N days, optionally filtered by tags. An attribute tagged with one of the
C2 tags (by default ``kill-chain:Command and Control``) names a command-and-control
server; the others have the feed's kind.

- The list is published like ``ioc-feed``'s (feeds/ioc.py): each read replaces it, the
  last good one is kept on any failure or when an answer comes back empty after a list,
  private ranges and networks too wide are skipped, and the 7-day look-back runs for
  added addresses.
- restSearch is a search sent with POST: it changes nothing on the instance.
- Everything the instance returns is untrusted: pages and bodies are capped, redirects
  are not followed (the request carries the key), only error codes reach evidence.
- No ``pymisp``: one endpoint, read with seetact's own client (ADR 0052).
"""

from __future__ import annotations

import json
import re
import ssl
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, ClassVar, Literal, Self

import httpx2 as httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from teufelsberg.feeds import CoreFeed, FeedCore
from teufelsberg.feeds.http import FeedError, answered, untrusted, why_closed
from teufelsberg.feeds.ioc import _nets, check, publish, stored, stored_c2, stored_contexts
from teufelsberg.i18n import N_
from teufelsberg.ingest.indicators import Context, FeedList, IPNetwork, Kind
from teufelsberg.plugins.api import MAIN, FileRef, PluginContext

TYPES = ["ip-src", "ip-dst", "ip-src|port", "ip-dst|port"]
PAGE_SIZE = 5000
MAX_PAGES = 200
MAX_PAGE_BYTES = 32 * 1024 * 1024
TIMEOUT_S = 120.0
DEFAULT_C2_TAGS = ["kill-chain:Command and Control"]


class MispOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(
        pattern=r"^https://",
        max_length=2048,
        title=N_("MISP address"),
        description=N_("The HTTPS address of the MISP instance."),
        json_schema_extra=MAIN,
    )
    key_file: FileRef = Field(
        title=N_("Authentication key"),
        description=N_("The key of a MISP user that may read the events to share."),
    )
    ca_certificate: FileRef | None = Field(
        default=None,
        title=N_("Certificate authority"),
        description=N_(
            "For a server with its own certificate authority: its certificate in PEM, "
            "trusted besides the public ones."
        ),
    )
    client_certificate: FileRef | None = Field(
        default=None,
        title=N_("Client certificate"),
        description=N_(
            "For a server that asks for one: the certificate seetact shows it, in PEM, "
            "with its chain."
        ),
    )
    client_key_pem: FileRef | None = Field(
        default=None,
        title=N_("Client certificate key"),
        description=N_("The private key of the client certificate, in PEM."),
    )
    client_key_password: FileRef | None = Field(
        default=None,
        title=N_("Client certificate key password"),
        description=N_("The password of that key, when it has one."),
    )
    kind: Kind = Field(
        default="malicious",
        title=N_("What the attributes name"),
        description=N_(
            "c2: command-and-control servers. malicious: listed addresses; an attribute "
            "with a C2 tag still counts as C2."
        ),
        json_schema_extra=MAIN,
    )
    days: int = Field(
        default=90,
        ge=1,
        le=3650,
        title=N_("Days to read back"),
        description=N_("Only attributes from events of the last days count."),
    )
    tags: list[str] = Field(
        default_factory=list,
        max_length=20,
        title=N_("Only with these tags"),
        description=N_("When set, only attributes with one of these tags, for example tlp:clear."),
    )
    not_tags: list[str] = Field(
        default_factory=list,
        max_length=20,
        title=N_("Never with these tags"),
        description=N_("Attributes with one of these tags are left out."),
    )
    c2_tags: list[str] = Field(
        default_factory=lambda: list(DEFAULT_C2_TAGS),
        max_length=20,
        title=N_("C2 tags"),
        description=N_("Attributes with one of these tags name command-and-control servers."),
    )
    interval_min: int = Field(
        default=60,
        ge=15,
        le=1440,
        title=N_("Check every"),
        description=N_("How often seetact reads the instance again."),
    )
    max_indicators: int = Field(
        default=200_000,
        ge=1,
        le=1_000_000,
        title=N_("Most indicators"),
        description=N_("An answer with more addresses than this is refused."),
    )

    @field_validator("url")
    @classmethod
    def _no_slash(cls, value: str) -> str:
        return value.rstrip("/")

    @field_validator("tags", "not_tags", "c2_tags")
    @classmethod
    def _tags(cls, value: list[str]) -> list[str]:
        for tag in value:
            if not tag.strip() or len(tag) > 255 or any(c in tag for c in "\r\n"):
                raise ValueError("a tag is one line of at most 255 characters")
        return [t.strip() for t in value]

    @model_validator(mode="after")
    def _client_pair(self) -> Self:
        if (self.client_certificate is None) != (self.client_key_pem is None):
            raise ValueError("client_certificate and client_key_pem go together")
        if self.client_key_password is not None and self.client_key_pem is None:
            raise ValueError("client_key_password needs client_key_pem")
        return self


# --- the search -------------------------------------------------------------------------


async def _page(http: httpx.AsyncClient, url: str, body: dict[str, Any], key: str) -> list[Any]:
    headers = {
        "Authorization": key,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    try:
        async with http.stream("POST", url, json=body, headers=headers) as response:
            status = response.status_code
            if status in (401, 403):
                raise FeedError(
                    f"MISP refused the key: HTTP {status}", code="misp_refused", status=status
                )
            if status != 200:  # a redirect is never followed: the request carries the key
                raise answered(
                    status, response.headers, f"MISP answered HTTP {status}", "misp_unreachable"
                )
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > MAX_PAGE_BYTES:
                    raise FeedError("an answer is larger than the limit", code="misp_too_large")
                chunks.append(chunk)
    except (httpx.HTTPError, ssl.SSLError) as exc:  # TLS alerts after the handshake
        if (refused := untrusted(exc) or await why_closed(http, url, exc)) is not None:
            raise refused from exc
        raise FeedError(
            f"MISP could not be reached: {type(exc).__name__}", code="misp_unreachable"
        ) from exc
    try:
        data = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FeedError("MISP's answer is not JSON", code="misp_invalid") from exc
    found = data.get("response") if isinstance(data, Mapping) else None
    items = found.get("Attribute") if isinstance(found, Mapping) else None
    if not isinstance(items, list):
        raise FeedError("MISP's answer holds no attribute list", code="misp_invalid")
    return items


async def search(
    http: httpx.AsyncClient,
    options: MispOptions,
    key: str,
    *,
    page_size: int = PAGE_SIZE,
    max_pages: int = MAX_PAGES,
) -> list[Any]:
    """Every published, detection-marked address attribute, page by page."""
    body: dict[str, Any] = {
        "returnFormat": "json",
        "type": TYPES,
        "to_ids": 1,
        "published": 1,
        "deleted": 0,
        "last": f"{options.days}d",
        "includeEventTags": 1,
        "limit": page_size,
    }
    tags = [*options.tags, *(f"!{t}" for t in options.not_tags)]
    if tags:
        body["tags"] = tags
    items: list[Any] = []
    for page in range(1, max_pages + 1):
        found = await _page(
            http, f"{options.url}/attributes/restSearch", {**body, "page": page}, key
        )
        items.extend(found)
        if len(found) < page_size:
            return items
    raise FeedError("MISP has more pages than seetact reads", code="misp_too_large")


@dataclass(frozen=True)
class Found:
    networks: frozenset[IPNetwork]
    c2: frozenset[IPNetwork]
    skipped: Counter[str]  # by reason, one of ioc.SKIP_REASONS
    contexts: dict[str, Context] = field(default_factory=dict)


_GALAXY = re.compile(r'^misp-galaxy:[^=]{1,64}="(?P<name>[^"]{1,128})"$')
_CREDIBILITY = re.compile(r'^admiralty-scale:information-credibility="(?P<n>[1-6])"$')
# admiralty information credibility: 1 confirmed ... 5 improbable, 6 cannot be judged
_CONFIDENCE = {"1": 95, "2": 80, "3": 60, "4": 40, "5": 20}


def _context(item: Mapping[str, Any]) -> Context:
    """What an attribute and its event say: galaxy names (actors, tools), the other
    tags as labels, the credibility as a confidence, the event's title and date."""
    tags = item.get("Tag")
    raw = (
        [str(t.get("name", ""))[:255] for t in tags if isinstance(t, Mapping)]
        if isinstance(tags, list)
        else []
    )
    names, labels, confidence = [], [], None
    for tag in raw:
        galaxy = _GALAXY.match(tag)
        credibility = _CREDIBILITY.match(tag)
        if galaxy:
            names.append(galaxy["name"])
        elif credibility:
            confidence = _CONFIDENCE.get(credibility["n"])
        elif not tag.lower().startswith(("tlp:", "admiralty-scale:")):
            labels.append(tag)
    found = item.get("Event")
    event: Mapping[str, Any] = found if isinstance(found, Mapping) else {}
    return Context.of(
        confidence=confidence,
        labels=labels,
        names=names,
        title=event.get("info"),
        first_seen=item.get("first_seen") or event.get("date"),
    )


# MISP attribute types the search should not return, by the reason they are skipped
_DOMAIN_TYPES = {"domain", "hostname", "domain|ip"}
_URL_TYPES = {"url", "uri", "link"}
_HASH_PREFIXES = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "ssdeep", "imphash")


def _other(kind: str) -> str:
    """Why an attribute of another type than an address is skipped."""
    if kind in _DOMAIN_TYPES:
        return "domain"
    if kind in _URL_TYPES:
        return "url"
    if kind.removeprefix("filename|").startswith(_HASH_PREFIXES):
        return "hash"
    return "other_type"


def _tag_names(item: Mapping[str, Any]) -> set[str]:
    tags = item.get("Tag")
    return (
        {str(t.get("name", ""))[:255].lower() for t in tags if isinstance(t, Mapping)}
        if isinstance(tags, list)
        else set()
    )


def attributes(items: Iterable[Any], c2_tags: Iterable[str]) -> Found:
    """The networks the attributes name, and which of them are C2 servers."""
    c2_names = {t.lower() for t in c2_tags}
    networks: set[IPNetwork] = set()
    c2: set[IPNetwork] = set()
    contexts: dict[str, Context] = {}
    skipped: Counter[str] = Counter()
    for item in items:
        if not isinstance(item, Mapping) or not isinstance(item.get("value"), str):
            skipped["unreadable"] += 1
            continue
        if item.get("type") not in TYPES:
            skipped[_other(str(item.get("type"))[:64].lower())] += 1
            continue
        if not item.get("to_ids"):
            skipped["not_for_detection"] += 1
            continue
        net = check(item["value"][:100].split("|", 1)[0])
        if isinstance(net, str):
            skipped[net] += 1
            continue
        networks.add(net)
        if _tag_names(item) & c2_names:
            c2.add(net)
        context = _context(item)
        if context.dump():
            key = str(net)
            contexts[key] = context if key not in contexts else contexts[key].merge(context)
    return Found(frozenset(networks), frozenset(c2), skipped, contexts)


# --- the feed ---------------------------------------------------------------------------


class MispFeed(CoreFeed):
    name: ClassVar[str] = "misp-feed"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    source_class: ClassVar[str] = "ioc-feed"
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"ioc_match", "ioc_on", "c2_connection"}
    )
    title: ClassVar[str] = "Threat intelligence from MISP"
    short_title: ClassVar[str] = "MISP"
    tagline: ClassVar[str] = "Addresses your MISP or your sector's shares"
    summary: ClassVar[str] = (
        "Published address attributes marked for detection, from a MISP instance you have "
        "an account on, matched against what your other tools report. For example your "
        "sector's ISAC, your MSP's MISP or your own."
    )
    options_model = MispOptions

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return (3 * int(options.get("interval_min", 60)) + 5) * 60

    async def restore(self, ctx: PluginContext, core: FeedCore, options: MispOptions) -> None:
        """The last good list, before any read, with the addresses kept as C2."""
        if core.indicators is None:
            return
        async with core.sessionmaker() as s:
            values = await stored(s, core.source_id)
            c2 = await stored_c2(s, core.source_id)
            contexts = await stored_contexts(s, core.source_id)
        core.indicators.replace(
            core.site_id,
            ctx.source_name,
            FeedList.mixed(options.kind, _nets(values - c2), _nets(c2), contexts),
        )

    async def run_feed(self, ctx: PluginContext, core: FeedCore) -> None:
        options = MispOptions.model_validate(dict(ctx.options))
        await self.restore(ctx, core, options)
        verify = await core.tls(
            ctx,
            options.ca_certificate is not None,
            options.client_certificate is not None,
            options.client_key_password is not None,
        )
        async with httpx.AsyncClient(
            timeout=TIMEOUT_S,
            follow_redirects=False,
            headers={"User-Agent": "teufelsberg-misp-feed"},
            verify=verify,
        ) as http:
            core.servers.attach(http)
            if await core.wait_first(ctx, options.interval_min * 60):
                return
            while True:
                await self.poll(ctx, core, http, options)
                if await core.wait_next(ctx, options.interval_min * 60):
                    return

    def _key(self, ctx: PluginContext) -> str:
        try:
            key = ctx.secret("key_file").strip()
        except (OSError, KeyError) as exc:
            raise FeedError("the key cannot be read", code="key_unreadable") from exc
        if not key or len(key) > 512 or any(c in key for c in "\r\n"):
            raise FeedError("the key file holds no usable key", code="key_invalid")
        return key

    async def poll(
        self, ctx: PluginContext, core: FeedCore, http: httpx.AsyncClient, options: MispOptions
    ) -> None:
        now = datetime.now(UTC)
        try:
            items = await search(http, options, self._key(ctx))
        except FeedError as exc:
            await core.report(ctx, exc)
            return
        found = attributes(items, options.c2_tags)
        if len(found.networks) > options.max_indicators:
            await ctx.report_error(
                "MISP returned more indicators than max_indicators", code="too_many_indicators"
            )
            return
        c2 = found.networks if options.kind == "c2" else found.c2
        await publish(
            ctx,
            core,
            found.networks,
            c2,
            options.kind,
            now,
            contexts=found.contexts,
            skipped=found.skipped,
        )
