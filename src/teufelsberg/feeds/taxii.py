# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""TAXII 2.1 indicator source (ADR 0052).

The user names a TAXII 2.1 API root and a collection, with HTTP basic or a key header.
The feed reads the collection's STIX ``indicator`` objects page by page; after the first
read only objects added since the last one (``added_after``), and a whole read again
once a day, so the list never drifts from the server's.

- Patterns are parsed with ``stix2-patterns`` (OASIS). An indicator counts when every
  comparison of its pattern is on ``ipv4-addr:value`` or ``ipv6-addr:value`` with ``=``,
  ``IN`` or ``ISSUBSET``; anything else (domains, hashes, mixed patterns) is counted and
  skipped. Revoked indicators and those past ``valid_until`` are dropped.
- An indicator in the ``command-and-control`` kill-chain phase names C2 servers; the
  rest has the feed's own kind.
- The list is published like ``ioc-feed``'s (feeds/ioc.py): the last good one is kept
  on any failure, private ranges and networks too wide are skipped, the 7-day look-back
  runs for added addresses.
- Everything the server returns is untrusted: pages and bodies are capped, redirects are
  not followed (the request carries credentials), only error codes reach evidence.
"""

from __future__ import annotations

import base64
import json
import re
import ssl
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, Literal, Self

import httpx2 as httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from stix2patterns.pattern import Pattern  # type: ignore[import-untyped]

from teufelsberg.feeds import CoreFeed, FeedCore
from teufelsberg.feeds.http import FeedError, answered, untrusted, why_closed
from teufelsberg.feeds.ioc import _nets, check, publish, stored, stored_c2, stored_contexts
from teufelsberg.i18n import N_
from teufelsberg.ingest.indicators import Context, FeedList, IPNetwork, Kind
from teufelsberg.plugins.api import MAIN, FileRef, PluginContext

MEDIA = "application/taxii+json;version=2.1"
MAX_PAGE_BYTES = 20 * 1024 * 1024
MAX_PAGES = 500
PAGE_LIMIT = 1000
MAX_PATTERN = 10_000
TIMEOUT_S = 120.0
_ADDRESS_TYPES = ("ipv4-addr", "ipv6-addr")
_OPS = ("=", "IN", "ISSUBSET")
_QUOTED = re.compile(r"'((?:[^'\\]|\\.)*)'")
_C2_PHASES = {"command-and-control", "command_and_control", "command and control"}
# what an indicator may indicate: their names are the context of its addresses
NAMED = ("malware", "intrusion-set", "campaign", "threat-actor", "tool")
MATCH_TYPES = ",".join(("indicator", "relationship", *NAMED))
MAX_RELATED = 200_000


class TaxiiOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    api_root: str = Field(
        pattern=r"^https://",
        max_length=2048,
        title=N_("API root"),
        description=N_("The HTTPS address of the TAXII 2.1 API root, as the provider gives it."),
        json_schema_extra=MAIN,
    )
    collection: str = Field(
        pattern=r"^[A-Za-z0-9._-]{1,128}$",
        title=N_("Collection id"),
        description=N_("The id of the collection that holds the indicators."),
        json_schema_extra=MAIN,
    )
    kind: Kind = Field(
        default="malicious",
        title=N_("What the collection names"),
        description=N_(
            "c2: command-and-control servers. malicious: listed addresses; an indicator "
            "in the command-and-control phase still counts as C2."
        ),
        json_schema_extra=MAIN,
    )
    username: str | None = Field(
        default=None,
        max_length=256,
        title=N_("User name"),
        description=N_("For HTTP basic sign-in, with the password."),
    )
    password_file: FileRef | None = Field(
        default=None,
        title=N_("Password"),
        description=N_("The password for HTTP basic sign-in."),
    )
    key_file: FileRef | None = Field(
        default=None,
        title=N_("API key"),
        description=N_("The key the provider gave you, if it uses one instead of a password."),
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
    key_header: str | None = Field(
        default=None,
        pattern=r"^[A-Za-z0-9-]{1,64}$",
        title=N_("Key header"),
        description=N_("The HTTP header that carries the key, for example Authorization."),
    )
    interval_min: int = Field(
        default=60,
        ge=15,
        le=1440,
        title=N_("Check every"),
        description=N_("How often seetact asks for new indicators."),
    )
    full_every_h: int = Field(
        default=24,
        ge=1,
        le=168,
        title=N_("Read everything every"),
        description=N_("How often the whole collection is read again, in hours."),
    )
    max_indicators: int = Field(
        default=200_000,
        ge=1,
        le=1_000_000,
        title=N_("Most indicators"),
        description=N_("A collection with more addresses than this is refused."),
    )

    @field_validator("api_root")
    @classmethod
    def _slash(cls, value: str) -> str:
        return value if value.endswith("/") else value + "/"

    @model_validator(mode="after")
    def _credentials(self) -> TaxiiOptions:
        if self.key_file is not None and self.key_header is None:
            raise ValueError("a key needs its key header")
        if self.password_file is not None and not self.username:
            raise ValueError("a password needs its user name")
        return self

    @model_validator(mode="after")
    def _client_pair(self) -> Self:
        if (self.client_certificate is None) != (self.client_key_pem is None):
            raise ValueError("client_certificate and client_key_pem go together")
        if self.client_key_password is not None and self.client_key_pem is None:
            raise ValueError("client_key_password needs client_key_pem")
        return self


# --- reading the collection -----------------------------------------------------------


@dataclass(frozen=True)
class Read:
    objects: list[Mapping[str, Any]]
    added_last: str | None  # X-TAXII-Date-Added-Last of the last page


async def _page(
    http: httpx.AsyncClient, url: str, params: dict[str, str], headers: dict[str, str]
) -> tuple[Mapping[str, Any], str | None]:
    try:
        async with http.stream("GET", url, params=params, headers=headers) as response:
            status = response.status_code
            if status in (401, 403):
                raise FeedError(
                    f"the server refused the request: HTTP {status}",
                    code="taxii_refused",
                    status=status,
                )
            if status == 404:
                raise FeedError(
                    "the server has no such collection", code="taxii_no_collection", status=404
                )
            if status != 200:  # a redirect is never followed: the request carries credentials
                raise answered(
                    status,
                    response.headers,
                    f"the server answered HTTP {status}",
                    "taxii_unreachable",
                )
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > MAX_PAGE_BYTES:
                    raise FeedError("a page is larger than the limit", code="taxii_too_large")
                chunks.append(chunk)
            added_last = response.headers.get("X-TAXII-Date-Added-Last")
    except (httpx.HTTPError, ssl.SSLError) as exc:  # TLS alerts after the handshake
        if (refused := untrusted(exc) or await why_closed(http, url, exc)) is not None:
            raise refused from exc
        raise FeedError(
            f"the server could not be reached: {type(exc).__name__}", code="taxii_unreachable"
        ) from exc
    try:
        data = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FeedError("the answer is not JSON", code="taxii_invalid") from exc
    if not isinstance(data, Mapping):
        raise FeedError("the answer is not a TAXII envelope", code="taxii_invalid")
    return data, (added_last[:40] if isinstance(added_last, str) else None)


async def read_collection(
    http: httpx.AsyncClient,
    options: TaxiiOptions,
    basic: tuple[str, str] | None,
    key: tuple[str, str] | None,
    added_after: str | None = None,
) -> Read:
    """Every indicator of the collection, with the relationships and the malware,
    intrusion sets, campaigns, actors and tools they may indicate (added after
    ``added_after``)."""
    url = f"{options.api_root}collections/{options.collection}/objects/"
    headers = {"Accept": MEDIA}
    if basic is not None:
        token = base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
        headers["Authorization"] = f"Basic {token}"
    if key is not None:
        headers[key[0]] = key[1]
    params = {"match[type]": MATCH_TYPES, "limit": str(PAGE_LIMIT)}
    if added_after:
        params["added_after"] = added_after
    objects: list[Mapping[str, Any]] = []
    added_last = None
    for _ in range(MAX_PAGES):
        data, last = await _page(http, url, params, headers)
        objects.extend(o for o in data.get("objects") or [] if isinstance(o, Mapping))
        added_last = last or added_last
        nxt = data.get("next")
        if not data.get("more") or not isinstance(nxt, str) or not nxt:
            return Read(objects, added_last)
        params = {**params, "next": nxt[:512]}
    raise FeedError("the collection has more pages than seetact reads", code="taxii_too_large")


# --- reading one indicator ------------------------------------------------------------


@dataclass(frozen=True)
class Indicator:
    modified: str
    networks: frozenset[IPNetwork]
    c2: bool
    valid_until: datetime | None
    skipped: tuple[str, ...] = ()  # why values were left out, one of ioc.SKIP_REASONS
    context: Context = field(default_factory=Context)


# STIX object types that are no address, by the reason an indicator on them is skipped
_OTHER_TYPES = {"domain-name": "domain", "url": "url", "file": "hash"}


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value[:40].replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC)


def _addresses(pattern: str) -> tuple[frozenset[IPNetwork], tuple[str, ...]]:
    """The networks a pattern names, when it names nothing but addresses, and why the
    values it leaves out were skipped."""
    if len(pattern) > MAX_PATTERN:
        return frozenset(), ("unreadable",)
    try:
        comparisons = Pattern(pattern).inspect().comparisons
    except Exception:  # attacker-controlled text: any parser failure skips it
        return frozenset(), ("unreadable",)
    found: set[IPNetwork] = set()
    skipped: list[str] = []
    for object_type, items in comparisons.items():
        if object_type not in _ADDRESS_TYPES:
            # a mixed pattern: the addresses alone would say more
            return frozenset(), (_OTHER_TYPES.get(str(object_type), "other_type"),)
        for path, op, value in items:
            if path != ["value"] or op not in _OPS:
                return frozenset(), ("unreadable",)
            for text in _QUOTED.findall(str(value)):
                net = check(text)
                if isinstance(net, str):
                    skipped.append(net)
                else:
                    found.add(net)
    if not found and not skipped:
        skipped.append("unreadable")
    return frozenset(found), tuple(skipped)


def indicator(obj: Mapping[str, Any], now: datetime) -> Indicator | None:
    """The addresses an indicator names now; None when the object is no indicator."""
    if obj.get("type") != "indicator" or not isinstance(obj.get("id"), str):
        return None
    modified = str(obj.get("modified") or obj.get("created") or "")[:40]
    valid_until = _when(obj.get("valid_until"))
    pattern = obj.get("pattern")
    usable = (
        not obj.get("revoked")
        and (valid_until is None or valid_until > now)
        and obj.get("pattern_type", "stix") == "stix"
        and isinstance(pattern, str)
    )
    phases = obj.get("kill_chain_phases")
    c2 = isinstance(phases, list) and any(
        isinstance(p, Mapping) and str(p.get("phase_name", "")).lower() in _C2_PHASES
        for p in phases
    )
    if usable and isinstance(pattern, str):
        networks, skipped = _addresses(pattern)
    elif obj.get("revoked") or (valid_until is not None and valid_until <= now):
        networks, skipped = frozenset(), ("revoked_or_expired",)
    elif obj.get("pattern_type", "stix") != "stix":
        networks, skipped = frozenset(), ("other_type",)
    else:
        networks, skipped = frozenset(), ("unreadable",)
    labels: list[Any] = []
    for key in ("labels", "indicator_types"):
        value = obj.get(key)
        if isinstance(value, list):
            labels.extend(value)
    context = Context.of(
        confidence=obj.get("confidence"),
        labels=labels,
        title=obj.get("name"),
        first_seen=obj.get("valid_from"),
    )
    return Indicator(modified, networks, c2, valid_until, skipped, context)


def contexts_of(
    indicators: Mapping[str, Indicator], related: Iterable[Mapping[str, Any]]
) -> dict[str, Context]:
    """By canonical network: what the indicators that list it say, with the names of the
    malware, actors and campaigns they indicate (``indicates`` relationships)."""
    names: dict[str, str] = {}
    indicates: dict[str, list[str]] = {}
    for obj in related:
        kind = obj.get("type")
        if kind in NAMED and isinstance(obj.get("id"), str) and isinstance(obj.get("name"), str):
            names[obj["id"]] = obj["name"]
        elif (
            kind == "relationship"
            and obj.get("relationship_type") == "indicates"
            and isinstance(obj.get("source_ref"), str)
            and isinstance(obj.get("target_ref"), str)
        ):
            indicates.setdefault(obj["source_ref"], []).append(obj["target_ref"])
    out: dict[str, Context] = {}
    for ident, found in indicators.items():
        if not found.networks:
            continue
        context = Context.of(
            confidence=found.context.confidence,
            labels=found.context.labels,
            names=[names[t] for t in indicates.get(ident, []) if t in names],
            title=found.context.title,
            first_seen=found.context.first_seen,
        )
        if not context.dump():
            continue
        for net in found.networks:
            key = str(net)
            out[key] = context if key not in out else out[key].merge(context)
    return out


# --- the feed ---------------------------------------------------------------------------


class TaxiiFeed(CoreFeed):
    name: ClassVar[str] = "taxii-feed"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    source_class: ClassVar[str] = "ioc-feed"
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"ioc_match", "ioc_on", "c2_connection"}
    )
    title: ClassVar[str] = "Threat intelligence over TAXII 2.1"
    short_title: ClassVar[str] = "TAXII"
    tagline: ClassVar[str] = "Indicators a CERT, an ISAC or your MSP shares"
    summary: ClassVar[str] = (
        "Addresses from the STIX indicators of a TAXII 2.1 collection you have access to, "
        "with your own credentials, matched against what your other tools report. For "
        "example a national CERT, a sector ISAC or an OpenCTI instance."
    )
    options_model = TaxiiOptions

    def __init__(self) -> None:
        self._objects: dict[str, Indicator] = {}
        self._related: dict[str, Mapping[str, Any]] = {}  # relationships and named objects
        self._added_after: str | None = None
        self._last_full: datetime | None = None

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return (3 * int(options.get("interval_min", 60)) + 5) * 60

    async def restore(self, ctx: PluginContext, core: FeedCore, options: TaxiiOptions) -> None:
        """The last good list, before any read, with the addresses kept as C2."""
        if core.indicators is None:
            return
        async with core.sessionmaker() as s:
            values = await stored(s, core.source_id)
            c2 = await stored_c2(s, core.source_id)
            contexts = await stored_contexts(s, core.source_id)
        nets = _nets(values - c2)
        core.indicators.replace(
            core.site_id,
            ctx.source_name,
            FeedList.mixed(options.kind, nets, _nets(c2), contexts),
        )

    async def run_feed(self, ctx: PluginContext, core: FeedCore) -> None:
        options = TaxiiOptions.model_validate(dict(ctx.options))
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
            headers={"User-Agent": "teufelsberg-taxii-feed"},
            verify=verify,
        ) as http:
            core.servers.attach(http)
            if await core.wait_first(ctx, options.interval_min * 60):
                return
            while True:
                await self.poll(ctx, core, http, options, datetime.now(UTC))
                if await core.wait_next(ctx, options.interval_min * 60):
                    return

    def _credentials(
        self, ctx: PluginContext, options: TaxiiOptions
    ) -> tuple[tuple[str, str] | None, tuple[str, str] | None]:
        def secret(option: str) -> str:
            try:
                value = ctx.secret(option).strip()
            except (OSError, KeyError) as exc:
                raise FeedError("a credential cannot be read", code="key_unreadable") from exc
            if not value or len(value) > 1024 or any(c in value for c in "\r\n"):
                raise FeedError("a credential file holds no usable value", code="key_invalid")
            return value

        basic = (
            (str(options.username), secret("password_file"))
            if options.password_file is not None
            else None
        )
        key = (
            (str(options.key_header), secret("key_file"))
            if options.key_file is not None and options.key_header
            else None
        )
        return basic, key

    async def poll(
        self,
        ctx: PluginContext,
        core: FeedCore,
        http: httpx.AsyncClient,
        options: TaxiiOptions,
        now: datetime,
    ) -> None:
        full = self._last_full is None or now - self._last_full >= timedelta(
            hours=options.full_every_h
        )
        try:
            basic, key = self._credentials(ctx, options)
            read = await read_collection(
                http, options, basic, key, None if full else self._added_after
            )
        except FeedError as exc:
            await core.report(ctx, exc)
            return
        objects = {} if full else dict(self._objects)
        related = {} if full else dict(self._related)
        for obj in read.objects:
            found = indicator(obj, now)
            if found is None:
                if (
                    obj.get("type") in ("relationship", *NAMED)
                    and isinstance(obj.get("id"), str)
                    and (len(related) < MAX_RELATED or obj["id"] in related)
                ):
                    related[str(obj["id"])[:200]] = {
                        k: (str(v)[:300] if isinstance(v, str) else None)
                        for k, v in obj.items()
                        if k
                        in (
                            "type",
                            "id",
                            "name",
                            "relationship_type",
                            "source_ref",
                            "target_ref",
                        )
                    }
                continue
            ident = str(obj["id"])[:200]
            known = objects.get(ident)
            if known is not None and known.modified > found.modified:
                continue  # an older version of an object already read
            objects[ident] = found
        live = [i for i in objects.values() if i.valid_until is None or i.valid_until > now]
        skipped: Counter[str] = Counter(r for i in live for r in i.skipped)
        skipped["revoked_or_expired"] += len(objects) - len(live)
        c2 = frozenset(n for i in live if i.c2 or options.kind == "c2" for n in i.networks)
        networks = frozenset(n for i in live for n in i.networks)
        if len(networks) > options.max_indicators:
            await ctx.report_error(
                "the collection has more indicators than max_indicators",
                code="too_many_indicators",
            )
            return
        # an incremental read that empties the list did so by revoking: trusted; a whole
        # read that comes back empty after a list is not
        live_ids = {
            ident: i for ident, i in objects.items() if i.valid_until is None or i.valid_until > now
        }
        contexts = contexts_of(live_ids, related.values())
        if not await publish(
            ctx,
            core,
            networks,
            c2,
            options.kind,
            now,
            allow_empty=not full,
            contexts=contexts,
            skipped=skipped,
        ):
            return
        self._objects = objects
        self._related = related
        self._added_after = read.added_last or self._added_after
        if full:
            self._last_full = now
