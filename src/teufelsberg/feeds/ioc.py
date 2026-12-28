# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Indicator feeds with the user's own key (ADR 0040).

The user names a URL that publishes addresses or networks: a plain list (one per
line, ``#`` comments) or CSV with a named or numbered column, optionally gzip or a
single-file zip. A key, when the provider needs one, comes from a file (YAML only,
ADR 0020) and is sent in a header the user names, or in place of ``{key}`` in the URL.
Teufelsberg ships no provider preset and no key (ADR 0023): the licence stays between
the user and the provider.

- Each fetch replaces the feed's list. A fetch that fails, or a list that cannot be
  trusted (over the cap, unreadable, a web page, mostly unreadable lines, empty when the
  last one was not), keeps the last good list and degrades the feed's freshness:
  *silence is not safety*. A first read with no address at all is an error too, not a
  healthy list that matches nothing.
- The ingest pipeline matches every new event's actor and peer against the lists.
- Indicators added by a fetch are looked for in the last 7 days of events (ADR 0054): an
  event whose external address is now listed is marked as an arrival match would have
  marked it, and no event is created; an internal host that reached a listed address
  raises one ``ioc.seen_before_listing`` event per address.
- Only addresses and networks: domains and URLs are counted and skipped. Private,
  loopback, link-local and multicast ranges, and networks wider than /8 (IPv4) or /32
  (IPv6), are skipped too: they would match the site itself.
- Each read saves what it kept and skipped, by reason, in the source's state (ADR 0052):
  counts only, never an indicator. The source page and the API show them.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import ipaddress
import re
import zipfile
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, ClassVar, Literal, Self

import httpx2 as httpx
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator
from sqlalchemy import delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import Event, IocIndicator, Source
from teufelsberg.feeds import CoreFeed, FeedCore
from teufelsberg.feeds.http import ClientIdentity, FeedError, Fetched, fetch, tls_context
from teufelsberg.i18n import N_
from teufelsberg.ingest.indicators import Context, FeedList, IPNetwork, Kind
from teufelsberg.logging import get_logger
from teufelsberg.plugins.api import MAIN, EventIn, FileRef, PluginContext, choices_in_words

log = get_logger(__name__)

MAX_DOWNLOAD = 50 * 1024 * 1024
MAX_UNCOMPRESSED = 100 * 1024 * 1024
TIMEOUT_S = 120.0
LOOK_BACK = timedelta(days=7)
MAX_SIGHTING_EVENTS = 50
MAX_MARKED = 5000  # earlier events one read marks as listed (ADR 0054)
# Events that restate stored ones: never a new observation on the display (ADR 0054).
DERIVED_TYPES = ("ioc.seen_before_listing", "ioc.seen_before_listing_more")
MAX_SCANNED_ADDRESSES = 200_000
CHUNK = 500
# Ranges an indicator list must not contain: they would match the site itself.
_NEVER = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/3",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)
MIN_PREFIX = {4: 8, 6: 32}


class IocOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(
        pattern=r"^https://",
        max_length=2048,
        title=N_("List address"),
        description=N_(
            "The HTTPS address of the download (plain text or CSV), as the provider's site "
            "gives it. If the key goes in the address, write {key} where it belongs. Try "
            "the address before you create the source."
        ),
    )
    format: Literal["list", "csv"] = Field(
        default="list",
        title=N_("List format"),
        description=N_(
            "list: one address or network per line. csv: a table, with the column under "
            "Advanced options. Trying the address recognises it for you."
        ),
        json_schema_extra=MAIN,
    )
    # CSV only: a 1-based column number, or a header name (a header line may start with #).
    # Text in the form; a number in an older configuration is read the same way.
    column: Annotated[str, BeforeValidator(lambda v: str(v).strip())] = Field(
        default="1",
        max_length=64,
        title=N_("Address column"),
        description=N_(
            "CSV only: the column that holds the addresses, by its header name or its "
            "number from 1. Try the address and seetact finds it."
        ),
    )
    # c2: the list names command-and-control servers, so an internal host reaching one is
    # a C2 connection (level 4). malicious: listed addresses, nothing more is assumed.
    kind: Kind = Field(
        default="malicious",
        title=N_("What is on this list?"),
        description=N_("Not sure? Choose the first one; you can change it later."),
        json_schema_extra={
            **MAIN,
            **choices_in_words(
                {
                    "malicious": (
                        N_(
                            "Addresses known for bad behaviour (scanners, spam, attackers, "
                            "mixed lists)"
                        ),
                        N_(
                            "Matches are marked on events; the level changes only through "
                            "other rules."
                        ),
                    ),
                    "c2": (
                        N_("Only command-and-control servers"),
                        N_(
                            "A device of yours that contacts one is treated as infected: "
                            "the level goes to 4."
                        ),
                    ),
                }
            ),
        },
    )
    key_file: FileRef | None = Field(
        default=None,
        title=N_("API key"),
        description=N_("The key the list's provider gave you, if it needs one."),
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
        description=N_(
            "The HTTP header that carries the key, for example X-API-Key. Empty when the key "
            "goes in the address."
        ),
        json_schema_extra=MAIN,
    )
    interval_min: int = Field(
        default=60,
        ge=15,
        le=1440,
        title=N_("Check every"),
        description=N_("How often seetact fetches it again."),
    )
    max_indicators: int = Field(
        default=200_000,
        ge=1,
        le=1_000_000,
        title=N_("Most indicators"),
        description=N_("A list longer than this is refused and the source reports the error."),
    )

    @model_validator(mode="after")
    def _key_has_a_place(self) -> IocOptions:
        if self.key_file is not None and self.key_header is None and "{key}" not in self.url:
            raise ValueError("with key_file, set key_header or put {key} in the url")
        if (self.key_header is not None or "{key}" in self.url) and self.key_file is None:
            raise ValueError("key_header and {key} need key_file")
        if self.column.isdigit() and int(self.column) < 1:
            raise ValueError("column counts from 1")
        if not self.column:
            raise ValueError("column: give a header name or a number from 1")
        return self

    @model_validator(mode="after")
    def _client_pair(self) -> Self:
        if (self.client_certificate is None) != (self.client_key_pem is None):
            raise ValueError("client_certificate and client_key_pem go together")
        if self.client_key_password is not None and self.client_key_pem is None:
            raise ValueError("client_key_password needs client_key_pem")
        return self


@dataclass(frozen=True)
class Parsed:
    networks: frozenset[IPNetwork]
    skipped: Counter[str]  # by reason, one of SKIP_REASONS


# Why an indicator was not kept (ADR 0052, point 4), in the order the page lists them.
SKIP_REASONS = (
    "domain",
    "url",
    "hash",
    "other_type",
    "private",
    "too_wide",
    "unreadable",
    "not_for_detection",
    "revoked_or_expired",
)
STATE_KEY = "indicators"
_HASH = re.compile(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}")
_DOMAIN = re.compile(r"(?:[A-Za-z0-9_-]{1,63}\.)+[A-Za-z][A-Za-z0-9-]{0,62}\.?")


def _decompress(raw: bytes) -> bytes:
    try:
        if raw[:2] == b"\x1f\x8b":
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
                data = f.read(MAX_UNCOMPRESSED + 1)
        elif raw[:4] == b"PK\x03\x04":
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                names = [n for n in z.namelist() if not n.endswith("/")]
                if len(names) != 1:
                    raise FeedError("the archive must hold one file", code="invalid_file")
                with z.open(names[0]) as f:
                    data = f.read(MAX_UNCOMPRESSED + 1)
        else:
            data = raw
    except (OSError, EOFError, zipfile.BadZipFile) as exc:
        raise FeedError("the archive cannot be read", code="invalid_file") from exc
    if len(data) > MAX_UNCOMPRESSED:
        raise FeedError("the list is larger than the limit", code="too_large")
    return data


def _values(text: str, options: IocOptions) -> Iterator[str]:
    lines = text.splitlines()
    if options.format == "list":
        for line in lines:
            value = line.split("#", 1)[0].strip()
            if value:
                yield value.split()[0]
        return
    index = int(options.column) - 1 if options.column.isdigit() else None
    for row in csv.reader(lines):
        if not row:
            continue
        first = row[0].lstrip()
        if first.startswith("#"):
            if index is None:  # a commented header names the columns
                names = [c.strip().lstrip("#").strip().strip('"').lower() for c in row]
                if str(options.column).lower() in names:
                    index = names.index(str(options.column).lower())
            continue
        if index is None:
            names = [c.strip().lower() for c in row]
            if str(options.column).lower() not in names:
                raise FeedError("the CSV has no such column", code="invalid_file")
            index = names.index(str(options.column).lower())
            continue
        if index < len(row):
            yield row[index].strip()


def _not_an_address(text: str) -> str:
    """What a value that is no address looks like: the reason it is skipped."""
    if "://" in text:
        return "url"
    if _HASH.fullmatch(text):
        return "hash"
    if _DOMAIN.fullmatch(text):
        return "domain"
    return "unreadable"


def check(value: str) -> IPNetwork | str:
    """The network a value names, or the reason it is skipped (one of SKIP_REASONS)."""
    text = value.strip().strip('"')[:512]
    original = text
    if text.startswith("["):  # [v6]:port
        text = text[1:].split("]", 1)[0]
    elif text.count(":") == 1 and "." in text:  # v4:port
        text = text.split(":", 1)[0]
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return _not_an_address(original)
    if net.prefixlen < MIN_PREFIX[net.version]:
        return "too_wide"
    if any(net.version == n.version and net.overlaps(n) for n in _NEVER):
        return "private"
    return net


def _network(value: str) -> IPNetwork | None:
    found = check(value)
    return None if isinstance(found, str) else found


def parse_list(raw: bytes, options: IocOptions) -> Parsed:
    text = _decompress(raw).decode("utf-8", errors="replace")
    networks: set[IPNetwork] = set()
    skipped: Counter[str] = Counter()
    for value in _values(text, options):
        net = check(value)
        if isinstance(net, str):
            skipped[net] += 1
            continue
        networks.add(net)
        if len(networks) > options.max_indicators:
            raise FeedError(
                "the list has more indicators than max_indicators", code="too_many_indicators"
            )
    return Parsed(frozenset(networks), skipped)


def follows_redirects(options: IocOptions, key: str | None) -> bool:
    """A key sent in a header would go to wherever the provider redirects: such a request
    never follows a redirect. A key in the address stays with the first host."""
    return not (key and options.key_header)


# --- what was read is no list ---------------------------------------------

# More unreadable entries than this share: the answer is not the list (an error page, a
# sign-in page sent as text, another format). A list of domains is not unreadable.
UNREADABLE_SHARE = 0.9
_HTML = re.compile(rb"^\s*(<!doctype html|<html|<head|<body)", re.IGNORECASE)


def not_a_page(done: Fetched) -> None:
    """Refuse a web page: the address moved or asks for a sign-in, and its lines would
    read as a list with nothing in it. Names the host a redirect led to."""
    page = done.content_type.startswith(("text/html", "application/xhtml"))
    if not page:
        try:
            page = bool(_HTML.match(_decompress(done.body)[:4096]))
        except FeedError:
            return  # not an archive seetact can open: parse_list says so
    if not page:
        return
    where = f" (redirected to {done.moved_to})" if done.moved_to else ""
    raise FeedError(
        f"the address returns a web page, not a list{where}",
        code="web_page",
        moved_to=done.moved_to,
    )


def read_total(parsed: Parsed) -> int:
    return len(parsed.networks) + sum(parsed.skipped.values())


def mostly_unreadable(addresses: int, skipped: Mapping[str, int]) -> bool:
    total = addresses + sum(skipped.values())
    return total > 0 and skipped.get("unreadable", 0) / total > UNREADABLE_SHARE


def judge(parsed: Parsed, first: bool) -> None:
    """A read that cannot be the list is refused: mostly unreadable at any read (the last
    good list stays), and, at the first read, one with no address at all, which would
    otherwise read as a healthy list that matches nothing."""
    total = read_total(parsed)
    if mostly_unreadable(len(parsed.networks), parsed.skipped):
        raise FeedError(
            f"{parsed.skipped['unreadable']} of {total} entries read are not readable",
            code="mostly_unreadable",
        )
    if first and not parsed.networks:
        raise FeedError(
            f"none of the {total} entries read is an address or a network",
            code="no_addresses",
        )


# --- trying a list before creating the source -----------------------------------------------

DETECT_ROWS = 500
# tests replace it with a mock transport; None is the real network
TRY_TRANSPORT: httpx.AsyncBaseTransport | None = None


def _share(values: list[str]) -> float:
    if not values:
        return 0.0
    return sum(1 for v in values if not isinstance(check(v), str)) / len(values)


def detect(raw: bytes) -> tuple[Literal["list", "csv"], int | str | None]:
    """The format a downloaded list looks like, and for a CSV the column that holds the
    addresses: its header name when there is one, else its number (from 1). A web page
    is refused: the address points at the provider's page, not at the download."""
    data = _decompress(raw)
    if _HTML.match(data):
        raise FeedError("the address returns a web page", code="web_page")
    lines = [ln for ln in data.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    plain = [ln.split("#", 1)[0].strip() for ln in lines if not ln.lstrip().startswith("#")]
    plain = [ln for ln in plain if ln][:DETECT_ROWS]
    if _share([ln.split()[0] for ln in plain]) >= 0.5:
        return "list", None
    header: list[str] | None = None
    rows: list[list[str]] = []
    for row in csv.reader(lines):
        if not row:
            continue
        cells = [c.strip().strip('"') for c in row]
        if cells[0].lstrip().startswith("#"):
            if len(cells) > 1:  # a commented header names the columns
                header = [c.lstrip("#").strip().strip('"').lower() for c in cells]
            continue
        rows.append(cells)
        if len(rows) >= DETECT_ROWS:
            break
    if rows and header is None and all(isinstance(check(c), str) for c in rows[0]):
        header = [c.lower() for c in rows[0]]  # a header line: no address in it
        rows = rows[1:]
    width = max((len(r) for r in rows), default=0)
    best, best_share = None, 0.0
    for index in range(width):
        share = _share([r[index] for r in rows if index < len(r)])
        if share > best_share:
            best, best_share = index, share
    if best is None or best_share < 0.5 or width < 2:
        return "list", None
    if header is not None and best < len(header) and header[best]:
        return "csv", header[best]
    return "csv", best + 1


@dataclass(frozen=True)
class Tried:
    counts: dict[str, Any]  # as the source page shows them: kept, C2, skipped by reason
    suggested: dict[str, Any] | None  # format and column that read more, when they differ


async def try_list(
    options: IocOptions,
    key: str | None,
    *,
    ca: str | None = None,
    client: ClientIdentity | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Tried:
    """Fetch and read the list as the source would, without keeping anything. Raises
    FeedError, whose code and status say what went wrong."""
    url = options.url.replace("{key}", key) if key and "{key}" in options.url else options.url
    headers = {options.key_header: key} if key and options.key_header else {}
    async with httpx.AsyncClient(
        timeout=TIMEOUT_S,
        follow_redirects=follows_redirects(options, key),
        max_redirects=3,
        headers={"User-Agent": "teufelsberg-ioc-feed"},
        transport=transport or TRY_TRANSPORT,
        verify=tls_context(ca, client),
    ) as http:
        done = await fetch(http, url, MAX_DOWNLOAD, headers=headers)
    not_a_page(done)
    raw = done.body
    found_format, found_column = detect(raw)

    def read(opts: IocOptions) -> Parsed | None:
        try:
            return parse_list(raw, opts)
        except FeedError as exc:
            if exc.code != "invalid_file":
                raise
            return None  # e.g. a CSV column that is not there

    mine = read(options)
    suggested: dict[str, Any] | None = None
    current = (options.format, options.column if options.format == "csv" else None)
    if (found_format, None if found_column is None else str(found_column)) != current:
        update: dict[str, Any] = {"format": found_format}
        if found_column is not None:
            update["column"] = str(found_column)
        theirs = read(options.model_copy(update=update))
        if theirs is not None and (mine is None or len(theirs.networks) > len(mine.networks)):
            mine, suggested = theirs, update
    parsed = mine or Parsed(frozenset(), Counter())
    c2 = parsed.networks if options.kind == "c2" else frozenset()
    return Tried(counts(parsed.networks, c2, parsed.skipped), suggested)


def _key(ctx: PluginContext, options: IocOptions) -> str | None:
    """The key from its file, or from the encrypted store when the option is ``@stored``."""
    if options.key_file is None:
        return None
    try:
        key = ctx.secret("key_file").strip()
    except (OSError, KeyError) as exc:
        raise FeedError("the key cannot be read", code="key_unreadable") from exc
    if not key or len(key) > 512 or any(c in key for c in "\r\n"):
        raise FeedError("the key file holds no usable key", code="key_invalid")
    return key


# --- the stored list -------------------------------------------------------------------


async def stored(session: AsyncSession, source_id: str) -> set[str]:
    rows = await session.scalars(
        select(IocIndicator.value).where(IocIndicator.source_id == source_id)
    )
    return set(rows)


async def stored_c2(session: AsyncSession, source_id: str) -> set[str]:
    rows = await session.scalars(
        select(IocIndicator.value).where(
            IocIndicator.source_id == source_id, IocIndicator.c2.is_(True)
        )
    )
    return set(rows)


async def stored_contexts(session: AsyncSession, source_id: str) -> dict[str, Context]:
    rows = await session.execute(
        select(IocIndicator.value, IocIndicator.context).where(
            IocIndicator.source_id == source_id, IocIndicator.context.is_not(None)
        )
    )
    out = {}
    for value, data in rows.all():
        context = Context.load(data)
        if context is not None:
            out[value] = context
    return out


async def replace(
    session: AsyncSession,
    site_id: str,
    source_id: str,
    values: set[str],
    now: datetime,
    c2: set[str] | None = None,
    contexts: Mapping[str, Context] | None = None,
) -> set[str]:
    """Store the new list, with which values are C2 servers and what the source says
    about each; returns the values it adds."""
    current = await stored(session, source_id)
    added, removed = values - current, current - values
    for chunk in _chunks(sorted(removed)):
        await session.execute(
            delete(IocIndicator).where(
                IocIndicator.source_id == source_id, IocIndicator.value.in_(chunk)
            )
        )
    c2 = c2 or set()
    contexts = contexts or {}
    session.add_all(
        IocIndicator(
            site_id=site_id,
            source_id=source_id,
            value=v,
            added_at=now,
            c2=v in c2,
            context=contexts[v].dump() if v in contexts else None,
        )
        for v in added
    )
    await session.flush()
    before = await stored_contexts(session, source_id)
    for v in sorted(values - added):
        if before.get(v) != contexts.get(v):
            context = contexts.get(v)
            await session.execute(
                update(IocIndicator)
                .where(IocIndicator.source_id == source_id, IocIndicator.value == v)
                .values(context=context.dump() if context is not None else None)
            )
    kept = values - added
    was = await stored_c2(session, source_id)
    for flag, changed in ((True, sorted((c2 & kept) - was)), (False, sorted(was - c2))):
        for chunk in _chunks(changed):
            await session.execute(
                update(IocIndicator)
                .where(IocIndicator.source_id == source_id, IocIndicator.value.in_(chunk))
                .values(c2=flag)
            )
    return added


def _chunks(items: list[str]) -> Iterator[list[str]]:
    for i in range(0, len(items), CHUNK):
        yield items[i : i + CHUNK]


# --- sightings before the listing ----------------------------------------------------


@dataclass
class Sightings:
    """What a look-back found (ADR 0054): ``events``, one per listed address an internal
    host reached; ``marked``, the earlier events to mark as listed (event id -> the side
    of the event the address is on); ``over``, events left unmarked past the bound."""

    events: list[EventIn]
    marked: dict[str, str]
    over: int = 0
    reached: int = 0
    c2: set[str] = field(default_factory=set)  # marked events that reached a C2 server


def _never(address: str) -> bool:
    return False


async def sightings(
    session: AsyncSession,
    site_id: str,
    feed_source_id: str,
    added: Iterable[IPNetwork],
    kind: Kind,
    feed: str,
    now: datetime,
    is_proxy: Callable[[str], bool] = lambda address: False,
) -> Sightings:
    """Newly listed addresses that an event of the last 7 days involved: the events to
    mark, and one finding per address an internal host reached."""
    added = list(added)
    exact = sorted(str(n.network_address) for n in added if n.num_addresses == 1)
    wide = FeedList.of(kind, [n for n in added if n.num_addresses > 1])
    since = now - LOOK_BACK
    base = select(Event).where(
        Event.site_id == site_id,
        Event.source_id != feed_source_id,
        Event.received_at >= since,
    )
    found: dict[tuple[str, str], Event] = {}
    marked: dict[str, str] = {}
    over = 0

    c2_marked: set[str] = set()

    def keep(address: str, role: str, ev: Event) -> None:
        nonlocal over
        if role == "actor" and is_proxy(address):
            return  # a CDN's address reported as the actor is not the visitor (ADR 0070)
        reached = role == "peer" and ev.actor_internal
        # every event is marked where it happened, at its own hour (ADR 0054)
        if ev.id not in marked:
            if len(marked) < MAX_MARKED:
                marked[ev.id] = role
                if reached and kind == "c2":
                    c2_marked.add(ev.id)
            else:
                over += 1
        if not reached:
            return  # inbound, or a peer of an outside actor: marked, nothing raised
        current = found.get((address, role))
        if current is None or ev.received_at < current.received_at:
            found[(address, role)] = ev

    for chunk in _chunks(exact):
        rows = await session.scalars(base.where(or_(Event.actor.in_(chunk), Event.peer.in_(chunk))))
        listed = set(chunk)
        for ev in rows:
            if ev.actor in listed and not ev.actor_internal:
                keep(ev.actor, "actor", ev)
            if ev.peer in listed and ev.peer != ev.actor:
                keep(ev.peer, "peer", ev)
    if wide.size:
        rows = await session.scalars(
            base.where(or_(Event.actor.is_not(None), Event.peer.is_not(None))).limit(
                MAX_SCANNED_ADDRESSES
            )
        )
        for ev in rows:
            for address, role in ((ev.actor, "actor"), (ev.peer, "peer")):
                if address is None or (role == "actor" and ev.actor_internal):
                    continue
                if role == "peer" and address == ev.actor:
                    continue
                try:
                    ip = ipaddress.ip_address(address)
                except ValueError:
                    continue
                if ip in wide:
                    keep(address, role, ev)
    named = await session.execute(
        select(Source.id, Source.config_ref).where(Source.site_id == site_id)
    )
    names: dict[str, str] = {str(row[0]): str(row[1]) for row in named}
    events: list[EventIn] = []
    for (address, role), ev in sorted(found.items(), key=lambda x: x[1].received_at):
        outbound = True  # only internal hosts that reached the address are kept here
        attributes: dict[str, Any] = {
            "ioc_match": True,
            "ioc_feeds": [feed],
            "ioc_on": role,
            "seen_at": ev.received_at.astimezone(UTC).isoformat(),
            "seen_event_id": ev.id,
            "seen_source": names.get(ev.source_id, ev.source_id),
            "seen_type": ev.type,
        }
        if outbound and kind == "c2":
            attributes["c2_connection"] = True
        events.append(
            EventIn(
                category="network",
                type="ioc.seen_before_listing",
                observed_at=ev.received_at,
                severity=70 if attributes.get("c2_connection") else 50,
                actor=address,
                target=ev.actor if outbound else ev.target,
                attributes=attributes,
            )
        )
    if len(events) > MAX_SIGHTING_EVENTS:
        rest = len(events) - MAX_SIGHTING_EVENTS
        events = events[:MAX_SIGHTING_EVENTS]
        events.append(
            EventIn(
                category="network",
                type="ioc.seen_before_listing_more",
                observed_at=now,
                severity=50,
                attributes={"ioc_match": True, "ioc_feeds": [feed], "count": rest},
            )
        )
    return Sightings(events=events, marked=marked, over=over, reached=len(found), c2=c2_marked)


async def mark_listed(
    session: AsyncSession,
    marked: Mapping[str, str],
    feed: str,
    now: datetime,
    c2: Iterable[str] = (),
) -> int:
    """Mark stored events as an arrival match would have (ADR 0054): ``ioc_match``, the
    feed added to ``ioc_feeds``, ``ioc_on``, ``c2_connection`` for an internal host that
    reached a C2 server (``c2``), and ``ioc_listed_at`` (the listing came later). Not
    evidence, and the engine is not fed again. How many changed."""
    c2_ids = set(c2)
    changed = 0
    at = now.astimezone(UTC).isoformat()
    ids = sorted(marked)
    for chunk in _chunks(ids):
        for ev in await session.scalars(select(Event).where(Event.id.in_(chunk))):
            a = dict(ev.attributes or {})
            feeds = [str(f) for f in a.get("ioc_feeds") or [] if isinstance(f, str)]
            if feed in feeds and a.get("ioc_match") is True:
                continue
            a["ioc_match"] = True
            if ev.id in c2_ids:
                a["c2_connection"] = True
            a["ioc_feeds"] = sorted({*feeds, feed})
            a.setdefault("ioc_on", marked[ev.id])
            a.setdefault("ioc_listed_at", at)
            ev.attributes = a  # a new dict: the JSON column sees the change
            changed += 1
    return changed


# --- the feed ---------------------------------------------------------------------------


class IocFeed(CoreFeed):
    name: ClassVar[str] = "ioc-feed"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    source_class: ClassVar[str] = "ioc-feed"
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"ioc_match", "ioc_on", "c2_connection"}
    )
    title: ClassVar[str] = "Indicator feed"
    short_title: ClassVar[str] = "Indicator feed"
    tagline: ClassVar[str] = "A list of bad addresses you subscribe to"
    summary: ClassVar[str] = (
        "Addresses and networks from a threat-intelligence list you subscribe to, with your "
        "own key if it needs one, matched against what your other tools report. For example "
        "ThreatFox (abuse.ch, where commercial use needs a Spamhaus subscription), Spamhaus "
        "DROP or your sector's MISP export."
    )
    options_model = IocOptions

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return (3 * int(options.get("interval_min", 60)) + 5) * 60

    async def run_feed(self, ctx: PluginContext, core: FeedCore) -> None:
        options = IocOptions.model_validate(dict(ctx.options))
        if core.indicators is not None:  # the last good list, before any fetch
            async with core.sessionmaker() as s:
                values = await stored(s, core.source_id)
            core.indicators.replace(
                core.site_id, ctx.source_name, FeedList.of(options.kind, _nets(values))
            )
        verify = await core.tls(
            ctx,
            options.ca_certificate is not None,
            options.client_certificate is not None,
            options.client_key_password is not None,
        )
        async with httpx.AsyncClient(
            timeout=TIMEOUT_S,
            follow_redirects=True,
            max_redirects=3,
            headers={"User-Agent": "teufelsberg-ioc-feed"},
            verify=verify,
        ) as http:
            core.servers.attach(http)
            if await core.wait_first(ctx, options.interval_min * 60):
                return
            while True:
                await self.poll(ctx, core, http, options)
                if await core.wait_next(ctx, options.interval_min * 60):
                    return

    async def poll(
        self, ctx: PluginContext, core: FeedCore, http: httpx.AsyncClient, options: IocOptions
    ) -> None:
        now = datetime.now(UTC)
        try:
            key = _key(ctx, options)
            url = (
                options.url.replace("{key}", key) if key and "{key}" in options.url else options.url
            )
            headers = {options.key_header: key} if key and options.key_header else {}
            done = await fetch(
                http,
                url,
                MAX_DOWNLOAD,
                headers=headers,
                follow_redirects=follows_redirects(options, key),
            )
            not_a_page(done)
            parsed = parse_list(done.body, options)
            async with core.sessionmaker() as s:
                first = not await stored(s, core.source_id)
            judge(parsed, first)
        except FeedError as exc:
            await core.report(ctx, exc)
            return
        c2 = parsed.networks if options.kind == "c2" else frozenset()
        await publish(ctx, core, parsed.networks, c2, options.kind, now, skipped=parsed.skipped)


def counts(
    networks: frozenset[IPNetwork], c2: frozenset[IPNetwork], skipped: Mapping[str, int]
) -> dict[str, Any]:
    """What a read kept and skipped, as saved in the source's state: counts only."""
    return {
        "addresses": len(networks),
        "c2": len(c2 & networks),
        "skipped": {r: int(skipped[r]) for r in SKIP_REASONS if skipped.get(r)},
    }


def read_counts(state: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """The counts the last good read saved, checked; None when there are none."""
    saved = (state or {}).get(STATE_KEY)
    if not isinstance(saved, Mapping):
        return None

    def number(value: Any) -> int:
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0

    skipped = saved.get("skipped")
    skipped = skipped if isinstance(skipped, Mapping) else {}
    return {
        "addresses": number(saved.get("addresses")),
        "c2": number(saved.get("c2")),
        "skipped": {r: number(skipped[r]) for r in SKIP_REASONS if number(skipped.get(r))},
        **(
            {"looked_back": {k: number(looked.get(k)) for k in ("marked", "reached", "over")}}
            if isinstance(looked := saved.get("looked_back"), Mapping)
            else {}
        ),
    }


async def save_counts(ctx: PluginContext, saved: Mapping[str, Any]) -> None:
    """Keep the counts in the source's state, beside anything else the feed keeps there."""
    state = await ctx.load_state()
    await ctx.save_state({**state, STATE_KEY: dict(saved)})


async def publish(
    ctx: PluginContext,
    core: FeedCore,
    networks: frozenset[IPNetwork],
    c2: frozenset[IPNetwork],
    kind: Kind,
    now: datetime,
    *,
    allow_empty: bool = False,
    contexts: Mapping[str, Context] | None = None,
    skipped: Mapping[str, int] | None = None,
) -> bool:
    """Make ``networks`` the feed's list (``c2`` among them name command-and-control
    servers), match it at ingest and look back for earlier sightings. An empty list after
    a non-empty one is refused: the last is kept and the feed reports it. Shared by every
    indicator source (ADR 0040, 0052); False when the list was refused. ``allow_empty``:
    the source said itself that nothing is listed any more (revocations). ``skipped``:
    the indicators the read left out, by reason; saved with the counts of the list."""
    values = {str(n) for n in networks}
    if not values and not allow_empty:
        async with core.sessionmaker() as s:
            previous = await stored(s, core.source_id)
        if previous:
            await ctx.report_error(
                "the feed returned an empty list; the last one is kept", code="empty_list"
            )
            return False
    async with core.sessionmaker.begin() as s:
        added = await replace(
            s, core.site_id, core.source_id, values, now, {str(n) for n in c2}, contexts
        )
    await save_counts(ctx, counts(networks, c2, skipped or {}))
    await core.good_read(ctx)
    if core.indicators is not None:
        core.indicators.replace(
            core.site_id, ctx.source_name, FeedList.mixed(kind, networks, c2, contexts)
        )
    events: list[EventIn] = await _own_exposure(ctx, core, networks, c2, kind, now)
    if added:
        added_nets = _nets(added)
        c2_added = [n for n in added_nets if n in c2]
        rest = [n for n in added_nets if n not in c2]
        marked: dict[str, str] = {}
        c2_marked: set[str] = set()
        over = reached = 0
        async with core.sessionmaker() as s:
            for part, part_kind in ((rest, kind), (c2_added, "c2")):
                if part:
                    found = await sightings(
                        s,
                        core.site_id,
                        core.source_id,
                        part,
                        part_kind,
                        ctx.source_name,
                        now,
                        core.indicators.proxy if core.indicators is not None else _never,
                    )
                    events += found.events
                    for event_id, role in found.marked.items():
                        marked.setdefault(event_id, role)
                    c2_marked |= found.c2
                    over += found.over
                    reached += found.reached
        async with core.sessionmaker.begin() as s:
            changed = await mark_listed(s, marked, ctx.source_name, now, c2_marked)
        if changed or reached or over:
            state = await ctx.load_state()
            saved = dict(state.get(STATE_KEY) or {})
            saved["looked_back"] = {"marked": changed, "reached": reached, "over": over}
            await ctx.save_state({**state, STATE_KEY: saved})
    if events:
        await ctx.submit(events[:MAX_SIGHTING_EVENTS])
    else:
        await ctx.heartbeat()
    return True


EXPOSURE_KEY = "exposure_listed"


async def _own_exposure(
    ctx: PluginContext,
    core: FeedCore,
    networks: frozenset[IPNetwork],
    c2: frozenset[IPNetwork],
    kind: Kind,
    now: datetime,
) -> list[EventIn]:
    """The site's own public addresses on this list (ADR 0057): one
    ``exposure.compromised.<list>`` event when one appears, one ``exposure.cleared.<list>``
    when it leaves; nothing while it stays. Read at every reading of the list, so an
    address added in the settings is checked at the next one. Never raises: the list is
    published whatever happens here."""
    try:
        own = core.indicators.own(core.site_id) if core.indicators is not None else ()
        state = await ctx.load_state()
        # the state keeps digests, never addresses (check_state): enough to know what
        # was already said; an address taken out of the settings is simply forgotten
        before = {str(v) for v in state.get(EXPOSURE_KEY) or [] if isinstance(v, str)}
        listed: dict[str, bool] = {}  # own network -> named as C2
        for mine in own:
            hits = [n for n in networks if n.version == mine.version and n.overlaps(mine)]
            if hits:
                listed[str(mine)] = kind == "c2" or any(n in c2 for n in hits)
        if not own and not before:
            return []
        now_digests = {_digest(a) for a in listed}
        events: list[EventIn] = []
        for address in sorted(a for a in listed if _digest(a) not in before):
            events.append(
                EventIn(
                    category="network",
                    type=f"exposure.compromised.{ctx.source_name}",
                    observed_at=now,
                    severity=80,
                    actor=_host(address),
                    attributes={
                        "exposure_address": address,
                        "exposure_list": ctx.source_name,
                        "exposure_kind": "c2" if listed[address] else kind,
                    },
                )
            )
        for address in sorted(str(m) for m in own if str(m) not in listed):
            if _digest(address) in before:
                events.append(
                    EventIn(
                        category="network",
                        type=f"exposure.cleared.{ctx.source_name}",
                        observed_at=now,
                        severity=20,
                        actor=_host(address),
                        attributes={"exposure_address": address, "exposure_list": ctx.source_name},
                    )
                )
        if now_digests != before:
            await ctx.save_state({**state, EXPOSURE_KEY: sorted(now_digests)})
        return events
    except Exception:
        log.warning("own_exposure_failed", source=ctx.source_name)
        return []


def _digest(network: str) -> str:
    return hashlib.sha256(network.encode()).hexdigest()[:20]


def _host(network: str) -> str | None:
    """A single address as an event's actor; a block has none (it is in the attributes)."""
    net = ipaddress.ip_network(network)
    return str(net.network_address) if net.num_addresses == 1 else None


def _nets(values: Iterable[str]) -> list[IPNetwork]:
    out = []
    for v in values:
        try:
            out.append(ipaddress.ip_network(v))
        except ValueError:
            continue
    return out
