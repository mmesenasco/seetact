# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Sources pages and the one-step onboarding wizard (ADR 0020).

Every action goes through the same functions as the API, with the same scopes:
reading needs ``read``; creating, rotating, revoking, retiring and restoring need
``admin`` and a CSRF token. A token is shown once, only in the response to the
request that created it, which is never cached and never redirected to a URL
carrying it.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response
from pydantic import ValidationError
from sqlalchemy import select

from teufelsberg import api, csaf_keys_api, source_errors
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site, visible_sites
from teufelsberg.config import parse_duration, public_senders
from teufelsberg.credentials import STORED
from teufelsberg.db.models import SiteState, Source
from teufelsberg.feeds import core_feeds, ioc
from teufelsberg.feeds.http import FeedError, client_identity
from teufelsberg.i18n import N_, _
from teufelsberg.ingest.liveness import liveness
from teufelsberg.ingest.onboarding import (
    SyslogCheck,
    describe,
    describe_syslog,
    describe_unknown,
    onboarding_status,
    syslog_check,
)
from teufelsberg.ingest.registry import SourceError
from teufelsberg.ingest.rollup import recent_counts_by_source
from teufelsberg.plugins.api import (
    CHOICES_KEY,
    FILE_REF_KEY,
    MAIN_KEY,
    OFFLINE_KEY,
    credential_options,
)
from teufelsberg.plugins.registry import available_plugins
from teufelsberg.runtime import get_runtime
from teufelsberg.web import localtime, views
from teufelsberg.web.glyphs import DIGITS
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]
# an admin of the source's site; each handler checks it (ADR 0062, point 3)
AdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]

CLASS_ORDER = [
    "firewall",
    "edge-detection",
    "cdn",
    "ids",
    "endpoint",
    "identity",
    "backup",
    "hypervisor",
    "deception",
    "ioc-feed",
    "vulnerability-feed",
    "exposure",
    "metrics",
    "generic",
]


# the glossary entry (web/glossary.py) explaining a class of tools, where one helps
CLASS_INFO = {
    "edge-detection": "edge-detection",
    "cdn": "cdn",
    "ids": "ids",
    "deception": "decoy",
    "ioc-feed": "ioc",
    "vulnerability-feed": "vulnerability-feed",
}


def class_label(klass: str) -> str:
    labels = {
        "firewall": _("Firewalls"),
        "edge-detection": _("Attack detection at the edge"),
        "cdn": _("CDN and web protection services"),
        "ids": _("Intrusion detection"),
        "endpoint": _("Endpoint protection"),
        "identity": _("Identity and sign-in"),
        "backup": _("Backup"),
        "hypervisor": _("Virtualization hosts"),
        "deception": _("Decoys"),
        "vulnerability-feed": _("Vulnerability feeds"),
        "ioc-feed": _("Threat intelligence feeds"),
        "exposure": _("Exposure"),
        "metrics": _("Metrics"),
        "generic": _("Other tools"),
    }
    return labels.get(klass, klass)


def _no_store(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


async def _badge(request: Request, principal: Principal) -> dict[str, Any] | None:
    """The level of the person's first site; none when they read no site (ADR 0062)."""
    runtime = get_runtime(request)
    mine = visible_sites(runtime, principal)
    if not mine:
        return None
    site = next(iter(mine))
    async with runtime.sessionmaker() as s:
        st = await s.get(SiteState, mine[site])
    return {
        "site": site,
        "level": st.level if st else None,
        "confidence": st.confidence if st else "unknown",
    }


async def page_ctx(request: Request, principal: Principal, **kw: Any) -> dict[str, Any]:
    return {
        "csrf_token": principal.csrf_secret,
        "section": "settings",
        "digits": DIGITS,
        "badge": await _badge(request, principal),
        # administers a site (a page about one site passes its own); instance settings
        # (AI, retention) are for an admin of all sites (ADR 0062, point 3)
        "is_admin": "admin" in principal.scopes,
        "instance_admin": principal.instance_admin,
        "can_operate": "operate" in principal.scopes,
        **kw,
    }


def _json(response: Response) -> Any:
    return json.loads(bytes(response.body))


# --- list and detail -------------------------------------------------------------------------


# the order within a site: what needs a look first, paused last
_STATE_ORDER = {"error": 0, "stale": 1, "pending": 2, "ok": 3, "disabled": 4, "retired": 5}
# the filters of the list, by the states each keeps
SOURCE_FILTERS: dict[str, frozenset[str]] = {
    "attention": frozenset({"error", "stale"}),
    "waiting": frozenset({"pending"}),
    "paused": frozenset({"disabled"}),
}
# feeds seetact reads, kept apart from the tools that report to it
FEED_CLASSES = frozenset({"ioc-feed", "vulnerability-feed"})


def status_word(status: str) -> str:
    """The state in a word beside its lamp: colour alone does not say it."""
    words = {
        "ok": _("OK"),
        "pending": _("Waiting"),
        "stale": _("Silent"),
        "error": _("Error"),
        "disabled": _("Paused"),
        "retired": _("Retired"),
    }
    return words.get(status, status)


def _when(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _life(r: dict[str, Any], kind: str | None, now: datetime) -> tuple[str | None, str | None]:
    """The sign of life an active row shows on the right, and the last event below it when
    the sign is something else: a decoy quiet for days is alive by its heartbeat."""
    event = _when(r["last_event_at"])
    last_event = _("last event {ago} ago").format(ago=views.ago(now - event)) if event else None
    beat, success = _when(r.get("last_heartbeat_at")), _when(r["last_success_at"])
    sign: tuple[str, datetime | None] | None = {
        "heartbeat": (_("heartbeat {ago} ago"), beat),
        "heartbeat_unset": (_("heartbeat {ago} ago, no interval set"), beat),
        "signal": (_("checked {ago} ago"), beat or success),
        "polling": (_("read {ago} ago"), success),
        "messages": (_("last message {ago} ago"), success),
    }.get(kind or "")
    if sign is None or sign[1] is None:
        return last_event or _("reporting"), None
    return sign[0].format(ago=views.ago(now - sign[1])), last_event


async def _extras(
    request: Request, names: list[str], now: datetime
) -> dict[str, tuple[dict[str, Any] | None, int]]:
    """Per source: what its list holds (counts only, ADR 0052) and its events of the last
    24 hours, read per site in one pass."""
    async with get_runtime(request).sessionmaker() as s:
        rows = (
            await s.execute(
                select(Source.id, Source.site_id, Source.config_ref, Source.plugin_state).where(
                    Source.config_ref.in_(names)
                )
            )
        ).all()
        by_site: dict[str, dict[str, str]] = {}
        for source_id, site_id, name, _state in rows:
            by_site.setdefault(site_id, {})[source_id] = name
        counts: dict[str, dict[str, int]] = {}
        for site_id, sources in by_site.items():
            counts.update(await recent_counts_by_source(s, site_id, sources, now))
    return {
        name: (
            ioc.read_counts(state),
            counts.get(name, {}).get("accepted", 0) + counts.get(name, {}).get("deduplicated", 0),
        )
        for _id, _site, name, state in rows
    }


@router.get("/settings/sources")
async def sources_page(
    request: Request, principal: ReadP, retired: bool = False, show: str | None = None
) -> Response:
    rows = await api.sources(request, principal, "retired" if retired else None)
    now = datetime.now(UTC)
    plugins = available_plugins()
    extras = await _extras(request, [r["name"] for r in rows], now)
    for r in rows:
        cls = plugins.get(r["plugin"])
        r["klass"] = class_label(cls.source_class) if cls else r["plugin"]
        r["title"] = (cls.title or r["plugin"]) if cls else r["plugin"]
        r["feed"] = cls is not None and cls.source_class in FEED_CLASSES
        r["word"] = status_word(r["status"])
        last = r["last_event_at"] or r["last_success_at"]
        r["ago"] = views.ago(now - datetime.fromisoformat(last)) if last else None
        r["every"] = views.ago_seconds(r["expected_freshness_s"])
        src = get_runtime(request).sources.get(r["name"])
        kind = liveness(src, _when(r.get("last_heartbeat_at")), now) if src else None
        r["unknown_liveness"] = kind == "events"
        r["liveness_muted"] = src is not None and not src.cfg.liveness_warning
        r["life"], r["last_event"] = _life(r, kind, now)
        r["failing"] = read_state(
            r["status"],
            _when(r["last_success_at"]),
            _when(r.get("last_error_at")),
            r.get("last_error_code"),
            r.get("last_error_status"),
            r.get("last_error"),
            now,
        )["failing"]
        held, events = extras.get(r["name"], (None, 0))
        r["held"] = held["addresses"] if held is not None else None
        r["addresses"] = f"{held['addresses']:,}" if held is not None else None
        r["events_24h"] = None if r["feed"] or r["mode"] == "pull" else events
    counts = {
        key: sum(r["status"] in states for r in rows) for key, states in SOURCE_FILTERS.items()
    }
    # the live display shows the week's rhythm instead of the kill chain: say why here,
    # where a tool can be connected (only when there are sources, and not among retired)
    reporting = [r for r in rows if r["status"] not in ("retired", "disabled")]
    catalogue = getattr(get_runtime(request), "scenarios", None)
    # as the display does: a tool's own tactics, or CrowdSec's through its scenario
    # catalogue (ADR 0056), so the two pages never contradict each other
    by_catalogue = catalogue is not None and catalogue.has_tactics()
    no_tactics = (
        not retired
        and bool(reporting)
        and not any(
            (cls := plugins.get(r["plugin"])) is not None
            and (bool(cls.reported_tactics) or (by_catalogue and r["plugin"] == "crowdsec"))
            for r in reporting
        )
    )
    if show not in SOURCE_FILTERS:
        show = None
    shown = [r for r in rows if show is None or r["status"] in SOURCE_FILTERS[show]]
    by_site: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for r in sorted(shown, key=lambda r: (_STATE_ORDER.get(r["status"], 9), r["name"])):
        groups = by_site.setdefault(r["site"] or "-", {"tools": [], "feeds": []})
        groups["feeds" if r["feed"] else "tools"].append(r)
    return render(
        request,
        "sources.html",
        await page_ctx(
            request,
            principal,
            by_site=sorted(by_site.items()),
            retired=retired,
            show=show,
            total=len(rows),
            counts=counts,
            no_tactics=no_tactics,
        ),
    )


async def _source_row(request: Request, name: str, principal: Principal) -> Source:
    """A source of one of the person's sites (ADR 0062): another site's is not found."""
    async with get_runtime(request).sessionmaker() as s:
        row = (
            await s.execute(select(Source).where(Source.config_ref == name, Source.managed()))
        ).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "source not found")
    ensure_site(principal, row.site_id, missing="source not found")
    return row


def _listening(request: Request) -> dict[str, int]:
    """The listener's bound ports, or the configured ones while it is still starting."""
    runtime = get_runtime(request)
    if runtime.syslog.ports:
        return dict(runtime.syslog.ports)
    cfg = runtime.settings.syslog
    configured = {"tcp": cfg.tcp_port, "tls": cfg.tls_port, "udp": cfg.udp_port}
    return {k: v for k, v in configured.items() if v is not None}


def syslog_status(request: Request, row: Source) -> SyslogCheck:
    return syslog_check(row, _listening(request), get_runtime(request).syslog.unknown_senders())


async def _check(request: Request, row: Source) -> dict[str, Any] | None:
    if row.mode == "syslog" and row.status != "retired":
        check = syslog_status(request, row)
        now = datetime.now(UTC)
        return {
            **check.public(),
            "status": "rejected" if check.status == "not_listening" else check.status,
            "sentence": describe_syslog(check, row.config_ref),
            "note": describe_unknown(check),
            "clock": views.clock(check.at, now) if check.at else None,
        }
    if row.mode != "push" or row.status == "retired":
        return None
    async with get_runtime(request).sessionmaker() as s:
        current = await s.get(Source, row.id)
        status = await onboarding_status(s, current) if current else None
    if status is None:
        return None
    return {
        **status.public(),
        "sentence": describe(status, row.config_ref),
        "clock": views.clock(status.at, datetime.now(UTC)) if status.at else None,
    }


@router.get("/settings/sources/new")
async def wizard(
    request: Request,
    principal: AdminP,
    plugin: str | None = None,
    klass: Annotated[str | None, Query(alias="class")] = None,
) -> Response:
    return await _wizard(request, principal, plugin, preselect=klass)


@router.post("/settings/sources/new")
async def wizard_submit(request: Request, principal: AdminP) -> Response:
    form = await request.form()
    plugin = str(form.get("plugin") or "")
    cls = available_plugins().get(plugin)
    if cls is None:
        raise HTTPException(404, "plugin not found")
    fields, complex_ = option_fields(cls.options_model.model_json_schema())
    values = {k: str(v) for k, v in form.items() if k != "csrf_token"}
    try:
        body = _form_body(form, fields, complex_, cls.mode)
    except ValueError as exc:
        return await _wizard(request, principal, plugin, values, str(exc), 422)
    if cls.mode == "push":
        body["issue_token"] = "setup"  # noqa: S105 (the token's name, not a secret)
    try:
        response = await api.create_source(request, body, principal)
    except HTTPException as exc:
        detail = _readable(str(exc.detail), fields)
        return await _wizard(request, principal, plugin, values, detail, exc.status_code)
    if response.status_code != 201:
        detail = _json(response).get("detail", "")
        detail = _readable(str(detail), fields)
        return await _wizard(request, principal, plugin, values, detail, response.status_code)
    return await _setup_page(request, principal, body["name"], _json(response), rotated=False)


# Tools whose settings can be tried before the source exists: the list is fetched and read
# as the source would, and nothing is kept (indicator feeds, ADR 0040).
TRYABLE = frozenset({"ioc-feed"})


def try_error(exc: FeedError) -> str:
    """What went wrong when trying a list, in words, with what to do about it."""
    status = exc.status
    if exc.code == "rate_limited":
        return _("The provider is limiting requests (HTTP 429). Try again in a few minutes.")
    if exc.code == "http_error" and status in (401, 403):
        return _(
            "The provider refused the request (HTTP {status}). Check the key, and whether "
            "it goes in a header or in the address."
        ).format(status=status)
    if exc.code == "http_error" and status == 404:
        return _(
            "Nothing was found at this address (HTTP 404). Copy the download link again "
            "from the provider's site."
        )
    if exc.code == "http_error" and status is not None:
        return source_errors.status_text(status)
    texts = {
        "insecure_url": _("The address must start with https://."),
        "redirect_with_key": _(
            "The provider sends the request on to another address. seetact does not follow "
            "it with your key: use the address it points to."
        ),
        "fetch_failed": _(
            "seetact could not reach the address. Check the name, and that this machine "
            "can reach the internet."
        ),
        "web_page": _(
            "The address returns a web page, not a list. On the provider's site, look for "
            "the link to the plain-text or CSV download."
        )
        if exc.moved_to is None
        else _(
            "The address returns a web page, not a list: it sends the request on to "
            "{host}, which may mean the list has moved or now needs a sign-in. On the "
            "provider's site, look for the link to the plain-text or CSV download."
        ).format(host=exc.moved_to),
        "too_large": _("The list is larger than seetact accepts."),
        "too_many_indicators": _(
            "The list has more entries than Most indicators allows, under Advanced options."
        ),
        "invalid_file": _("The file is not a readable list, CSV column or archive."),
    }
    return texts.get(exc.code, _("The list could not be read."))


def _tried(tried: ioc.Tried) -> dict[str, Any]:
    text = views.indicator_counts(tried.counts) or {}
    addresses = int(tried.counts.get("addresses") or 0)
    # as the source would read it: mostly unreadable is no list
    garbled = ioc.mostly_unreadable(addresses, tried.counts.get("skipped") or {})
    ok = bool(addresses) and not garbled
    out: dict[str, Any] = {
        "ok": ok,
        "kept": text.get("kept", ""),
        "skipped": text.get("skipped", ""),
        "empty": ""
        if ok
        else _(
            "Almost nothing in it can be read as a list: it may be an error page or another "
            "format. The source would refuse it. Check the address, and the format and "
            "column under Advanced options."
        )
        if garbled
        else _(
            "Nothing in it is an address or a network seetact can match. Check that this is "
            "a list of IP addresses, and the format and column under Advanced options."
        ),
    }
    if tried.suggested:
        column = tried.suggested.get("column")
        out["suggested"] = (
            _(
                "This is a CSV table: seetact set the format to csv and the column to {column}."
            ).format(column=column)
            if tried.suggested["format"] == "csv"
            else _("This is a plain list: seetact set the format to list.")
        )
    return out


@router.post("/settings/sources/new/try")
async def wizard_try(request: Request, principal: AdminP) -> Response:
    """Fetch and read the list with the form's settings, before anything is created."""
    form = await request.form()
    plugin = str(form.get("plugin") or "")
    cls = available_plugins().get(plugin)
    if cls is None or plugin not in TRYABLE:
        raise HTTPException(404, "this tool cannot be tried before it is created")
    fields, complex_ = option_fields(cls.options_model.model_json_schema())
    secret_keys = {f"opt_{f['key']}" for f in fields if f["file"]}
    # a key is used for the try and never written back into the page
    values = {k: str(v) for k, v in form.items() if k != "csrf_token" and k not in secret_keys}
    try:
        body = _form_body(form, fields, complex_, cls.mode)
    except ValueError as exc:
        return await _wizard(request, principal, plugin, values, str(exc), 422)
    secrets = dict(body.get("credentials") or {})
    options = dict(body["options"]) | {k: STORED for k in secrets}
    try:
        parsed = ioc.IocOptions.model_validate(options)
    except ValidationError as exc:
        err = exc.errors(include_input=False, include_url=False)[0]
        problem = f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}".strip(": ")
        return await _wizard(request, principal, plugin, values, _readable(problem, fields), 422)
    key = secrets.get("key_file")
    try:
        client = (
            client_identity(
                secrets["client_certificate"],
                secrets["client_key_pem"],
                (secrets.get("client_key_password") or "").strip() or None,
            )
            if secrets.get("client_certificate") and secrets.get("client_key_pem")
            else None
        )
        tried = await ioc.try_list(parsed, key, ca=secrets.get("ca_certificate"), client=client)
    except FeedError as exc:
        result: dict[str, Any] = {"ok": False, "error": try_error(exc)}
    else:
        result = _tried(tried)
        for option, value in (tried.suggested or {}).items():  # the form takes what fits
            values[f"opt_{option}"] = str(value)
    return await _wizard(
        request, principal, plugin, values, tried=result | {"key_given": bool(key)}
    )


def _alive(request: Request, name: str, row: Any, now: datetime) -> dict[str, Any] | None:
    """How seetact knows this source is alive, and the last heartbeat (ADR 0050)."""
    runtime = get_runtime(request)
    src = runtime.sources.get(name)
    if src is None:
        return None
    beat = row.last_heartbeat_at
    return {
        "kind": liveness(src, beat),
        "text": views.liveness_text(src, runtime.settings.server.public_url, beat),
        "last_heartbeat": views.ago(now - beat) if beat else None,
        "muted": not src.cfg.liveness_warning,
    }


def _vitals(
    row: Any, data: dict[str, Any], kind: str | None, now: datetime
) -> list[tuple[str, str]]:
    """Up to three numbers at the top of a source's page: its sign of life, its last event,
    and what it brought (events of the last day, or the addresses a list holds)."""
    out: list[tuple[str, str]] = []
    beat, success, event = row.last_heartbeat_at, row.last_success_at, row.last_event_at
    sign = {
        "heartbeat": (beat, _("since the last heartbeat")),
        "heartbeat_unset": (beat, _("since the last heartbeat")),
        "signal": (beat or success, _("since seetact last checked the tool")),
        "polling": (success, _("since the last read")),
        "messages": (success, _("since the last message")),
    }.get(kind or "")
    if sign is not None:
        out.append((views.ago(now - sign[0]) if sign[0] else _("never"), sign[1]))
    out.append((views.ago(now - event) if event else _("never"), _("since the last event")))
    held = ioc.read_counts(row.plugin_state)
    if held is not None:
        out.append((f"{held['addresses']:,}", _("addresses on the list")))
    elif row.mode != "pull":
        c = data.get("last_24h") or {}
        out.append((str(c.get("accepted", 0) + c.get("deduplicated", 0)), _("events in 24 h")))
    return out


# the settings of a source in words, with the configuration key below (read-only view)
SETTING_LABELS = {
    "expected_freshness": N_("Silent after"),
    "heartbeat_interval": N_("Heartbeat every"),
    "dedup_window": N_("Merge repeats within"),
    "store_raw": N_("Keep what the tool sent"),
    "soft_limit_per_min": N_("Events a minute before flood summaries"),
    "hard_limit_per_min": N_("Requests a minute before refusing"),
    "max_body": N_("Largest push"),
    "allowed_ips": N_("Addresses allowed to push"),
}


def _not_sent_since(request: Request, row: Any) -> str | None:
    """When a push source has not sent since the HTTPS connection changed, that time."""
    runtime = get_runtime(request)
    if runtime.tls_change is None or row.config_ref not in views.tls_waiting(runtime, [row]):
        return None
    return localtime.stamp(runtime.tls_change.at)


@router.get("/settings/sources/{name}")
async def source_page(request: Request, principal: ReadP, name: str) -> Response:
    return await _source_page(request, principal, name)


async def _source_page(
    request: Request,
    principal: Principal,
    name: str,
    senders_error: str | None = None,
    v: Any = None,
    settings_error: str | None = None,
    options_error: str | None = None,
) -> Response:
    data, revision = await api._detail(request, name, principal)
    row = await _source_row(request, name, principal)
    now = datetime.now(UTC)
    tokens = []
    if row.mode == "push" and row.status != "retired":
        tokens = await api.list_ingest_tokens(request, name, principal)
    cls = available_plugins().get(row.plugin_type)
    last = row.last_event_at or row.last_success_at
    response = render(
        request,
        "source.html",
        await page_ctx(
            request,
            principal,
            is_admin=principal.can("admin", row.site_id),
            s=data,
            revision=revision,
            klass=class_label(cls.source_class) if cls else row.plugin_type,
            title=(cls.title if cls and cls.title else row.plugin_type),
            ago=views.ago(now - last) if last else None,
            every=views.ago_seconds(row.expected_freshness_s),
            rejection={
                "reason": row.last_rejection,
                "ip": row.last_rejection_ip,
                "clock": views.clock(row.last_rejected_at, now),
            }
            if row.last_rejected_at
            else None,
            tokens=tokens,
            check=await _check(request, row),
            definition=json.dumps(data.get("definition") or {}, indent=2, sort_keys=True),
            csaf_keys=await _csaf_keys(request, row),
            credentials=_credentials_view(row, data, now),
            senders=_senders_view(row, v if senders_error else None),
            settings=_settings_view(row, v if settings_error else None),
            settings_error=settings_error,
            options=_options_view(row, v if options_error else None),
            options_error=options_error,
            senders_error=senders_error,
            tls_enabled=get_runtime(request).settings.syslog.tls_port is not None,
            alive=(alive := _alive(request, name, row, now)),
            vitals=_vitals(row, data, alive["kind"] if alive else None, now),
            status_word=status_word(row.status),
            setting_label=lambda field: (
                _(SETTING_LABELS[field]) if field in SETTING_LABELS else field
            ),
            tls=get_runtime(request).tls,
            browser_host=request.url.hostname,
            not_sent_since=_not_sent_since(request, row),
            indicators=views.indicator_counts(data.get("indicators")),
            error_words=_error_words(row, now),
            fetch=_fetch_view(request, row, now),
            read=read_state(
                row.status,
                row.last_success_at,
                row.last_error_at,
                row.last_error_code,
                row.last_error_status,
                row.last_error,
                now,
            ),
            reads=row.plugin_type in core_feeds(),
            error_ago=_ago_of(row.last_error_at, now),
            last_read=_ago_of(row.last_success_at, now),
            last_event_ago=_ago_of(row.last_event_at, now),
        ),
    )
    if senders_error or settings_error or options_error:
        response.status_code = 422
    return response


def _aware(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


def _error_words(row: Source, now: datetime) -> str | None:
    """The last error in words, with what to do (source_errors); None: show the message."""
    if not row.last_error:
        return None
    return source_errors.error_text(
        row.last_error_code,
        row.last_error_status,
        now=now,
        retry_until=_aware(row.retry_after_until),
        last_good=_aware(row.last_success_at),
        state=row.plugin_state,
    )


def _ago_of(value: datetime | None, now: datetime) -> str | None:
    at = _aware(value)
    return views.ago(now - at) if at is not None else None


def _why_short(code: str | None, status: int | None, message: str | None) -> str:
    """A failed read in a few words, for a line beside the status: the HTTP status, or the
    stored message (core text, cleaned), cut short."""
    if status is not None:
        return f"HTTP {status}"
    text = (message or code or "").strip()
    return text if len(text) <= 60 else text[:59] + "…"


def read_state(
    status: str,
    last_success: datetime | None,
    last_error_at: datetime | None,
    code: str | None,
    http_status: int | None,
    message: str | None,
    now: datetime,
) -> dict[str, str | None]:
    """``failing``: the source still counts as working (its last good
    read is within the expected interval) but its last read failed, said beside the
    status. ``cleared``: the last error is older than the last good read, so it is
    history, not the state."""
    last_success, last_error_at = _aware(last_success), _aware(last_error_at)
    out: dict[str, str | None] = {"failing": None, "cleared": None}
    if last_error_at is None:
        return out
    if last_success is not None and last_success > last_error_at:
        out["cleared"] = _("Cleared by the read {ago} ago.").format(
            ago=views.ago(now - last_success)
        )
        return out
    if status in ("ok", "stale") and code != "rate_limited":
        why = _why_short(code, http_status, message)
        out["failing"] = (
            _("last read failed {ago} ago ({why}); what it read {good} ago stays in use").format(
                ago=views.ago(now - last_error_at), why=why, good=views.ago(now - last_success)
            )
            if last_success is not None
            else _("last read failed {ago} ago ({why})").format(
                ago=views.ago(now - last_error_at), why=why
            )
        )
    return out


def _fetch_view(request: Request, row: Source, now: datetime) -> dict[str, Any] | None:
    """ "Fetch now" for a source seetact reads (core feeds): None for any other; ``wait``
    while the provider asks to wait, when the button is off. After a request, the read's
    outcome once it ends (``done``/``failed``), or ``pending`` while it runs."""
    if row.plugin_type not in core_feeds() or row.status in ("disabled", "retired"):
        return None
    until = _aware(row.retry_after_until)
    last = _aware(row.last_success_at)
    asked = request.query_params.get("fetch")
    notice = asked if asked in ("requested", "refused") else None
    outcome: dict[str, Any] | None = None
    at = _asked_at(request.query_params.get("at"))
    if notice == "requested" and at is not None:
        failed = _aware(row.last_error_at)
        if last is not None and last >= at:
            outcome = {"ok": True, "clock": views.clock(last, now)}
        elif failed is not None and failed >= at:
            outcome = {
                "ok": False,
                "clock": views.clock(failed, now),
                "why": _error_words(row, now)
                or _why_short(row.last_error_code, row.last_error_status, row.last_error),
            }
        elif now - at < FETCH_PATIENCE:
            outcome = {"pending": True}
    return {
        "wait": views.ago(until - now) if until is not None and until > now else None,
        "last": views.ago(now - last) if last is not None else None,
        "notice": notice,
        "outcome": outcome,
    }


FETCH_PATIENCE = timedelta(minutes=5)  # the page reloads while a read it asked for runs


def _asked_at(value: str | None) -> datetime | None:
    """When "Fetch now" was asked, from the page's own redirect; None if unreadable."""
    try:
        return datetime.fromtimestamp(int(value or "") / 1000, UTC)
    except (ValueError, OverflowError, OSError):
        return None


def _credentials_view(
    row: Source, data: dict[str, Any], now: datetime
) -> list[dict[str, Any]] | None:
    """The plugin's credentials: set (when, by whom), from a file, or missing."""
    cls = available_plugins().get(row.plugin_type)
    if cls is None or row.status == "retired":
        return None
    names = sorted(credential_options(cls.options_model))
    if not names:
        return None
    options = ((row.definition or {}).get("options")) or {}
    stored = data.get("credentials") or {}
    out = []
    for name in names:
        state = stored.get(name)
        out.append(
            {
                "option": name,
                "stored": state is not None,
                "clock": views.clock(datetime.fromisoformat(state["changed_at"]), now)
                if state
                else None,
                "from_file": bool(options.get(name)) and options.get(name) != STORED,
                "certificate": "certificate" in name or name.endswith("_pem"),
                "detail": _client_certificate_detail(row.plugin_state, now)
                if name == "client_certificate"
                else None,
            }
        )
    return out


def _client_certificate_detail(state: Any, now: datetime) -> str | None:
    """Subject, issuer and expiry of the client certificate the feed last loaded."""
    facts = state.get("client_certificate") if isinstance(state, dict) else None
    if not isinstance(facts, dict) or not facts.get("expires"):
        return None
    expiring = views.client_certificate_expiry(state, now)
    return (
        _("{subject}, issued by {issuer}, expired on {date}")
        if expiring is not None and expiring[1] <= 0
        else _("{subject}, issued by {issuer}, valid until {date}")
    ).format(
        subject=str(facts.get("subject") or "?"),
        issuer=str(facts.get("issuer") or "?"),
        date=str(facts["expires"]),
    )


def _senders_view(row: Source, form: Any) -> dict[str, str] | None:
    """The senders form of a syslog source, filled from the definition or the input."""
    if row.mode != "syslog" or row.status == "retired":
        return None
    if form is not None:
        return {
            "addresses": str(form.get("sender_addresses") or ""),
            "certs": str(form.get("sender_certs") or ""),
        }
    senders = (row.definition or {}).get("senders") or {}
    return {
        "addresses": "\n".join(str(a) for a in senders.get("addresses") or []),
        "certs": "\n".join(str(c) for c in senders.get("cert_sha256") or []),
    }


async def _csaf_keys(request: Request, row: Source) -> list[dict[str, Any]] | None:
    if row.plugin_type != "csaf" or row.status == "retired":
        return None
    keys = await csaf_keys_api.key_state(get_runtime(request), row.config_ref)
    now = datetime.now(UTC)
    for provider in keys:
        for key in provider["pinned"] + provider["proposed"]:
            key["spaced"] = " ".join(
                key["fingerprint"][i : i + 4] for i in range(0, len(key["fingerprint"]), 4)
            )
            key["clock"] = views.clock(datetime.fromisoformat(key["since"]), now)
        provider["configured_spaced"] = [
            " ".join(f[i : i + 4] for i in range(0, len(f), 4)) for f in provider["configured"]
        ]
    return keys


@router.post("/settings/sources/{name}/csaf-keys/{provider}/accept")
async def csaf_key_accept(
    request: Request,
    principal: AdminP,
    name: str,
    provider: str,
    fingerprint: Annotated[str, Form()],
) -> Response:
    await api.administered_source(request, name, principal)
    body = csaf_keys_api.AcceptKey(fingerprint=fingerprint)
    await csaf_keys_api.accept_key(request, principal, name, provider, body)
    return RedirectResponse(f"/settings/sources/{quote(name)}#keys", status_code=303)


@router.post("/settings/sources/{name}/csaf-keys/{provider}/forget")
async def csaf_key_forget(
    request: Request, principal: AdminP, name: str, provider: str
) -> Response:
    await api.administered_source(request, name, principal)
    await csaf_keys_api.forget_keys(request, principal, name, provider)
    return RedirectResponse(f"/settings/sources/{quote(name)}#keys", status_code=303)


@router.get("/settings/sources/{name}/check")
async def source_check(request: Request, principal: ReadP, name: str) -> Response:
    """The live onboarding check as a fragment; it polls itself while waiting."""
    row = await _source_row(request, name, principal)
    return render(
        request,
        "_check.html",
        {"check": await _check(request, row), "name": name, "csrf_token": principal.csrf_secret},
    )


# --- admin actions ---------------------------------------------------------------------------


@router.post("/settings/sources/{name}/credentials/{option}")
async def change_credential(
    request: Request, principal: AdminP, name: str, option: str
) -> Response:
    """Replace or clear one credential from the source page (ADR 0020)."""
    await api.administered_source(request, name, principal)
    form = await request.form()
    registry = get_runtime(request).registry
    try:
        if form.get("clear") is not None:
            await registry.clear_credential(name, option, principal.user_id)
        else:
            value = str(form.get("value") or "").strip()
            if not value:
                raise HTTPException(422, _("Enter the new value, or use Remove."))
            await registry.set_credential(name, option, value, principal.user_id)
    except SourceError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return RedirectResponse(f"/settings/sources/{quote(name)}#credentials", status_code=303)


@router.post("/settings/sources/{name}/fetch")
async def fetch_now(request: Request, principal: AdminP, name: str) -> Response:
    """ "Fetch now": read the source without waiting for its interval."""
    await api.administered_source(request, name, principal)
    try:
        await api.start_fetch(request, name, principal)
    except api.FetchRefused:
        return RedirectResponse(f"/settings/sources/{quote(name)}?fetch=refused#working", 303)
    at = int(datetime.now(UTC).timestamp() * 1000)  # ms: a read just before is not it
    return RedirectResponse(f"/settings/sources/{quote(name)}?fetch=requested&at={at}#working", 303)


@router.post("/settings/sources/{name}/liveness-warning")
async def change_liveness_warning(request: Request, principal: AdminP, name: str) -> Response:
    """Warn, or not, that only events show this source is alive (ADR 0050)."""
    await api.administered_source(request, name, principal)
    row = await _source_row(request, name, principal)
    if row.origin != "runtime":
        raise HTTPException(409, "configured in the YAML; change it there")
    form = await request.form()
    warn = str(form.get("warn") or "") == "1"
    try:
        await get_runtime(request).registry.update(
            name, {"liveness_warning": warn}, principal.user_id
        )
    except SourceError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return RedirectResponse(f"/settings/sources/{quote(name)}", status_code=303)


@router.post("/settings/sources/{name}/senders")
async def change_senders(request: Request, principal: AdminP, name: str) -> Response:
    """The devices allowed to send to a syslog source created here (ADR 0032)."""
    await api.administered_source(request, name, principal)
    row = await _source_row(request, name, principal)
    if row.mode != "syslog" or row.origin != "runtime":
        raise HTTPException(409, "only syslog sources created here can change their senders")
    form = await request.form()
    try:
        senders = _senders(form)
    except ValueError as exc:
        return await _source_page(request, principal, name, senders_error=str(exc), v=form)
    try:
        await api.update_source(request, name, {"senders": senders}, principal)
    except HTTPException as exc:  # another source claims a sender, or TLS is off
        return await _source_page(request, principal, name, senders_error=str(exc.detail), v=form)
    return RedirectResponse(f"/settings/sources/{quote(name)}#senders", status_code=303)


_SIZE = re.compile(r"^(\d+)\s*(k|kib|m|mib)?$")
_SIZE_UNITS = {None: 1, "k": 1024, "kib": 1024, "m": 1024 * 1024, "mib": 1024 * 1024}
_FIELD_UNITS = (("d", 86400), ("h", 3600), ("m", 60))

# The settings panel: form field, definition key, applies to push sources only.
SETTINGS_FIELDS = (
    ("expected_freshness", "expected_freshness_s", False),
    ("heartbeat_interval", "heartbeat_interval_s", True),
    ("dedup_window", "dedup_window_s", False),
    ("store_raw", "store_raw", False),
    ("soft_limit_per_min", "soft_limit_per_min", False),
    ("hard_limit_per_min", "hard_limit_per_min", True),
    ("max_body", "max_body_bytes", True),
    ("allowed_ips", "allowed_ips", True),
)


def duration_text(seconds: int | None) -> str:
    """The shortest exact form of a duration for a form field: 300 -> "5m"."""
    if seconds is None:
        return ""
    if seconds == 0:
        return "0"
    for unit, size in _FIELD_UNITS:
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def size_text(size: int) -> str:
    """The shortest exact form of a size: never "1m", which beside a duration reads as a minute."""
    if size % (1024 * 1024) == 0:
        return f"{size // (1024 * 1024)} MiB"
    if size % 1024 == 0:
        return f"{size // 1024} KiB"
    return str(size)


def parse_size(value: str) -> int:
    """Bytes from "2048", "64k" / "64 KiB" or "1m" / "1 MiB"."""
    match = _SIZE.match(value.strip().lower())
    if not match:
        raise ValueError(
            _("invalid size {value!r} (for example 64 KiB or 1 MiB)").format(value=value)
        )
    return int(match.group(1)) * _SIZE_UNITS[match.group(2)]


def _options_view(row: Source, form: Any) -> dict[str, Any] | None:
    """The tool's own options, as the creation form asks them, filled from the definition
    or the input. Credentials are left out: they have their own panel and are never shown."""
    cls = available_plugins().get(row.plugin_type)
    if cls is None or row.status == "retired":
        return None
    fields, _complex = option_fields(cls.options_model.model_json_schema())
    shown = [f for f in fields if not f["file"]]
    keys, needed = complex_options(cls.options_model.model_json_schema())
    if not shown and not keys:
        return None
    current = dict((row.definition or {}).get("options") or {})
    if form is not None:
        values = {k: str(v) for k, v in form.items() if k != "csrf_token"}
    else:
        values = {}
        for f in shown:
            if f["key"] not in current:
                continue
            value = current[f["key"]]
            if f["kind"] == "boolean":
                if value:
                    values[f"opt_{f['key']}"] = "on"
            elif value is not None:
                values[f"opt_{f['key']}"] = str(value)
        extra = {k: current[k] for k in keys if k in current}
        if extra:
            values["options_json"] = json.dumps(extra, indent=2, sort_keys=True)
        if not values:
            values["_"] = ""  # filled from the definition, not a new form: no defaults ticked
    facts = [
        (f["key"], current.get(f["key"]))
        for f in shown
        if f["key"] in current and current.get(f["key"]) is not None
    ] + [(k, json.dumps(current[k], sort_keys=True)) for k in keys if k in current]
    return {
        "main": [f for f in shown if not f["advanced"]],
        "advanced": [f for f in shown if f["advanced"]],
        "complex": bool(keys),
        "complex_keys": keys,
        "complex_needed": needed,
        "current": values,
        "facts": facts,
        "has_credentials": any(f["file"] for f in fields),
    }


def _settings_view(row: Source, form: Any) -> dict[str, Any] | None:
    """The settings panel of a source, filled from the definition or the input."""
    if row.status == "retired":
        return None
    d = row.definition or {}
    push = row.mode == "push"
    if form is not None:
        values = {field: str(form.get(field) or "") for field, _key, _p in SETTINGS_FIELDS}
        enabled = bool(form.get("enabled"))
    else:
        raw = d.get("store_raw")
        values = {
            "expected_freshness": duration_text(d.get("expected_freshness_s")),
            "heartbeat_interval": duration_text(d.get("heartbeat_interval_s")),
            "dedup_window": duration_text(int(d.get("dedup_window_s", 300))),
            "store_raw": "default" if raw is None else ("on" if raw else "off"),
            "soft_limit_per_min": str(d.get("soft_limit_per_min", 600)),
            "hard_limit_per_min": str(d.get("hard_limit_per_min", 120)),
            "max_body": size_text(int(d.get("max_body_bytes", 1024 * 1024))),
            "allowed_ips": "\n".join(str(a) for a in d.get("allowed_ips") or []),
        }
        enabled = bool(d.get("enabled", True))
    shown = [(f, k) for f, k, push_only in SETTINGS_FIELDS if push or not push_only]
    return {
        "current": values,
        "enabled": enabled,
        "fields": [f for f, _k in shown],
        "config_keys": {f: k for f, k in shown},
        "plugin_freshness": views.ago_seconds(row.expected_freshness_s),
    }


def _settings_patch(form: Any, push: bool) -> dict[str, Any]:
    """The definition patch from the settings form; ValueError names the first wrong field."""

    def text(field: str) -> str:
        return str(form.get(field) or "").strip()

    def whole(field: str, key: str) -> int:
        try:
            return int(text(field))
        except ValueError:
            raise ValueError(_("{key}: a whole number is needed").format(key=key)) from None

    def duration(field: str, key: str) -> int | None:
        value = text(field)
        if not value:
            return None
        try:
            return parse_duration(value)
        except ValueError as exc:
            raise ValueError(f"{key}: {exc}") from None

    raw = text("store_raw")
    patch: dict[str, Any] = {
        "enabled": bool(form.get("enabled")),
        "expected_freshness_s": duration("expected_freshness", "expected_freshness_s"),
        "dedup_window_s": duration("dedup_window", "dedup_window_s") or 0,
        "store_raw": None if raw in ("", "default") else raw == "on",
        "soft_limit_per_min": whole("soft_limit_per_min", "soft_limit_per_min"),
    }
    if push:
        try:
            size = parse_size(text("max_body"))
        except ValueError as exc:
            raise ValueError(f"max_body_bytes: {exc}") from None
        patch |= {
            "heartbeat_interval_s": duration("heartbeat_interval", "heartbeat_interval_s"),
            "hard_limit_per_min": whole("hard_limit_per_min", "hard_limit_per_min"),
            "max_body_bytes": size,
            "allowed_ips": [
                line.strip() for line in text("allowed_ips").splitlines() if line.strip()
            ],
        }
    return patch


@router.post("/settings/sources/{name}/settings")
async def change_settings(request: Request, principal: AdminP, name: str) -> Response:
    """How seetact treats a source created here: pause, freshness, heartbeats, limits."""
    await api.administered_source(request, name, principal)
    row = await _source_row(request, name, principal)
    if row.origin != "runtime":
        raise HTTPException(409, "configured in the YAML; change it there")
    form = await request.form()
    try:
        patch = _settings_patch(form, row.mode == "push")
        await get_runtime(request).registry.update(
            name, patch, principal.user_id, str(form.get("revision") or "") or None
        )
    except ValueError as exc:
        return await _source_page(request, principal, name, settings_error=str(exc), v=form)
    except SourceError as exc:
        if exc.status == 412:
            message = _(
                "The source changed since you opened this page. "
                "Reload it and make the change again."
            )
        elif exc.status == 422:
            message = str(exc)
        else:
            raise HTTPException(exc.status, str(exc)) from None
        return await _source_page(request, principal, name, settings_error=message, v=form)
    return RedirectResponse(f"/settings/sources/{quote(name)}#settings", status_code=303)


@router.post("/settings/sources/{name}/options")
async def change_options(request: Request, principal: AdminP, name: str) -> Response:
    """The tool's own options of a source created here, as the creation form sets them.
    Stored credentials are kept; the source restarts and reads again with the new options."""
    await api.administered_source(request, name, principal)
    row = await _source_row(request, name, principal)
    if row.origin != "runtime":
        raise HTTPException(409, "configured in the YAML; change it there")
    cls = available_plugins().get(row.plugin_type)
    if cls is None:
        raise HTTPException(404, "plugin not found")
    form = await request.form()
    fields, complex_ = option_fields(cls.options_model.model_json_schema())
    shown = [f for f in fields if not f["file"]]
    current = dict((row.definition or {}).get("options") or {})
    try:
        options = _form_body(form, shown, complex_, row.mode)["options"]
        for f in fields:  # a credential is changed in its own panel, never here
            if f["file"] and current.get(f["key"]) is not None:
                options[f["key"]] = current[f["key"]]
        await get_runtime(request).registry.update(
            name, {"options": options}, principal.user_id, str(form.get("revision") or "") or None
        )
    except ValueError as exc:
        return await _source_page(request, principal, name, options_error=str(exc), v=form)
    except SourceError as exc:
        if exc.status == 412:
            message = _(
                "The source changed since you opened this page. "
                "Reload it and make the change again."
            )
        elif exc.status == 422:
            message = _readable(str(exc), fields)
        else:
            raise HTTPException(exc.status, str(exc)) from None
        return await _source_page(request, principal, name, options_error=message, v=form)
    return RedirectResponse(f"/settings/sources/{quote(name)}#options", status_code=303)


def _setup_view(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for i, step in enumerate(steps):
        content = step["content"]
        out.append(
            {
                **step,
                "id": f"step-{i}",
                "download": "data:text/plain;charset=utf-8," + quote(content),
                "filename": step.get("filename") or f"step-{i + 1}.txt",
            }
        )
    return out


async def _setup_page(
    request: Request, principal: Principal, name: str, data: dict[str, Any], rotated: bool
) -> Response:
    row = await _source_row(request, name, principal)
    response = render(
        request,
        "source_setup.html",
        await page_ctx(
            request,
            principal,
            name=name,
            token=data.get("token"),
            steps=_setup_view(data.get("setup") or []),
            mode=row.mode,
            rotated=rotated,
            public_url_set=bool(get_runtime(request).settings.server.public_url),
            tls=get_runtime(request).tls,
            browser_host=request.url.hostname,
            check=await _check(request, row),
        ),
    )
    return _no_store(response)


@router.post("/settings/sources/{name}/rotate")
async def rotate(request: Request, principal: AdminP, name: str) -> Response:
    await api.administered_source(request, name, principal)
    form = await request.form()
    token_id = str(form.get("token_id") or "") or None
    body = api.IngestTokenRotate(token_id=token_id)
    response = await api.rotate_ingest_token_route(request, name, body, principal)
    if response.status_code != 201:
        raise HTTPException(response.status_code, _json(response).get("detail", "rotation failed"))
    return await _setup_page(request, principal, name, _json(response), rotated=True)


@router.post("/settings/sources/{name}/tokens/{token_id}/revoke")
async def revoke(request: Request, principal: AdminP, name: str, token_id: str) -> Response:
    await api.administered_source(request, name, principal)
    await api.revoke_ingest_token(request, name, token_id, principal)
    return RedirectResponse(f"/settings/sources/{quote(name)}", status_code=303)


@router.post("/settings/sources/{name}/retire")
async def retire(request: Request, principal: AdminP, name: str) -> Response:
    await api.administered_source(request, name, principal)
    await api.retire_source(request, name, principal)
    return RedirectResponse("/settings/sources", status_code=303)


@router.post("/settings/sources/{name}/restore")
async def restore(request: Request, principal: AdminP, name: str) -> Response:
    await api.administered_source(request, name, principal)
    await api.restore_source(request, name, principal)
    return RedirectResponse(f"/settings/sources/{quote(name)}", status_code=303)


# --- the wizard ------------------------------------------------------------------------------


def _branches(schema: dict[str, Any]) -> list[dict[str, Any]]:
    """The schema and its non-null ``anyOf`` branches (``X | None``)."""
    return [schema, *(o for o in schema.get("anyOf", []) if o.get("type") != "null")]


def _scalar_type(schema: dict[str, Any]) -> str | None:
    """'string', 'integer', 'number' or 'boolean' when the option is a plain value."""
    if "type" in schema:
        t = schema["type"]
        return t if t in ("string", "integer", "number", "boolean") else None
    if "enum" in schema:
        return "string"
    options = [o for o in schema.get("anyOf", []) if o.get("type") != "null"]
    if len(options) == 1 and ("type" in options[0] or "enum" in options[0]):
        return _scalar_type(options[0])
    return None


# the unit an option's name ends with, shown beside its number
_UNITS = (("_days", "days"), ("_min", "minutes"), ("_h", "hours"), ("_s", "seconds"))


def unit_label(unit: str) -> str:
    return {
        "days": _("days"),
        "minutes": _("minutes"),
        "hours": _("hours"),
        "seconds": _("seconds"),
    }[unit]


def _first(branches: list[dict[str, Any]], key: str) -> Any:
    return next((b[key] for b in branches if key in b), None)


def option_fields(schema: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """Form fields for plain options; ``True`` when some option needs JSON instead.

    Needed options (required, credentials, or marked ``MAIN``) come first in the form;
    the others are tuning, folded under "Advanced options"."""
    fields, complex_ = [], False
    required = set(schema.get("required") or [])
    for key, prop in (schema.get("properties") or {}).items():
        kind = _scalar_type(prop)
        if kind is None:
            complex_ = True
            continue
        branches = _branches(prop)
        is_file = any(b.get(FILE_REF_KEY) for b in branches)
        offline = any(b.get(OFFLINE_KEY) for b in branches)
        unit = next((u for suffix, u in _UNITS if key.endswith(suffix)), None)
        fields.append(
            {
                "key": key,
                "label": prop.get("title") or key,
                "help": prop.get("description"),
                "kind": kind,
                "default": prop.get("default"),
                "required": key in required,
                "file": is_file,
                "offline": offline,
                "choices": _first(branches, "enum"),
                # a choice asked in words: label and consequence per value
                "choice_words": prop.get(CHOICES_KEY),
                "min": _first(branches, "minimum"),
                "max": _first(branches, "maximum"),
                "step": "any" if kind == "number" else None,
                "unit": unit if kind in ("integer", "number") else None,
                "unit_text": unit_label(unit) if unit and kind in ("integer", "number") else None,
                "wide": kind == "string" and "url" in key,
                "advanced": not (
                    key in required or (is_file and not offline) or prop.get(MAIN_KEY)
                ),
            }
        )
    return fields, complex_


_OPTION_REF = re.compile(r"\boptions\.([a-z_][a-z0-9_]*)")


def _readable(detail: str, fields: list[dict[str, Any]]) -> str:
    """An API error with each ``options.<key>`` named by the label the form shows."""
    labels = {f["key"]: _(f["label"]) for f in fields}
    return _OPTION_REF.sub(lambda m: labels.get(m.group(1), m.group(1)), detail)


def complex_options(schema: dict[str, Any]) -> tuple[list[str], bool]:
    """The options only the JSON box can set, and whether one of them is needed."""
    props = schema.get("properties") or {}
    keys = [k for k, p in props.items() if _scalar_type(p) is None]
    needed = any(k in (schema.get("required") or []) or props[k].get(MAIN_KEY) for k in keys)
    return keys, needed


def _plugin_choices() -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for name, cls in available_plugins().items():
        groups.setdefault(cls.source_class, []).append(
            {
                "name": name,
                "title": cls.title or name,
                "summary": cls.summary,
                "tagline": cls.tagline or cls.summary,
                "mode": cls.mode,
                # what the search box matches, in lower case
                "search": "|".join((name, cls.title or name, cls.tagline)).lower(),
            }
        )
    order = {k: i for i, k in enumerate(CLASS_ORDER)}
    return [
        {
            "klass": k,
            "label": class_label(k),
            "info": CLASS_INFO.get(k),
            "count": len(v),
            "plugins": sorted(v, key=lambda p: p["title"].lower()),
        }
        for k, v in sorted(groups.items(), key=lambda kv: order.get(kv[0], 99))
    ]


async def _wizard(
    request: Request,
    principal: Principal,
    plugin: str | None,
    values: dict[str, Any] | None = None,
    error: str | None = None,
    status_code: int = 200,
    preselect: str | None = None,
    tried: dict[str, Any] | None = None,
) -> Response:
    plugins = available_plugins()
    if plugin is not None and plugin not in plugins:
        raise HTTPException(404, "plugin not found")
    groups = _plugin_choices()
    if preselect not in {g["klass"] for g in groups}:
        preselect = None  # an unknown category shows every tool
    ctx: dict[str, Any] = {
        "groups": groups,
        "plugin": None,
        "error": error,
        "preselect": preselect,
    }
    if plugin is not None:
        cls = plugins[plugin]
        schema = cls.options_model.model_json_schema()
        fields, complex_ = option_fields(schema)
        complex_keys, complex_needed = complex_options(schema)
        ctx.update(
            plugin={
                "name": plugin,
                "title": cls.title or plugin,
                "summary": cls.summary,
                "mode": cls.mode,
                "klass": class_label(cls.source_class),
            },
            main=[f for f in fields if not f["advanced"] and not f["offline"]],
            advanced=[f for f in fields if f["advanced"] and not f["offline"]],
            offline=[f for f in fields if f["offline"] and f["file"]],
            complex=complex_,
            complex_keys=complex_keys,
            complex_needed=complex_needed,
            sites=list(visible_sites(get_runtime(request), principal, "admin")),
            v=values or {},
            tls_enabled=get_runtime(request).settings.syslog.tls_port is not None,
            can_try=plugin in TRYABLE,
            tried=tried,
        )
    response = render(request, "source_new.html", await page_ctx(request, principal, **ctx))
    response.status_code = status_code
    return response


_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")


def _lines(form: Any, key: str) -> list[str]:
    return [line.strip() for line in str(form.get(key) or "").splitlines() if line.strip()]


def _senders(form: Any) -> dict[str, list[str]]:
    """The devices allowed to send to a syslog source (ADR 0032), checked here so the
    wizard can answer in plain sentences; the API checks the same again."""
    addresses = []
    for line in _lines(form, "sender_addresses"):
        try:
            addresses.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            raise ValueError(
                _("{value} is not an address or a network.").format(value=line)
            ) from None
    certs = []
    for line in _lines(form, "sender_certs"):
        fp = line.replace(":", "").replace(" ", "").lower()
        if not _FINGERPRINT.match(fp):
            raise ValueError(
                _(
                    "A certificate fingerprint is the SHA-256 of the certificate: "
                    "64 hexadecimal characters."
                )
            )
        certs.append(fp)
    if not addresses and not certs:
        raise ValueError(
            _(
                "Enter the address of at least one device that sends its logs, or the "
                "fingerprint of its TLS client certificate."
            )
        )
    public = public_senders(addresses)
    if public and not certs:
        raise ValueError(
            _(
                "{networks} is not a private network. A device identified by its address "
                "must be in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, "
                "fc00::/7, link-local or loopback. Any other address, the documentation "
                "ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 included, must "
                "send over TLS: add the fingerprint of its client certificate."
            ).format(networks=", ".join(public))
        )
    return {"addresses": [str(a) for a in addresses], "cert_sha256": certs}


def _form_body(
    form: Any, fields: list[dict[str, Any]], complex_: bool, mode: str = "push"
) -> dict[str, Any]:
    """The API body from the wizard form; raises ValueError with a sentence."""
    options: dict[str, Any] = {}
    if complex_:
        raw = str(form.get("options_json") or "").strip()
        if raw:
            try:
                options = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    _("Options are not valid JSON: {error}").format(error=exc.msg)
                ) from None
            if not isinstance(options, dict):
                raise ValueError(_("Options must be a JSON object."))
    secrets_given: dict[str, str] = {}
    for f in fields:
        raw = form.get(f"opt_{f['key']}")
        if f["file"]:  # a credential: stored encrypted, never an option (ADR 0020)
            if str(raw or "").strip():
                secrets_given[f["key"]] = str(raw).strip()
            continue
        if f["kind"] == "boolean":
            options[f["key"]] = raw is not None
            continue
        text = str(raw or "").strip()
        if not text:
            continue
        if f["kind"] == "integer":
            try:
                options[f["key"]] = int(text)
            except ValueError:
                raise ValueError(
                    _("{label} must be a whole number.").format(label=f["label"])
                ) from None
        elif f["kind"] == "number":
            try:
                options[f["key"]] = float(text)
            except ValueError:
                raise ValueError(_("{label} must be a number.").format(label=f["label"])) from None
        else:
            options[f["key"]] = text
    body: dict[str, Any] = {
        "name": str(form.get("name") or "").strip(),
        "site": str(form.get("site") or "default"),
        "plugin": str(form.get("plugin") or ""),
        "options": options,
    }
    if secrets_given:
        body["credentials"] = secrets_given
    if mode == "syslog":
        body["senders"] = _senders(form)
    else:
        body["allowed_ips"] = _lines(form, "allowed_ips")
    return body
