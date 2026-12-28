# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""``GET /metrics``: the level, confidence and health in the Prometheus text format (ADR 0028).

For the monitoring systems MSPs already run (Prometheus/Grafana, Zabbix,
Checkmk, PRTG). Scope ``read`` (ADR 0015): scrape with a read-only token as a
bearer token. No client library: the text format (version 0.0.4) is written here.

Silence is not safety: a site without engine state reports confidence
``unknown``, and each source exports its freshness and the age of its last
event, so a monitoring system can alert on silence as well as on the level.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import select

from teufelsberg import __version__
from teufelsberg.auth.scopes import Forbidden, Principal, require_scope
from teufelsberg.db.models import Site, SiteState, Source
from teufelsberg.notify.outbox import status as notify_status
from teufelsberg.runtime import get_runtime

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
CONFIDENCE_STATES = ("ok", "degraded", "unknown")
SOURCE_STATES = ("pending", "ok", "stale", "error", "disabled")


def label_value(value: object) -> str:
    """Escape a label value as the text format requires."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _labels(labels: dict[str, object]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{label_value(v)}"' for k, v in labels.items())
    return "{" + inner + "}"


def _ts(value: datetime | None) -> float | None:
    return None if value is None else value.timestamp()


class Exposition:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def family(
        self,
        name: str,
        kind: str,
        help_text: str,
        samples: Iterable[tuple[dict[str, object], float | None]],
    ) -> None:
        rows = [(labels, value) for labels, value in samples if value is not None]
        self.lines.append(f"# HELP {name} {help_text}")
        self.lines.append(f"# TYPE {name} {kind}")
        for labels, value in rows:
            assert value is not None
            self.lines.append(f"{name}{_labels(labels)} {_number(value)}")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def _number(value: float) -> str:
    if float(value).is_integer():
        return str(int(value))
    return repr(float(value))


@router.get("/metrics", response_class=PlainTextResponse)
async def metrics(request: Request, p: ReadP) -> PlainTextResponse:
    """Prometheus metrics of the whole instance: for readers of every site (ADR 0062)."""
    if not p.every_site:
        raise Forbidden("the metrics cover every site: a reader of every site is required")
    runtime = get_runtime(request)
    async with runtime.sessionmaker() as s:
        sites = {site.id: site.name for site in await s.scalars(select(Site))}
        states = {st.site_id: st for st in await s.scalars(select(SiteState))}
        sources = [
            src
            for src in await s.scalars(
                select(Source).where(Source.managed()).order_by(Source.config_ref)
            )
            if src.status != "retired"
        ]
        channels = await notify_status(s, runtime.channels)
    out = Exposition()
    out.family(
        "teufelsberg_info",
        "gauge",
        "seetact version and mode; always 1.",
        [
            (
                {
                    "version": __version__,
                    "mode": "acting" if runtime.actuators.acting() else "observe-only",
                },
                1,
            )
        ],
    )
    ordered = sorted(sites.items(), key=lambda kv: kv[1])
    out.family(
        "teufelsberg_alert_level",
        "gauge",
        "Current alert level (1-5) per site; absent until the engine has computed one.",
        [({"site": name}, states[sid].level if sid in states else None) for sid, name in ordered],
    )
    out.family(
        "teufelsberg_confidence",
        "gauge",
        "1 for the current confidence state of the site (ok, degraded, unknown), 0 otherwise.",
        [
            (
                {"site": name, "state": state},
                1 if (states[sid].confidence if sid in states else "unknown") == state else 0,
            )
            for sid, name in ordered
            for state in CONFIDENCE_STATES
        ],
    )
    out.family(
        "teufelsberg_calibrating",
        "gauge",
        "1 while the site is in its population period after the first start.",
        [
            ({"site": name}, int(states[sid].calibrating) if sid in states else None)
            for sid, name in ordered
        ],
    )
    out.family(
        "teufelsberg_acknowledgement_pending",
        "gauge",
        "1 while level 5 waits for a person's acknowledgement.",
        [
            ({"site": name}, int(states[sid].acknowledgement_pending) if sid in states else None)
            for sid, name in ordered
        ],
    )
    out.family(
        "teufelsberg_engine_updated_timestamp_seconds",
        "gauge",
        "When the engine last updated the site's state (Unix time).",
        [
            ({"site": name}, _ts(states[sid].updated_at) if sid in states else None)
            for sid, name in ordered
        ],
    )

    def src_labels(src: Source) -> dict[str, object]:
        return {
            "site": sites.get(src.site_id, src.site_id),
            "source": src.config_ref,
            "plugin": src.plugin_type,
        }

    out.family(
        "teufelsberg_source_status",
        "gauge",
        "1 for the current status of the source (pending, ok, stale, error, disabled), else 0.",
        [
            ({**src_labels(src), "status": state}, 1 if src.status == state else 0)
            for src in sources
            for state in SOURCE_STATES
        ],
    )
    out.family(
        "teufelsberg_source_expected_freshness_seconds",
        "gauge",
        "Maximum silence before the source counts as stale.",
        [(src_labels(src), src.expected_freshness_s) for src in sources],
    )
    out.family(
        "teufelsberg_source_last_event_timestamp_seconds",
        "gauge",
        "When the source last delivered an event (Unix time); absent if never.",
        [(src_labels(src), _ts(src.last_event_at)) for src in sources],
    )
    out.family(
        "teufelsberg_source_last_success_timestamp_seconds",
        "gauge",
        "When the source last reported successfully (Unix time); absent if never.",
        [(src_labels(src), _ts(src.last_success_at)) for src in sources],
    )
    out.family(
        "teufelsberg_notifications_pending",
        "gauge",
        "Notifications waiting for delivery, per channel.",
        [({"channel": c["name"]}, c["pending"]) for c in channels],
    )
    out.family(
        "teufelsberg_notifications_failed",
        "gauge",
        "Notifications abandoned after 24 hours of failed delivery and still kept, per channel.",
        [({"channel": c["name"]}, c["failed"]) for c in channels],
    )
    out.family(
        "teufelsberg_notification_last_delivered_timestamp_seconds",
        "gauge",
        "When the channel last delivered a notification (Unix time); absent if never.",
        [
            (
                {"channel": c["name"]},
                datetime.fromisoformat(c["last_delivered_at"]).timestamp()
                if c["last_delivered_at"]
                else None,
            )
            for c in channels
        ],
    )
    listener = getattr(runtime, "syslog", None)
    if listener is not None and listener.running:
        stats = listener.stats
        out.family(
            "teufelsberg_syslog_messages_total",
            "counter",
            "Syslog messages received from a known sender, per source (since start).",
            [({"source": name}, float(n)) for name, n in sorted(stats.messages.items())],
        )
        out.family(
            "teufelsberg_syslog_dropped_total",
            "counter",
            "Syslog messages or connections dropped before any parsing (since start).",
            [
                ({"reason": "unknown_sender"}, float(stats.unknown_sender)),
                ({"reason": "ambiguous_sender"}, float(stats.ambiguous_sender)),
                ({"reason": "rate_limited"}, float(stats.rate_limited)),
                ({"reason": "framing_error"}, float(stats.framing_errors)),
                ({"reason": "connection_limit"}, float(stats.connections_refused)),
                ({"reason": "tls_failure"}, float(stats.tls_failures)),
            ],
        )
    return PlainTextResponse(out.text(), media_type=CONTENT_TYPE)
