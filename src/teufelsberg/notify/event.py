# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The notification event: one neutral document per change, rendered per channel later.

Schema ``teufelsberg.notification/1``. It carries what a person needs to decide
whether to look: site, level, confidence, the reason in plain language, the
triggers and the top contributions. Addresses and usernames are included only
for channels that opt in (ADR 0012, 0028); otherwise they are replaced by null.
Every string that can come from ingested data is truncated here.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from teufelsberg.engine.model import ConfidenceChanged, LevelChanged
from teufelsberg.engine.reasons import describe
from teufelsberg.i18n import _

SCHEMA = "teufelsberg.notification/1"
TOP = 5
MAX_TEXT = 200


def clip(value: Any, limit: int = MAX_TEXT) -> str:
    """A printable, bounded string: control characters become spaces."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _link(public_url: str | None, site: str) -> str | None:
    if not public_url:
        return None
    return f"{public_url.rstrip('/')}/history?site={site}"


def guide_block(
    guide: dict[str, Any] | None, site: str, *, personal: bool, public_url: str | None
) -> dict[str, Any] | None:
    """The guide in a notification (ADR 0043): first steps and roles to call. Contacts are
    personal data of staff: only channels that opt in to personal data receive them."""
    if guide is None:
        return None
    link = None
    if public_url:
        link = f"{public_url.rstrip('/')}/guides/{guide['id']}?site={site}"
    return {
        "id": guide["id"],
        "title": clip(guide["title"], 120),
        "first": [clip(s, 300) for s in guide["first"]],
        "call": [
            {
                "role": r["role"],
                "label": r["label"],
                "contacts": [{k: clip(v, 254) for k, v in c.items() if v} for c in r["contacts"]]
                if personal
                else [],
            }
            for r in guide["call"]
        ],
        "link": link,
    }


def level_event(
    change: LevelChanged,
    site: str,
    confidence: str,
    *,
    personal: bool,
    public_url: str | None,
    who: str | None = None,
    guide: dict[str, Any] | None = None,
) -> dict[str, Any]:
    x = change.explanation
    contributions = []
    for c in x.get("contributions", [])[:TOP]:
        entity = c.get("entity")
        if c.get("entity_personal") and not personal:
            entity = None
        contributions.append(
            {
                "source": clip(c.get("source", ""), 100),
                "class": clip(c.get("class", ""), 40),
                "dimension": c.get("dimension"),
                "entity": None if entity is None else clip(entity, 128),
                "score": round(int(c.get("decayed", 0)) / 1000, 1),
            }
        )
    return {
        "schema": SCHEMA,
        "type": "level_changed",
        "site": site,
        "at": change.at.isoformat(),
        "observe_only": True,
        "level": {"from": change.from_level, "to": change.to_level},
        "confidence": confidence,
        "reason": {
            "template": change.reason_template,
            "text": clip(
                describe(change.reason_template, {**change.reason_params, "who": who}), 500
            ),
        },
        "triggers": [clip(t["id"], 80) for t in x.get("triggers", [])][:TOP],
        "contributions": contributions,
        "link": _link(public_url, site),
        "guide": guide_block(guide, site, personal=personal, public_url=public_url),
    }


def confidence_event(
    change: ConfidenceChanged,
    site: str,
    level: int,
    *,
    public_url: str | None,
    personal: bool = False,
    guide: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "type": "confidence_changed",
        "site": site,
        "at": change.at.isoformat(),
        "observe_only": True,
        "level": {"current": level},
        "confidence": change.to_state,
        "previous_confidence": change.from_state,
        "reason": {
            "template": change.reason_template,
            "text": clip(describe(change.reason_template, change.reason_params), 500),
        },
        "stale_sources": [clip(s, 100) for s in change.reason_params.get("stale", [])][:20],
        "link": _link(public_url, site),
        "guide": guide_block(guide, site, personal=personal, public_url=public_url),
    }


def self_event(
    kind: str,
    sites: list[str],
    at: datetime,
    *,
    event_id: str,
    public_url: str | None,
) -> dict[str, Any]:
    """An action on seetact itself (ADR 0065). Its words are seetact's own; no address or
    name is carried, whatever the channel allows: the event page shows them."""
    from teufelsberg.explain import SELF_TEXT

    what, means = SELF_TEXT.get(kind, ("seetact noticed an action on itself.", ""))
    link = f"{public_url.rstrip('/')}/events/{event_id}" if public_url else None
    return {
        "schema": SCHEMA,
        "type": "self_signal",
        "signal": clip(kind, 80),
        "site": clip(sites[0], 100) if sites else "",
        "sites": [clip(x, 100) for x in sites][:50],
        "at": at.isoformat(),
        "observe_only": True,
        "reason": {"template": kind, "text": clip(f"{_(what)} {_(means)}".strip(), 500)},
        "link": link,
        "guide": None,
    }


def _exception_text(action: str) -> str:
    if action == "added":
        return _(
            "An exception was added: {types} from {actor} on {source} is expected until {until}."
        )
    if action == "renewed":
        return _(
            "An exception was renewed: {types} from {actor} on {source} is expected until {until}."
        )
    if action == "removed":
        return _("An exception was removed: {types} from {actor} on {source} counts again.")
    return _("An exception expired: {types} from {actor} on {source} counts again.")


def exception_event(
    action: str,
    site: str,
    at: datetime,
    *,
    source: str,
    actor: str,
    types: list[str],
    target: str | None,
    expires_at: datetime,
    personal: bool,
    public_url: str | None,
) -> dict[str, Any]:
    """A scoped exception was added, renewed, removed or expired (ADR 0038)."""
    shown = actor if personal else None
    text = _exception_text(action).format(
        types=", ".join(clip(t, 80) for t in types[:5]),
        actor=clip(shown, 64) if shown else _("a known address"),
        source=clip(source, 100),
        until=expires_at.isoformat(),
    )
    return {
        "schema": SCHEMA,
        "type": "exception_changed",
        "site": site,
        "at": at.isoformat(),
        "observe_only": True,
        "exception": {
            "action": action,
            "source": clip(source, 100),
            "actor": None if shown is None else clip(shown, 64),
            "types": [clip(t, 80) for t in types][:20],
            "target": None if target is None else clip(target, 128),
            "expires_at": expires_at.isoformat(),
        },
        "reason": {"template": f"exception.{action}", "text": clip(text, 500)},
        "link": None if not public_url else f"{public_url.rstrip('/')}/settings/exceptions",
    }


def action_event(
    what: str,
    site: str,
    at: datetime,
    *,
    action: str,
    alias: str | None,
    case_id: str,
    auto_at: datetime | None,
    duration_s: int | None,
    public_url: str | None,
) -> dict[str, Any]:
    """seetact acts on its own inside an envelope (ADR 0048): it is about to (``waiting``)
    or it did (``taken``). The target by its alias only; the case page has the rest and
    the undo."""
    from teufelsberg.actions import CATALOGUE

    spec = CATALOGUE.get(action)
    label = _(spec.label) if spec is not None else action
    target = clip(alias or "", 40)
    if what == "taken":
        text = _(
            "seetact did on its own, inside the autonomy a person set for this site: "
            "{action} ({target}) for {hours} h. Undo it on the case if it was wrong."
        ).format(action=label, target=target, hours=max(1, (duration_s or 0) // 3600))
    else:
        text = _(
            "seetact will do on its own at {at}, unless someone decides on the case first: "
            "{action} ({target})."
        ).format(action=label, target=target, at=auto_at.isoformat() if auto_at else "")
    return {
        "schema": SCHEMA,
        "type": "action_taken" if what == "taken" else "action_waiting",
        "site": site,
        "at": at.isoformat(),
        "observe_only": False,
        "action": {
            "id": clip(action, 32),
            "target": target or None,
            "auto_at": auto_at.isoformat() if auto_at else None,
            "duration_s": duration_s,
        },
        "reason": {"template": f"autonomy.{what}", "text": clip(text, 500)},
        "link": f"{public_url.rstrip('/')}/cases/{case_id}" if public_url else None,
        "guide": None,
    }


def sample_event(site: str, at: datetime, public_url: str | None) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "type": "test",
        "site": site,
        "at": at.isoformat(),
        "observe_only": True,
        "reason": {"template": "test", "text": "This is a test notification from seetact."},
        "link": _link(public_url, site),
    }


def reminder_event(
    site: str,
    at: datetime,
    *,
    key: str,
    text: str,
    case_id: str,
    public_url: str | None,
) -> dict[str, Any]:
    """A reminder about a case from a first-party module (ADR 0073), such as a deadline a
    person set in motion. ``key`` names what it is about (``module.kind``); ``text`` is the
    module's own sentence, with no value from ingested data."""
    return {
        "schema": SCHEMA,
        "type": "case_reminder",
        "site": site,
        "at": at.isoformat(),
        "observe_only": True,
        "reminder": {"key": clip(key, 64), "case_id": clip(case_id, 36)},
        "reason": {"template": clip(key, 64), "text": clip(text, 500)},
        "link": f"{public_url.rstrip('/')}/cases/{case_id}" if public_url else None,
        "guide": None,
    }
