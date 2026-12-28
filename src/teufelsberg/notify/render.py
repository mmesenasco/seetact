# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Render a notification event for each channel kind. Pure functions.

Values that may come from ingested data (entities, source names, reasons) are
treated as hostile:
- Teams: Adaptive Card text blocks interpret a Markdown subset, so markup
  characters are backslash-escaped and no untrusted value can form a link.
- Slack: untrusted values only go into ``plain_text`` objects; the fallback
  ``text`` escapes ``&``, ``<`` and ``>`` as Slack requires.
- Email: plain text only; header values have no line breaks (``clip``).
- Generic webhook: JSON, escaped by the encoder; the receiver owns rendering.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from email.message import EmailMessage
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from teufelsberg.i18n import _
from teufelsberg.notify.event import clip

LEVEL_COLOURS = {1: "good", 2: "default", 3: "warning", 4: "attention", 5: "attention"}

_MD = re.compile(r"([\\`*_{}\[\]()#+\-.!|>~<])")


def md(value: Any) -> str:
    """Escape Markdown so an untrusted value renders as text."""
    return _MD.sub(r"\\\1", clip(value))


def slack_escape(value: Any) -> str:
    return clip(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def title(event: dict[str, Any]) -> str:
    site = clip(event["site"], 100)
    if event["type"] == "level_changed":
        lv = event["level"]
        if lv["from"] is None:
            return _("seetact, site {site}: level {new}").format(site=site, new=lv["to"])
        return _("seetact, site {site}: level {old} to {new}").format(
            site=site, old=lv["from"], new=lv["to"]
        )
    if event["type"] == "confidence_changed":
        return _("seetact, site {site}: confidence {state}").format(
            site=site, state=event["confidence"]
        )
    if event["type"] == "weekly_digest":
        if event.get("late"):
            return _("seetact, site {site}: weekly summary (late)").format(site=site)
        return _("seetact, site {site}: weekly summary").format(site=site)
    if event["type"] == "exception_changed":
        return _("seetact, site {site}: an exception changed").format(site=site)
    if event["type"] == "action_taken":
        return _("seetact, site {site}: seetact acted on its own").format(site=site)
    if event["type"] == "action_waiting":
        return _("seetact, site {site}: seetact will act on its own unless you decide").format(
            site=site
        )
    if event["type"] == "case_reminder":
        return _("seetact, site {site}: a reminder on a case").format(site=site)
    if event["type"] == "self_signal":
        return _("seetact: an action on seetact itself ({signal})").format(
            signal=clip(event.get("signal", ""), 80)
        )
    return _("seetact: test notification")


def _level(event: dict[str, Any]) -> int:
    lv = event.get("level") or {}
    return int(lv.get("to") or lv.get("current") or 1)


def when(event: dict[str, Any]) -> str:
    """The event's time as a person reads it: in the site's time zone with UTC beside it
    (17:19 CET (16:19 UTC)), or in UTC when the site has no zone. ``at`` stays UTC."""
    try:
        at = datetime.fromisoformat(str(event["at"]))
    except (KeyError, ValueError):
        return clip(event.get("at", ""), 40)
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    utc = at.astimezone(UTC)
    name = str(event.get("timezone") or "")
    try:
        zone = ZoneInfo(name) if name else None
    except (ZoneInfoNotFoundError, ValueError):
        zone = None
    if zone is None or name == "UTC":
        return f"{utc:%Y-%m-%d %H:%M} UTC"
    local = utc.astimezone(zone)
    abbr = local.tzname() or ""
    if abbr[:1] in "+-":
        abbr = f"UTC{abbr}"
    return f"{local:%Y-%m-%d %H:%M} {abbr} ({utc:%H:%M} UTC)"


def facts(event: dict[str, Any]) -> list[tuple[str, str]]:
    """Label and value pairs shared by every human-readable format."""
    if event["type"] == "self_signal" and len(event.get("sites") or []) > 1:
        out = [(_("Sites"), clip(", ".join(event["sites"]), 300))]
    else:
        out = [(_("Site"), clip(event["site"], 100))]
    if event["type"] in ("level_changed", "confidence_changed"):
        out.append((_("Level"), str(_level(event))))
        out.append((_("Confidence"), clip(event.get("confidence", ""), 20)))
    out.append((_("Time"), when(event)))
    if event.get("observe_only", True):
        out.append((_("Mode"), _("observe-only")))
    else:
        out.append(
            (
                _("Mode"),
                _(
                    "acts on other systems only through actions a person approved or "
                    "allowed in advance"
                ),
            )
        )
    return out


def contribution_lines(event: dict[str, Any]) -> list[str]:
    lines = []
    for c in event.get("contributions", []):
        if c.get("entity"):
            lines.append(
                _("{source} ({cls}) on {entity}: {score}").format(
                    source=clip(c["source"], 100),
                    cls=clip(c["class"], 40),
                    entity=clip(c["entity"], 128),
                    score=c["score"],
                )
            )
        else:
            lines.append(
                _("{source} ({cls}): {score}").format(
                    source=clip(c["source"], 100), cls=clip(c["class"], 40), score=c["score"]
                )
            )
    return lines


def link_label(event: dict[str, Any]) -> str:
    if event["type"] == "weekly_digest":
        return _("Open the report")
    return _("Open in seetact")


def guide_heading(event: dict[str, Any]) -> str | None:
    guide = event.get("guide")
    if not guide:
        return None
    return _("What to do now: {title}").format(title=clip(guide["title"], 120))


def guide_lines(event: dict[str, Any]) -> list[str]:
    """The guide's first steps, whom to call, and the link (ADR 0043)."""
    guide = event.get("guide")
    if not guide:
        return []
    lines = [f"{i}. {clip(step, 300)}" for i, step in enumerate(guide["first"], 1)]
    calls = []
    for r in guide["call"]:
        people = [
            ", ".join(clip(c[k], 254) for k in ("name", "phone", "email") if c.get(k))
            for c in r["contacts"]
        ]
        if people:
            calls.append(
                _("{role}: {people}").format(role=clip(r["label"], 60), people="; ".join(people))
            )
        else:
            calls.append(clip(r["label"], 60))
    if calls:
        lines.append(_("Call: {who}").format(who=" | ".join(calls)))
    if guide.get("link"):
        lines.append(_("The full guide: {link}").format(link=guide["link"]))
    return lines


# --- the weekly digest (ADR 0044) -----------------------------------------------------------


def digest_sections(event: dict[str, Any], *, full: bool) -> list[tuple[str | None, list[str]]]:
    """Headed groups of lines: the opening sentence, the key numbers, what was silent,
    what to look at, and (``full``: email) the findings and patterns."""
    out: list[tuple[str | None, list[str]]] = []
    if event.get("late"):
        out.append((None, [_("This summary is late: seetact was not running when it was due.")]))
    out.append((None, [clip(x, 300) for x in event["highlights"]]))
    if event["silent"]:
        out.append(
            (
                _("What seetact could not see"),
                [
                    _("{name}: silent for {duration}").format(
                        name=clip(x["name"], 100), duration=clip(x["for"], 40)
                    )
                    for x in event["silent"]
                ],
            )
        )
    look = [clip(x, 300) for x in event["look_at"]] or [_("Nothing is waiting for you.")]
    out.append((_("Look at this week"), look))
    if full:
        if event["findings"]:
            out.append((_("Most severe findings"), [clip(x, 400) for x in event["findings"]]))
        if event["patterns"]:
            out.append(
                (_("Patterns seetact recognised"), [clip(x, 300) for x in event["patterns"]])
            )
    return out


def _digest_teams(event: dict[str, Any]) -> list[dict[str, Any]]:
    body: list[dict[str, Any]] = [
        {
            "type": "TextBlock",
            "text": md(title(event)),
            "size": "Large",
            "weight": "Bolder",
            "wrap": True,
        },
        {"type": "TextBlock", "text": md(event["headline"]), "wrap": True},
    ]
    for heading, lines in digest_sections(event, full=False):
        if heading:
            body.append(
                {"type": "TextBlock", "text": md(heading), "weight": "Bolder", "wrap": True}
            )
        body += [{"type": "TextBlock", "text": md(line), "wrap": True} for line in lines]
    return body


def _digest_slack(event: dict[str, Any]) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": _plain(title(event), 150)},
        {"type": "section", "text": _plain(event["headline"])},
    ]
    for heading, lines in digest_sections(event, full=False):
        text = "\n".join([heading, *lines] if heading else lines)
        blocks.append({"type": "section", "text": _plain(text)})
    return blocks


def _digest_email(event: dict[str, Any]) -> list[str]:
    lines = [clip(title(event), 200), "", clip(event["headline"], 500)]
    for heading, group in digest_sections(event, full=True):
        lines.append("")
        if heading:
            lines.append(heading + ":")
            lines += [f"- {x}" for x in group]
        else:
            lines += group
    if event.get("link"):
        lines += ["", _("The printable report of this week: {link}").format(link=event["link"])]
    return lines


def webhook_body(event: dict[str, Any], delivery_id: str) -> bytes:
    doc = {**event, "id": delivery_id}
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode()


def teams_body(event: dict[str, Any]) -> bytes:
    if event["type"] == "weekly_digest":
        return _teams_doc(event, _digest_teams(event))
    body: list[dict[str, Any]] = [
        {
            "type": "TextBlock",
            "text": md(title(event)),
            "size": "Large",
            "weight": "Bolder",
            "wrap": True,
            "color": LEVEL_COLOURS.get(_level(event), "default"),
        },
        {"type": "TextBlock", "text": md(event["reason"]["text"]), "wrap": True},
        {
            "type": "FactSet",
            "facts": [{"title": md(k), "value": md(v)} for k, v in facts(event)],
        },
    ]
    lines = contribution_lines(event)
    if lines:
        body.append({"type": "TextBlock", "text": md(_("Top contributions")), "weight": "Bolder"})
        body += [{"type": "TextBlock", "text": md(line), "wrap": True} for line in lines]
    heading = guide_heading(event)
    if heading:
        body.append({"type": "TextBlock", "text": md(heading), "weight": "Bolder", "wrap": True})
        steps = guide_lines(event)
        body += [{"type": "TextBlock", "text": md(line), "wrap": True} for line in steps]
    return _teams_doc(event, body)


def _teams_doc(event: dict[str, Any], body: list[dict[str, Any]]) -> bytes:
    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
    }
    if event.get("link"):
        card["actions"] = [
            {"type": "Action.OpenUrl", "title": link_label(event), "url": event["link"]}
        ]
    doc = {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": card,
            }
        ],
    }
    return json.dumps(doc, ensure_ascii=False).encode()


def _plain(text: str, limit: int = 3000) -> dict[str, Any]:
    return {"type": "plain_text", "text": clip(text, limit), "emoji": False}


def slack_body(event: dict[str, Any]) -> bytes:
    if event["type"] == "weekly_digest":
        return _slack_doc(event, _digest_slack(event))
    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": _plain(title(event), 150)},
        {"type": "section", "text": _plain(event["reason"]["text"])},
        {
            "type": "section",
            "fields": [_plain(f"{k}: {v}", 2000) for k, v in facts(event)],
        },
    ]
    lines = contribution_lines(event)
    if lines:
        blocks.append({"type": "section", "text": _plain("\n".join(lines))})
    heading = guide_heading(event)
    if heading:
        blocks.append(
            {"type": "section", "text": _plain("\n".join([heading, *guide_lines(event)]))}
        )
    return _slack_doc(event, blocks)


def _slack_doc(event: dict[str, Any], blocks: list[dict[str, Any]]) -> bytes:
    if event.get("link"):
        blocks.append(
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": _plain(link_label(event), 75),
                        "url": event["link"],
                    }
                ],
            }
        )
    doc = {
        "text": slack_escape(f"{title(event)}: {event['reason']['text']}"),
        "blocks": blocks,
    }
    return json.dumps(doc, ensure_ascii=False).encode()


def mode_sentence(event: dict[str, Any]) -> str:
    """The closing line: observe-only, or acting only through approved actions."""
    if event.get("observe_only", True):
        return _("seetact runs in observe-only mode: it changes nothing on your systems.")
    return _(
        "seetact changes your systems only through actions a person approved or allowed in advance."
    )


def email_message(event: dict[str, Any], sender: str, to: list[str]) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = clip(title(event), 200)
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    if event["type"] == "weekly_digest":
        lines = _digest_email(event)
        lines += ["", mode_sentence(event)]
        msg.set_content("\n".join(lines))
        return msg
    lines = [clip(title(event), 200), "", clip(event["reason"]["text"], 500), ""]
    lines += [f"{k}: {v}" for k, v in facts(event)]
    contributions = contribution_lines(event)
    if contributions:
        lines += ["", _("Top contributions:")] + [f"- {line}" for line in contributions]
    if event.get("stale_sources"):
        lines += ["", _("Silent sources: {names}").format(names=", ".join(event["stale_sources"]))]
    heading = guide_heading(event)
    if heading:
        lines += ["", heading, *guide_lines(event)]
    if event.get("link"):
        lines += ["", event["link"]]
    lines += ["", mode_sentence(event)]
    msg.set_content("\n".join(lines))
    return msg
