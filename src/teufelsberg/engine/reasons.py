# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Plain-language sentences for the reason templates of level and confidence changes.

The evidence chain stores the template and its parameters, never the sentence, so
the text can be translated or improved later without touching evidence. Every
sentence is whole, with placeholders (docs/design/ui-ia.md, Internationalization).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from teufelsberg.i18n import _, ngettext

MAX_ITEMS = 5


def _names(values: Any) -> str:
    items = [str(v) for v in (values or [])][:MAX_ITEMS]
    return ", ".join(items) if items else "-"


def _who(p: Mapping[str, Any]) -> str:
    """The person behind a decision: the login resolved by the caller (``who``), or, when
    the account is gone or unknown, a neutral word. Evidence stores only the user id."""
    name = p.get("who")
    return _("user {name}").format(name=name) if name else _("a person")


def trigger_reason(trigger: str) -> str:
    """What fired a direct trigger, as a clause after "because"; an operator's own trigger
    has no words of ours and is named by its id."""
    known = {
        "deception.interaction": _("someone touched a decoy"),
        "seetact.decoy_used": _("someone used a decoy token or account of seetact itself"),
        "deception.decoy_credential": _("someone used a decoy credential"),
        "exposure.own_address_compromised": _("one of your addresses is reported as compromised"),
        "network.c2_connection": _("a device reached a command-and-control server"),
        "exposure.kev_on_public_address": _(
            "a known exploited vulnerability was found on one of your public addresses"
        ),
        "vulnerability.exposed": _(
            "a product you expose to the internet has a known exploited vulnerability"
        ),
        "vulnerability.internal": _("a product you run has a known exploited vulnerability"),
        "network.origin_reached_around_cdn": _("your origin server was reached around the CDN"),
        "identity.signin_from_listed_address": _(
            "someone signed in from an address on an indicator list"
        ),
    }
    return known.get(trigger) or _("the trigger {id} fired").format(id=trigger)


def _why(values: Any) -> str:
    items = [str(v) for v in (values or [])][:MAX_ITEMS]
    return "; ".join(trigger_reason(v) for v in items) or _("a direct trigger fired")


def describe(template: str, params: Mapping[str, Any]) -> str:
    """The sentence for a reason template; unknown templates are named, not guessed."""
    p = dict(params)
    if template == "level.first":
        return _("The level was set to {to} when the engine first started.").format(to=p.get("to"))
    if template == "level.rise.trigger":
        return _("The level rose from {old} to {new} because {why}.").format(
            old=p.get("from"), new=p.get("to"), why=_why(p.get("triggers"))
        )
    if template == "level.rise.score":
        return _(
            "The level rose from {old} to {new} because the risk and evidence scores crossed "
            "the threshold."
        ).format(old=p.get("from"), new=p.get("to"))
    if template == "level.fall.dwell":
        return _(
            "The level fell from {old} to {new} after the scores stayed below the threshold "
            "for the required time."
        ).format(old=p.get("from"), new=p.get("to"))
    if template == "level.fall.dismissed":
        category = {
            "test": _("a test"),
            "false_positive": _("a false positive"),
            "authorized_activity": _("authorized activity"),
        }.get(str(p.get("category")), str(p.get("category")))
        return ngettext(
            "The level fell from {old} to {new} after {who} dismissed {count} event as {category}.",
            "The level fell from {old} to {new} after {who} dismissed {count} events as "
            "{category}.",
            int(p.get("dismissed") or 0),
        ).format(
            old=p.get("from"),
            new=p.get("to"),
            who=_who(p),
            count=p.get("dismissed"),
            category=category,
        )
    if template == "level.fall.acknowledged":
        return _("The level fell from 5 to 4 after {who} acknowledged the incident.").format(
            who=_who(p)
        )
    if template == "confidence.no_fresh_source":
        return _("No source has reported recently, so the level cannot be trusted.")
    if template == "confidence.engine_late":
        return _("The engine is running late, so the level may be out of date.")
    if template == "confidence.correlation_saturated":
        return _(
            "Correlation rules reached their limits ({rules}), so some patterns may be missed."
        ).format(rules=_names(p.get("saturated_rules")))
    if template == "confidence.sources_stale":
        stale = list(p.get("stale") or [])
        return _("{count} of {total} sources are silent: {names}.").format(
            count=len(stale), total=p.get("sources", "?"), names=_names(stale)
        )
    if template == "confidence.all_fresh":
        return _("All sources are reporting.")
    return _("Reason: {template}.").format(template=template)
