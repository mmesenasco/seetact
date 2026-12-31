# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The *Assess* panel in words: one line for each question, its details under it.

``weight`` says how a line is read: ``raises`` (it speaks for a real problem),
``unknown`` (seetact cannot tell, and says why) or ``plain``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from teufelsberg.cases import OUTCOMES, STATE_LABELS
from teufelsberg.i18n import _, ngettext
from teufelsberg.web import localtime

Row = dict[str, Any]


def _row(question: str, text: str, weight: str = "plain", **more: Any) -> Row:
    return {"question": question, "text": text, "weight": weight, "lines": [], **more}


def _seen_before(a: Mapping[str, Any], actor: str | None) -> Row:
    title = _("Seen before")
    if not a["actor"]:
        return _row(title, _("These events name no address."), "unknown")
    days, n, cases = a["days"], a["events"], a["cases"]
    if n:
        text = ngettext(
            "{n} earlier event of this address in the last {days} days",
            "{n} earlier events of this address in the last {days} days",
            n,
        ).format(n=n, days=days)
    else:
        text = _("No earlier event of this address in the last {days} days").format(days=days)
    text += (
        ", "
        + ngettext("in {n} earlier case", "in {n} earlier cases", len(cases)).format(n=len(cases))
        if cases
        else ", " + _("in no earlier case")
    )
    lines = [f"{kind}: {count}" for kind, count in a["types"].items()]
    if a["last_at"]:
        lines.append(
            _("First {first}, last {last}.").format(
                first=localtime.stamp_iso(a["first_at"]), last=localtime.stamp_iso(a["last_at"])
            )
        )
    lines.append(
        _("Events are kept for {days} days: what is older is not known.").format(days=days)
    )
    return _row(
        title,
        text,
        "raises" if n or cases else "plain",
        lines=lines,
        cases=[
            {
                **c,
                "state_text": _(STATE_LABELS[c["state"]]),
                "outcome_text": _(OUTCOMES[c["outcome"]]) if c["outcome"] in OUTCOMES else None,
                "at_text": localtime.stamp_iso(c["created_at"]),
            }
            for c in cases
        ],
        events_of=actor if n else None,
    )


def _lists(a: Mapping[str, Any]) -> Row:
    title = _("On indicator lists")
    checked, late = a["checked"], a["not_current"]
    lines = [_("Lists read: {names}.").format(names=", ".join(checked))] if checked else []
    if late:
        lines.append(
            _("Not up to date, so they may not know the address: {names}.").format(
                names=", ".join(late)
            )
        )
    if not a["actor"]:
        return _row(title, _("There is no outside address to look up."), "plain", lines=lines)
    n = a.get("addresses", 1)
    reached = a.get("side") == "peer"
    if reached:  # a device of the site: what was looked up is where it went
        if a.get("not_looked_up"):
            lines.append(
                _("Only the first {n} addresses it reached were looked up.").format(
                    n=n - a["not_looked_up"]
                )
            )
        lines.insert(
            0,
            ngettext(
                "Looked up: the outside address it reached.",
                "Looked up: the {n} outside addresses it reached.",
                n,
            ).format(n=n),
        )
    if a["listed"]:
        names = ", ".join(dict.fromkeys(entry["feed"] for entry in a["listed"]))
        text = (
            _("It reached a command-and-control server listed by {names}")
            if a["c2"] and reached
            else _("It reached an address listed by {names}")
            if reached
            else _("Listed as a command-and-control server by {names}")
            if a["c2"]
            else _("Listed by {names}")
        ).format(names=names)
        since = [
            _("{feed}: since {day}").format(feed=e["feed"], day=e["since"])
            for e in a["listed"]
            if e.get("since")
        ]
        return _row(title, text, "raises", lines=since + lines)
    if not checked:
        return _row(
            title,
            _("Not known: no indicator list is connected"),
            "unknown",
            lines=lines,
            link=("/settings/sources/new", _("Connect a list")),
        )
    text = ngettext("On none of {n} list", "On none of {n} lists", len(checked)).format(
        n=len(checked)
    )
    if reached:
        text = ngettext(
            "The address it reached is on none of {n} list",
            "The address it reached is on none of {n} lists",
            len(checked),
        ).format(n=len(checked))
        if n > 1:
            text = ngettext(
                "The addresses it reached are on none of {n} list",
                "The addresses it reached are on none of {n} lists",
                len(checked),
            ).format(n=len(checked))
    if late or a.get("not_looked_up"):
        if not late:
            return _row(title, text, "unknown", lines=lines)
        return _row(
            title,
            text
            + ", "
            + ngettext("but {n} is not up to date", "but {n} are not up to date", len(late)).format(
                n=len(late)
            ),
            "unknown",
            lines=lines,
        )
    return _row(title, text + ", " + _("all up to date"), lines=lines)


def contacts_text(r: Mapping[str, Any]) -> str:
    """Whose networks the devices reached: several devices on one large provider is what
    a common service looks like, one device alone is not. Said as facts, no verdict."""
    text = ngettext("{n} device in all reached ", "{n} devices in all reached ", r["devices"])
    text += ngettext("{m} listed address", "{m} listed addresses", r["addresses"])
    text = text.format(n=r["devices"], m=r["addresses"])
    if r["networks"]:
        text += ", " + _("of {names}").format(names=", ".join(r["networks"]))
        if r["more_networks"]:
            text += " " + _("and {n} more networks").format(n=r["more_networks"])
    if r["unknown"]:
        text += "; " + ngettext(
            "for {n} the network is not known", "for {n} the network is not known", r["unknown"]
        ).format(n=r["unknown"])
    return text + "."


def _group(a: Mapping[str, Any]) -> Row:
    title = _("Alone or in a group")
    n, near, hours = a["same_kind"], a["same_network"], a["hours"]
    if n and a.get("inside"):
        near = a["same_kind_inside"]
        text = ngettext(
            "{n} other address did the same within {hours} hours",
            "{n} other addresses did the same within {hours} hours",
            n,
        ).format(n=n, hours=hours)
        text += ", " + _("{n} inside your networks").format(n=near)
    elif n:
        text = ngettext(
            "{n} other address did the same within {hours} hours",
            "{n} other addresses did the same within {hours} hours",
            n,
        ).format(n=n, hours=hours)
        text += ", " + (
            _("{n} of its own network").format(n=near) if near else _("none of its own network")
        )
    else:
        text = _("No other address did the same within {hours} hours").format(hours=hours)
    lines = [
        _("{address}: {n} events").format(address=x["address"], n=x["events"])
        + (f", {x['network']}" if x["network"] else "")
        for x in a["addresses"]
    ]
    if n > len(a["addresses"]):
        lines.append(_("and {n} more").format(n=n - len(a["addresses"])))
    if a.get("reached"):
        lines.insert(0, contacts_text(a["reached"]))
    if a["same_target"]:
        lines.append(
            ngettext(
                "{n} more address did something else to the same target.",
                "{n} more addresses did something else to the same target.",
                a["same_target"],
            ).format(n=a["same_target"])
        )
    if a["patterns"]:
        names = ", ".join(p["title"] for p in a["patterns"])
        return _row(
            title,
            _("Part of a pattern: {names}").format(names=names),
            "raises",
            lines=[text + ".", *lines],
        )
    return _row(title, text, lines=lines)


def _concerns(a: Mapping[str, Any]) -> Row:
    title = _("Does it concern you")
    lines: list[str] = []
    matched: list[str] = []
    for c in a["cves"]:
        names = [f"{p['vendor']} {p['product']}" for p in c["matched_products"]]
        if names:
            matched.append(_("{cve} matches {names}").format(cve=c["cve"], names=", ".join(names)))
        if c.get("epss"):
            lines.append(
                _("{cve}: exploited in the next 30 days with a likelihood of {p}% (EPSS).").format(
                    cve=c["cve"], p=f"{c['epss']['score'] * 100:.1f}"
                )
            )
    for t in a["targets"]:
        if t.get("device") and t["device"] != t["target"]:
            t = {**t, "target": f"{t['device']} ({t['target']})"}
        if t.get("served_by"):
            lines.append(
                _("{device} serves {site} from behind it.").format(
                    device=", ".join(t["served_by"]), site=t["target"]
                )
            )
        if t.get("known"):
            lines.append(
                _("{target}: in the inventory, criticality {c}.").format(
                    target=t["target"], c=t["criticality"]
                )
            )
        elif t.get("site_domain"):
            lines.append(_("{target}: one of your domains.").format(target=t["target"]))
        else:
            lines.append(_("{target}: not in the inventory.").format(target=t["target"]))
    seen = a["exposure"]
    if seen.get("exposure_check") and seen.get("services") is not None:
        lines.append(
            _("Open to the internet, as the exposure check saw them: {services}.").format(
                services=", ".join(seen["services"]) or _("nothing")
            )
        )
    elif not seen.get("exposure_check"):
        lines.append(_("What you expose to the internet is not known: no exposure check."))
    if matched:
        return _row(title, "; ".join(matched), "raises", lines=lines)
    rules = a.get("rules") or []
    lines += [_("The rule that matched: {rule}").format(rule=rule) for rule in rules]
    by_name = [
        f"{p['vendor']} {p['product']}" for p in a.get("named") or [] if p["by"] == "product"
    ]
    if by_name:
        return _row(
            title,
            _("The rule names {names}, which you declared").format(names=", ".join(by_name)),
            "raises",
            lines=lines,
        )
    by_maker = [f"{p['vendor']} {p['product']}" for p in a.get("named") or []]
    if by_maker:
        return _row(
            title,
            _(
                "The rule names the maker of {names}, which you declared: check whether it "
                "means that product"
            ).format(names=", ".join(by_maker)),
            "unknown",
            lines=lines,
        )
    cves = ", ".join(c["cve"] for c in a["cves"])
    declare = ("/settings/inventory", _("Declare what you run"))
    if not a["products"]:
        return _row(
            title,
            _("Not known: no product is declared, so {what} cannot be compared").format(
                what=cves or _("the attack")
            ),
            "unknown",
            lines=lines,
            link=declare,
        )
    if not cves and rules:
        return _row(
            title,
            ngettext(
                "The rule names no known vulnerability, and not your {n} declared product",
                "The rule names no known vulnerability, and none of your {n} declared products",
                a["products"],
            ).format(n=a["products"]),
            lines=[*lines, _("A product you run and did not declare is not compared.")],
            link=declare,
        )
    if not cves:
        return _row(
            title, _("These events name no known vulnerability to compare"), "plain", lines=lines
        )
    return _row(
        title,
        ngettext(
            "{cves} matches none of your {n} declared product",
            "{cves} matches none of your {n} declared products",
            a["products"],
        ).format(cves=cves, n=a["products"]),
        lines=[*lines, _("A product you run and did not declare is not compared.")],
        link=declare,
    )


def snapshot(found: Mapping[str, Any]) -> list[dict[str, str]]:
    """The answers as a person read them, one line each and no detail: counts and names of
    lists, products and patterns, never an address or an earlier case's words."""
    return [{k: str(r[k]) for k in ("question", "text", "weight")} for r in rows(found)]


def rows(found: Mapping[str, Any]) -> list[Row]:
    answers = found["answers"]
    build: dict[str, tuple[str, Callable[[Mapping[str, Any]], Row]]] = {
        "seen_before": (_("Seen before"), lambda a: _seen_before(a, found["actor"])),
        "lists": (_("On indicator lists"), _lists),
        "group": (_("Alone or in a group"), _group),
        "concerns": (_("Does it concern you"), _concerns),
    }
    return [
        _row(title, _("seetact could not work this out: the system log says why"), "unknown")
        if answers[key].get("failed")
        else make(answers[key])
        for key, (title, make) in build.items()
    ]
