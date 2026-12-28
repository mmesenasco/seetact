# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Short explanations shown behind a small (i) beside a page's main items.

One place for every term, so the same word is explained the same way on every page and
can be translated once. Texts are full sentences (docs/design/ui-ia.md), short enough
for a tooltip; anything longer belongs in the documentation.
"""

from __future__ import annotations

import itertools

from teufelsberg.i18n import _

_ids = itertools.count(1)


def entries() -> dict[str, tuple[str, str]]:
    """key -> (the term, as the (i) button names it; the explanation)."""
    return {
        "level": (
            _("the level"),
            _(
                "How much your site needs attention now, from 1 (nothing to do) to 5 "
                "(act now). It rises with what your tools report and falls again only "
                "after a quiet period, so a burst does not come and go unseen."
            ),
        ),
        "confidence": (
            _("confidence"),
            _(
                "How far the level can be trusted. It drops when a source goes silent or "
                "fails: missing data never makes the situation look calmer than it is."
            ),
        ),
        "evidence": (
            _("evidence"),
            _(
                "The record of every level change, confidence change and action, each "
                "entry linked by a hash to the one before. It cannot be edited, and "
                "seetact verify checks that nothing was changed or removed."
            ),
        ),
        "edge-detection": (
            _("edge detection"),
            _(
                "Tools on the machines that face the internet (reverse proxy, web "
                "server, SSH) that recognise attacks there and can ban the address. "
                "seetact reads what they found; it never filters traffic itself."
            ),
        ),
        "cdn": (
            _("CDN"),
            _(
                "A service in front of your website (Cloudflare, for example) that answers "
                "visitors from its own servers and filters attacks before they reach you. "
                "seetact reads what it stopped or let through; it never changes its "
                "settings."
            ),
        ),
        "ids": (
            _("intrusion detection"),
            _(
                "A system that watches a copy of your network traffic and raises an "
                "alert when it matches a known attack."
            ),
        ),
        "correlation": (
            _("correlation"),
            _(
                "Rules that join events from different tools or moments into one "
                "pattern, such as many failed sign-ins followed by a success. A hit "
                "weighs more than the single events."
            ),
        ),
        "ioc": (
            _("indicators of compromise"),
            _(
                "Addresses and networks that threat-intelligence lists know to be "
                "malicious. When one of them appears in your events, the event is "
                "marked and the level takes it into account."
            ),
        ),
        "c2": (
            _("command and control"),
            _(
                "A server an attacker uses to steer machines already infected. A host "
                "of yours contacting one is a strong sign of compromise."
            ),
        ),
        "kev": (
            _("known-exploited vulnerabilities"),
            _(
                "Vulnerabilities that attackers are known to use, from the CISA KEV "
                "catalogue, matched against the products in your inventory."
            ),
        ),
        "geolocation": (
            _("IP geolocation"),
            _(
                "The country and city of an address, looked up in a local copy of "
                "DB-IP Lite when the page is shown, never stored. It locates the "
                "network, not the person, and can be wrong for VPNs and cloud hosts."
            ),
        ),
        "inside": (
            _("has anyone got in"),
            _(
                "Signs inside your network in the last 24 hours, by machine: one that "
                "contacts a command server, malware, a decoy touched from inside, a "
                "sign-in that should not have worked, a pattern of these. No sign is what "
                "your tools report, not proof."
            ),
        ),
        "to-look-at": (
            _("to look at"),
            _(
                "Addresses whose attempts have to do with your site (a weakness you are "
                "known to have, a decoy, many tries on one sign-in), or that seetact "
                "cannot place and nothing stopped."
            ),
        ),
        "knocking": (
            _("addresses knocking"),
            _(
                "Outside addresses that tried something, with no sign of an effect. Every "
                "address on the internet gets this all day, and a new tool sees more of "
                "it: it is not a measure of danger."
            ),
        ),
        "decoy": (
            _("decoys"),
            _(
                "Fake services that nobody has a reason to use. Any login or probe on "
                "one is a strong signal that someone is exploring your network."
            ),
        ),
        "kill-chain": (
            _("the kill chain"),
            _(
                "The stages of an attack as MITRE ATT&CK names them, from "
                "reconnaissance to impact. A tile lights up when your tools report "
                "events at that stage."
            ),
        ),
        "attack-rhythm": (
            _("the activity by hour"),
            _(
                "Hostile events per hour over the last seven days, today at the bottom. "
                "It takes the kill chain's place because none of your connected tools "
                "reports MITRE ATT&CK tactics, so seeing how far an attack got is not "
                "possible. Endpoint and network tools such as Wazuh or Suricata report "
                "them: Settings, Sources."
            ),
        ),
        "display": (
            _("displays"),
            _(
                "A display is a screen paired with a code that shows the live view "
                "without anyone signed in. It can see nothing else and stays connected "
                "until you revoke it."
            ),
        ),
        "vulnerability-feed": (
            _("vulnerability feeds"),
            _(
                "Public catalogues of vulnerabilities and advisories, matched against "
                "your inventory so you see what you run that is affected."
            ),
        ),
    }


def entry(key: str) -> tuple[str, str]:
    return entries()[key]


def tip_id(key: str) -> str:
    """An id unique within the process, for aria-describedby."""
    return f"tip-{key}-{next(_ids)}"
