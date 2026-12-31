# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The declared products an IDS rule names in its own text.

Many rules say which product they are about and give no CVE. The rule's words are
compared with the names in the inventory, whole words only. Nothing is guessed: a rule
that names no declared product is shown as written, for a person to read.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Protocol

from teufelsberg.feeds.names import normalise

MAX_RULES = 5
# words that alone name a kind of thing, not a product
GENERIC = frozenset(
    {
        *("access", "agent", "app", "application", "camera", "client", "cloud", "device"),
        *("firewall", "gateway", "home", "http", "https", "mail", "management", "manager"),
        *("network", "platform", "portal", "proxy", "remote", "router", "security", "server"),
        *("service", "software", "ssh", "system", "user", "web"),
    }
)
# rules about the sender's address alone: they name a list, never a product
ADDRESS_TYPES = ("suricata.reputation", "suricata.reputation_contact")


class Declared(Protocol):
    vendor: Any
    product: Any
    aliases: Any


def rules_of(events: Iterable[Mapping[str, Any]]) -> list[str]:
    """The rules that matched, by their own text, each once."""
    out: dict[str, None] = {}
    for e in events:
        said = (e.get("attributes") or {}).get("signature")
        if isinstance(said, str) and said.strip() and e.get("type") not in ADDRESS_TYPES:
            out.setdefault(said.strip()[:200])
    return list(out)[:MAX_RULES]


def _said(name: object, rule: str) -> bool:
    words = normalise(str(name or ""))
    if len(words) < 3 or words in GENERIC or words.isdigit():
        return False
    return f" {words} " in f" {rule} "


def named(rules: Iterable[str], items: Iterable[Declared]) -> list[dict[str, str]]:
    """The declared products the rules name: by the product (``product``) or only by who
    makes it (``vendor``), under any of the names the inventory gives it."""
    texts = [normalise(r) for r in rules]
    out: dict[tuple[str, str], str] = {}
    for item in items:
        names = [(item.vendor, item.product)]
        names += [(a.get("vendor"), a.get("product")) for a in item.aliases or []]
        if any(_said(product, t) for t in texts for _v, product in names):
            by = "product"
        elif any(_said(vendor, t) for t in texts for vendor, _p in names):
            by = "vendor"
        else:
            continue
        key = (str(item.vendor)[:60], str(item.product)[:60])
        if out.get(key) != "product":
            out[key] = by
    return [{"vendor": v, "product": p, "by": by} for (v, p), by in sorted(out.items())]
