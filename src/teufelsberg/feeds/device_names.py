# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""A product to propose for a device found by DHCP or ARP (ADR 0035, ADR 0064 point 7).

A discovered device has a host name and, when the operator loaded the IEEE registry, the
vendor of its network card. Neither says which product it runs, and a device without a
product is matched against nothing. This module turns them into one name the site's
catalogues already hold, or into nothing:

- ``rule``: the network card's vendor alone. When the catalogues hold one product of
  that vendor, that one; otherwise nothing.
- ``by_trigrams``: the host name's words, against the vendor's names when the vendor is
  known, against every name only when the match is close.
- ``by_model``: as ``by_trigrams``, then the local helper model's closest name by
  meaning, with the same limits.

The answer is always a name from the catalogues, never written by a model, and it is a
proposal: a person adds the product, or nothing happens. Nothing here touches the level
or the confidence. Host names that name a kind of device and not a product
(``android-3f2a``, ``ESP_1A2B3C``, ``DESKTOP-…``) and phones, computers and household
devices give nothing: they are not products an organisation declares.

``scripts/names_bench.py --devices`` measures the three against
``tests/data/device_product_queries.yaml``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

from teufelsberg.feeds.names import Index, normalise

# a match on the host name alone, against every name, must be closer than one within a
# known vendor: a host name is short, and a wrong product is worse than none
WITH_VENDOR = 0.4
WITHOUT_VENDOR = 0.6
MODEL_WITH_VENDOR = 0.6
MODEL_WITHOUT_VENDOR = 0.75
MAX_HOSTNAME = 63
# the model's first name must lead the second by this much: within a vendor with many
# products it cannot read a model number ("FGT60F"), and its scores are close together
MODEL_GAP = 0.06

# words of the IEEE registry's company names that do not name the company
_COMPANY = frozenset(
    {
        "incorporated",
        "limited",
        "company",
        "technologies",
        "technology",
        "tech",
        "communications",
        "communication",
        "systems",
        "system",
        "digital",
        "electronics",
        "electronic",
        "international",
        "industries",
        "group",
        "holdings",
        "computer",
        "computersysteme",
        "trading",
        "manufacturing",
        "co",
        "corp",
        "inc",
        "ltd",
        "llc",
        "gmbh",
        "ag",
        "sa",
        "bv",
        "ab",
        "oy",
        "kg",
        "plc",
        "srl",
        "spa",
        "the",
        "and",
    }
)
# places the registry puts before the name ("Hangzhou Hikvision Digital Technology")
_PLACES = frozenset(
    {"hangzhou", "shenzhen", "beijing", "shanghai", "zhejiang", "guangzhou", "dongguan", "xiamen"}
)
# host names that name a kind of device, a person's device or a default, not a product
_GENERIC = re.compile(
    r"^(android|iphone|ipad|ipod|galaxy|sm-|redmi|xiaomi|huawei-|oneplus|pixel|"
    r"desktop|laptop|notebook|pc|win|windows|macbook|mbp|mba|imac|mac-|surface|"
    r"esp|esp32|esp8266|tasmota|shelly|sonoff|wled|"
    r"amazon|echo|alexa|kindle|fire-|chromecast|google-home|nest|sonos|roku|"
    r"raspberrypi|localhost|unknown|host|device|client|"
    r"brn|brw|epson|hp[0-9a-f]{6}|npi|"
    r"tv|smart-tv|lgwebos|samsung|playstation|ps[45]|xbox|nintendo|switch)",
)
# words that say nothing about the product
_EMPTY_WORDS = frozenset(
    {
        "nas",
        "backup",
        "cam",
        "camera",
        "router",
        "gw",
        "gateway",
        "fw",
        "firewall",
        "ap",
        "switch",
        "sw",
        "server",
        "srv",
        "office",
        "home",
        "lan",
        "wan",
        "local",
        "box",
        "new",
        "old",
        "main",
        "ingresso",
        "ufficio",
        "casa",
        "tetto",
        "di",
        "de",
        "the",
    }
)
_DOMAINS = (".local", ".lan", ".home", ".fritz.box", ".localdomain", ".home.arpa", ".internal")
_HEX = re.compile(r"^[0-9a-f]{6,}$")
_MODEL = re.compile(r"^([a-z]{2,6})[0-9]")
_SPLIT = re.compile(r"[^0-9a-z]+")


@dataclass(frozen=True)
class Proposal:
    vendor: str
    product: str
    basis: str  # "vendor": the card's vendor holds one product; "name"; "model"
    score: float


def hostname_words(hostname: str | None) -> str | None:
    """The words of a host name that may name a product ("FortiGate-60F" is
    "fortigate 60f 60f"; a model number also gives its letters), "" when it has none,
    or None when it names a kind of device or a person's device: then nothing is
    proposed, whatever the card's vendor."""
    if not hostname:
        return ""
    host = hostname.strip().lower()[:MAX_HOSTNAME]
    for domain in _DOMAINS:
        if host.endswith(domain):
            host = host[: -len(domain)]
    host = host.split(".")[0]
    if not host:
        return ""
    if _GENERIC.match(host):
        return None
    words = [w for w in _SPLIT.split(host) if w]
    kept: list[str] = []
    for w in words:
        if w in _EMPTY_WORDS or (w.isdigit() and len(w) < 3):
            continue
        if _HEX.match(w) and any(c.isdigit() for c in w) and not w.isdigit():
            continue  # a serial or a MAC address
        kept.append(w)
        prefix = _MODEL.match(w)  # "asa5506" is also "asa", "rv340" also "rv"
        if prefix and prefix.group(1) not in _EMPTY_WORDS and prefix.group(1) not in kept:
            kept.append(prefix.group(1))
    return " ".join(kept)


def card_vendors(ieee: str | None, vendors: Iterable[str]) -> frozenset[str]:
    """The catalogue vendors the registry's company name stands for ("Hangzhou Hikvision
    Digital Technology Co.,Ltd." is "hikvision"; "QNAP Systems, Inc." is both "qnap" and
    "qnap systems"): those whose words, brackets left out, are all in the company's."""
    if not ieee:
        return frozenset()
    words = set(normalise(ieee).split())
    found = set()
    for vendor in vendors:
        own = set(normalise(re.sub(r"\([^)]*\)", " ", vendor)).split()) - _COMPANY
        if own and own <= words and not own <= _PLACES:
            found.add(vendor)
    return frozenset(found)


def company_words(ieee: str | None) -> str:
    """The registry's company name without company forms and places."""
    if not ieee:
        return ""
    return " ".join(w for w in normalise(ieee).split() if w not in _COMPANY | _PLACES)


def _names(index: Index, vendors: frozenset[str]) -> list[tuple[str, str]]:
    return [(v, p) for v, p in index.names if v in vendors]


def rule(index: Index, vendors: frozenset[str]) -> Proposal | None:
    """The card's vendor alone: its only product in the catalogues, or nothing."""
    products = _names(index, vendors)
    if len(products) == 1:
        return Proposal(products[0][0], products[0][1], "vendor", 1.0)
    return None


def by_trigrams(index: Index, vendors: frozenset[str], words: str | None) -> Proposal | None:
    """The host name's words, within the vendor's names when the vendor is known. A host
    name that matches nothing gives nothing: it may be another product of the vendor."""
    if words is None:
        return None
    if not words:
        return rule(index, vendors)
    best: tuple[float, tuple[str, str]] | None = None
    for vendor in sorted(vendors):  # the words against the vendor's names alone
        for score, name in index.scored(words, 1, vendor):
            if score >= WITH_VENDOR and (best is None or score > best[0]):
                best = (score, name)
    if best is None:  # no vendor, or a software host name on a server's card ("veeam")
        found = index.scored(words, 1)
        if found and found[0][0] >= WITHOUT_VENDOR:
            best = found[0]
    if best is None:
        return None
    return Proposal(best[1][0], best[1][1], "name", best[0])


Scores = Callable[[str], Sequence[float]]  # one similarity per name of the index


def by_model(
    index: Index, vendors: frozenset[str], words: str | None, company: str, scores: Scores
) -> Proposal | None:
    """``by_trigrams``, then the model's closest name by meaning, when it is close enough
    and leads the next one by ``MODEL_GAP``."""
    found = by_trigrams(index, vendors, words)
    if found is not None or not words:
        return found
    similarity = scores(f"{company} {words}".strip())
    floor = MODEL_WITH_VENDOR if vendors else MODEL_WITHOUT_VENDOR
    ranked = sorted(
        (
            (float(similarity[i]), i)
            for i, (v, _p) in enumerate(index.names)
            if not vendors or v in vendors
        ),
        reverse=True,
    )
    if not ranked or ranked[0][0] < floor:
        return None
    second = ranked[1][0] if len(ranked) > 1 else 0.0
    if ranked[0][0] - second < MODEL_GAP:
        return None
    v, p = index.names[ranked[0][1]]
    return Proposal(v, p, "model", ranked[0][0])
