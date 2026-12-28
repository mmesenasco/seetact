# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""How well the inventory's name search finds what the catalogues call a product.

    python scripts/names_bench.py --database-url URL [--site NAME] [--queries FILE]
    python scripts/names_bench.py --kev FILE [--model DIR]
    python scripts/names_bench.py --devices (--kev FILE | --database-url URL) [--model DIR]

For each query in ``tests/data/catalogue_name_queries.yaml``, against the catalogue names
a site's KEV, EUVD and CSAF feeds stored, it checks whether the expected vendor and
product are among the first five suggestions: by any part of the name (the search before
level 0), and by trigrams (``feeds/names.py``). It prints the share for each, and the
queries each misses. An expected pair the catalogues do not hold is listed as absent and
left out. This is the yardstick an embedding model would have to beat (local-model
analysis, level 0). It reads the database only; it changes nothing.

``--kev`` reads the names from CISA's KEV JSON file instead of a database. ``--model``
adds the local helper model (ADR 0064) from a directory holding its checked files: it
fills the places the other searches leave, as in the product, and must find at least
what trigrams find.

``--devices`` measures the product proposed for a device found by DHCP or ARP (ADR 0064,
point 7) on ``tests/data/device_product_queries.yaml``: the network card's vendor alone,
the host name by trigrams, and trigrams then the model. For each it counts the right
proposals, the wrong ones and the silent ones where a product was expected, and the
wrong ones where nothing should be proposed. With ``--database-url`` and
``--oui FILE`` it also lists, without scoring them, the proposals for the devices that
site's sources found (the vendor comes from the IEEE registry file); it prints them and
stores nothing.
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import create_async_engine

from teufelsberg.db.models import CatalogueName, Site
from teufelsberg.feeds.names import Index

TOP = 5
DATA = Path(__file__).resolve().parents[1] / "tests" / "data"
QUERIES = DATA / "catalogue_name_queries.yaml"
DEVICES = DATA / "device_product_queries.yaml"


def substring(rows: list[tuple[str, str, int]], typed: str) -> list[tuple[str, str]]:
    """As the search did before level 0: any part, most entries first."""
    q = typed.lower()
    hits = [(v, p, n) for v, p, n in rows if q in v or q in p or q in f"{v} {p}"]
    hits.sort(key=lambda r: (-r[2], r[0], r[1]))
    return [(v, p) for v, p, _n in hits[:TOP]]


def pairs(expected: list[Any]) -> set[tuple[str, str]]:
    """One vendor and product, or a list of them when a catalogue has several names for
    the same product (any of them is a hit)."""
    if expected and isinstance(expected[0], list):
        return {(v, p) for v, p in expected}
    return {(expected[0], expected[1])}


async def load(url: str, site: str) -> list[tuple[str, str, int]]:
    engine = create_async_engine(url)
    try:
        async with engine.connect() as c:
            site_id = (await c.execute(select(Site.id).where(Site.name == site))).scalar_one()
            rows = await c.execute(
                select(CatalogueName.vendor, CatalogueName.product, func.sum(CatalogueName.entries))
                .where(CatalogueName.site_id == site_id)
                .group_by(CatalogueName.vendor, CatalogueName.product)
            )
            return [(v, p, int(n or 0)) for v, p, n in rows.all()]
    finally:
        await engine.dispose()


def from_kev(path: Path) -> list[tuple[str, str, int]]:
    """Vendor and product names as the KEV feed stores them, from CISA's JSON file."""
    import json
    from collections import Counter

    data = json.loads(path.read_text(encoding="utf-8"))
    counts = Counter(
        (str(v["vendorProject"]).strip().lower(), str(v["product"]).strip().lower())
        for v in data["vulnerabilities"]
    )
    return [(v, p, n) for (v, p), n in counts.items()]


def bench(
    rows: list[tuple[str, str, int]], queries: list[dict[str, Any]], model: Any = None
) -> dict[str, int]:
    held = {(v, p) for v, p, _n in rows}
    index = Index.of(rows)
    vectors = model.embed([f"{v} {p}" for v, p in index.names]) if model is not None else None
    scored, absent = 0, []
    kinds = ("substring", "trigrams", "model") if model is not None else ("substring", "trigrams")
    found = dict.fromkeys(kinds, 0)
    missed: dict[str, list[str]] = {k: [] for k in kinds}
    for item in queries:
        typed, expected = item["typed"], pairs(item["expected"])
        if not expected & held:
            absent.append(f"{typed} -> " + ", ".join(f"{v} / {p}" for v, p in sorted(expected)))
            continue
        scored += 1
        exact = substring(rows, typed)
        both = (exact + [n for n in index.closest(typed, TOP) if n not in exact])[:TOP]
        results = [("substring", exact), ("trigrams", both)]
        if model is not None:
            from teufelsberg.embed.service import MIN_SIMILARITY

            scores = model.scores(vectors, typed)
            order = sorted(range(len(index.names)), key=lambda i: -scores[i])
            close = [index.names[i] for i in order[: TOP * 2] if scores[i] >= MIN_SIMILARITY]
            results.append(("model", (both + [n for n in close if n not in both])[:TOP]))
        for name, result in results:
            if expected & set(result):
                found[name] += 1
            else:
                missed[name].append(typed)
    print(f"{len(rows)} catalogue names; {scored} queries scored, {len(absent)} absent")
    for name in kinds:
        share = 100 * found[name] / scored if scored else 0.0
        print(f"  {name:10} {found[name]:3}/{scored} in the first {TOP} ({share:.0f}%)")
        for typed in missed[name]:
            print(f"      missed: {typed}")
    for line in absent:
        print(f"  absent: {line}")
    return {**found, "scored": scored}


def _methods(index: Index, model: Any) -> dict[str, Any]:
    from teufelsberg.feeds import device_names as d

    vectors = model.embed([f"{v} {p}" for v, p in index.names]) if model is not None else None
    methods: dict[str, Any] = {
        "vendor": lambda vendor, words, company: d.rule(index, vendor),
        "trigrams": lambda vendor, words, company: d.by_trigrams(index, vendor, words),
    }
    if model is not None:
        methods["model"] = lambda vendor, words, company: d.by_model(
            index, vendor, words, company, lambda q: model.scores(vectors, q)
        )
    return methods


def devices_bench(
    rows: list[tuple[str, str, int]], devices: list[dict[str, Any]], model: Any = None
) -> dict[str, dict[str, int]]:
    """Right, wrong and silent proposals for each method; ``wrong_none`` counts the
    proposals where nothing should have been proposed."""
    from teufelsberg.feeds import device_names as d

    held = {(v, p) for v, p, _n in rows}
    index = Index.of(rows)
    vendors = {v for v, _p in index.names}
    methods = _methods(index, model)
    counts = {k: dict.fromkeys(("right", "wrong", "silent", "wrong_none"), 0) for k in methods}
    notes: dict[str, list[str]] = {k: [] for k in methods}
    scored = nothing = 0
    absent = []
    for item in devices:
        label = f"{item['vendor'] or '-'} / {item['hostname']}"
        expected = pairs(item["expected"]) if item["expected"] else None
        if expected is not None and not expected & held:
            absent.append(label)
            continue
        scored += expected is not None
        nothing += expected is None
        vendor = d.card_vendors(item["vendor"], vendors)
        words = d.hostname_words(item["hostname"])
        company = d.company_words(item["vendor"])
        for name, method in methods.items():
            got = method(vendor, words, company)
            pair = (got.vendor, got.product) if got else None
            if expected is None:
                if pair is not None:
                    counts[name]["wrong_none"] += 1
                    notes[name].append(f"{label}: proposed {pair[0]} / {pair[1]} ({got.score:.2f})")
            elif pair is None:
                counts[name]["silent"] += 1
                notes[name].append(f"{label}: nothing")
            elif pair in expected:
                counts[name]["right"] += 1
            else:
                counts[name]["wrong"] += 1
                notes[name].append(f"{label}: proposed {pair[0]} / {pair[1]} ({got.score:.2f})")
    print(f"{len(rows)} catalogue names; {scored} devices with a product, {nothing} without")
    for name, c in counts.items():
        print(
            f"  {name:9} right {c['right']:2}/{scored}, wrong {c['wrong']}, silent "
            f"{c['silent']}; proposed where nothing should be: {c['wrong_none']}/{nothing}"
        )
        for line in notes[name]:
            print(f"      {line}")
    for line in absent:
        print(f"  absent: {line}")
    return counts


async def load_devices(url: str, site: str) -> list[tuple[str | None, str | None]]:
    """The MAC address and host name of the devices a site's sources found."""
    from teufelsberg.db.models import Asset

    engine = create_async_engine(url)
    try:
        async with engine.connect() as c:
            site_id = (await c.execute(select(Site.id).where(Site.name == site))).scalar_one()
            rows = await c.execute(
                select(Asset.mac, Asset.hostname).where(
                    Asset.site_id == site_id, Asset.declared_at.is_(None)
                )
            )
            return [(m, h) for m, h in rows.all()]
    finally:
        await engine.dispose()


def list_devices(
    rows: list[tuple[str, str, int]],
    found: list[tuple[str | None, str | None]],
    oui: Path | None,
    model: Any,
) -> None:
    """The proposals for a site's own devices, printed for a person to check."""
    from teufelsberg.assets import OuiTable
    from teufelsberg.feeds import device_names as d

    table = OuiTable.load(oui) if oui is not None else None
    index = Index.of(rows)
    vendors = {v for v, _p in index.names}
    methods = _methods(index, model)
    print(f"{len(found)} discovered devices")
    for mac, hostname in sorted(found, key=lambda r: (r[1] or "", r[0] or "")):
        ieee = table.vendor(mac) if table is not None else None
        vendor = d.card_vendors(ieee, vendors)
        words = d.hostname_words(hostname)
        company = d.company_words(ieee)
        answers = []
        for name, method in methods.items():
            got = method(vendor, words, company)
            answers.append(f"{name}: {got.vendor} / {got.product}" if got else f"{name}: -")
        print(f"  {ieee or '-'} / {hostname or '-'}  ->  " + "; ".join(answers))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--database-url")
    parser.add_argument("--kev", type=Path, help="CISA's KEV JSON file instead of a database")
    parser.add_argument("--model", type=Path, help="the local helper model's directory")
    parser.add_argument("--site", default="default")
    parser.add_argument("--queries", type=Path, default=QUERIES)
    parser.add_argument("--devices", action="store_true", help="the device proposals")
    parser.add_argument("--oui", type=Path, help="the IEEE MA-L registry, for --devices")
    args = parser.parse_args()
    if args.kev is not None:
        rows = from_kev(args.kev)
    elif args.database_url:
        rows = asyncio.run(load(args.database_url, args.site))
    else:
        parser.error("--database-url or --kev is needed")
    model = None
    if args.model is not None:
        from teufelsberg.embed.model import OnnxEmbedder, verify

        wrong = verify(args.model)
        if wrong is not None:
            parser.error(f"--model: {wrong}")
        model = OnnxEmbedder(args.model)
    if args.devices:
        devices = yaml.safe_load(DEVICES.read_text())["devices"]
        counts = devices_bench(rows, devices, model)
        if args.database_url:
            found = asyncio.run(load_devices(args.database_url, args.site))
            list_devices(rows, found, args.oui, model)
        for name in ("trigrams", "model") if model is not None else ("trigrams",):
            c = counts[name]
            wrong = c["wrong"] + c["wrong_none"]
            if wrong * 10 > c["right"] + wrong:  # under 1 wrong proposal in 10
                raise SystemExit(f"{name}: {wrong} wrong of {c['right'] + wrong} proposals")
        if model is not None and counts["model"]["right"] < counts["trigrams"]["right"]:
            raise SystemExit("the model finds less than trigrams on devices")
        return
    queries = yaml.safe_load(args.queries.read_text())["queries"]
    result = bench(rows, queries, model)
    if model is not None and result["model"] < result["trigrams"]:
        raise SystemExit("the model finds less than trigrams")


if __name__ == "__main__":
    main()
