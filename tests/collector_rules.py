"""Feed events parsed by a collector to the correlator with the shipped rules.

Rule examples are written by hand; these helpers give the rules what a plugin really
produces, with the fields the core derives (``asset``, ``attributes.user`` from the
pseudonyms and vault references, ``actor_internal``), so a field a plugin forgets or
names differently fails a test instead of a customer's incident."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from typing import Any

from teufelsberg.engine.correlation.evaluator import Correlator, CorrEvent, Hit
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.correlation.zones import SITE, asset_of
from teufelsberg.engine.service import engine_attributes
from teufelsberg.ingest.pipeline import internal_destination
from teufelsberg.plugins.api import EventIn

T0 = datetime(2026, 11, 30, 10, 0, tzinfo=UTC)
LIBRARY = load_rules()
INTERNAL = ip_network("192.0.2.0/24")  # the test site's own network (RFC 5737)


def _internal(actor: str | None) -> bool:
    try:
        return actor is not None and ip_address(actor) in INTERNAL
    except ValueError:
        return False


def fields_of(e: EventIn, source_class: str) -> dict[str, Any]:
    """The correlation fields of a parsed event, derived as the core derives them."""
    e = internal_destination(e, [INTERNAL])  # an exploit on a port names no host
    attributes = dict(e.attributes)
    for name, value in e.personal.items():  # the pipeline's pseudonyms and tokens
        attributes[f"{name}_pseudonym"] = f"ps:{name}:{value}"
    for name, value in e.identity.items():
        attributes[f"{name}_ref"] = f"tok:{value}"
    internal = _internal(e.actor)
    fields: dict[str, Any] = {
        "category": e.category,
        "type": e.type,
        "severity": e.severity,
        "actor": e.actor,
        "actor_internal": internal,
        "target": e.target,
        "asset": asset_of(e.actor, internal, e.target),
        "site": SITE,
        "source_class": source_class,
    }
    fields.update({f"attributes.{k}": v for k, v in engine_attributes(attributes).items()})
    return fields


Step = tuple[EventIn, str] | dict[str, Any]  # a parsed event and its class, or raw fields


def fired(steps: Sequence[Step], every: timedelta = timedelta(seconds=20)) -> set[str]:
    """The rules of the shipped library that the events, in order, make fire."""
    correlator = Correlator(list(LIBRARY))
    out: set[str] = set()
    for i, step in enumerate(steps):
        fields = step if isinstance(step, dict) else fields_of(*step)
        for result in correlator.apply(CorrEvent(T0 + i * every, f"e{i}", fields)):
            if isinstance(result, Hit):
                out.add(result.rule_id)
    return out


def intrusion() -> dict[str, Any]:
    """An IDS alert of severity 70 on an internal host: an intrusion signal."""
    return {
        "category": "network",
        "type": "suricata.alert",
        "severity": 70,
        "actor": "203.0.113.200",
        "actor_internal": False,
        "target": "192.0.2.99",
        "asset": "192.0.2.99",
        "site": SITE,
        "source_class": "ids",
    }
