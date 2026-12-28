"""Event types are stable names (ADR 0019, 0038): lower case with underscores, and
never a signature, virus or rule name. Every sample message in the collector tests is
parsed again here and its type checked."""

from __future__ import annotations

import importlib
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from teufelsberg.plugins.api import EVENT_TYPE, type_part

T0 = datetime(2026, 11, 27, tzinfo=UTC)
MODULES = [
    "test_fortigate",
    "test_sophos",
    "test_watchguard",
    "test_sonicwall",
    "test_veeam",
    "test_esxi",
]


def _samples() -> list[tuple[str, str, Callable[[Any], Any], Any]]:
    out = []
    for name in MODULES:
        module = importlib.import_module(f"tests.{name}")
        for attr, value in vars(module).items():
            if attr.isupper() and isinstance(value, str | bytes) and len(value) > 20:
                out.append((name, attr, module.parse, value))
    return out


SAMPLES = _samples()


def test_there_are_samples_from_every_module() -> None:
    assert {name for name, *_ in SAMPLES} == set(MODULES)


@pytest.mark.parametrize(
    ("module", "attr", "parse", "raw"), SAMPLES, ids=[f"{m}.{a}" for m, a, *_ in SAMPLES]
)
def test_sample_types(module: str, attr: str, parse: Callable[[Any], Any], raw: Any) -> None:
    for variant in (raw, raw.encode() if isinstance(raw, str) else raw.decode()):
        try:
            events = parse(variant)
        except Exception:  # noqa: S112 — not a message for this parser, or the other type
            continue
        for event in events:
            if not hasattr(event, "type"):  # an observation (ADR 0035), not an event
                continue
            assert EVENT_TYPE.match(event.type), event.type
            assert len(event.type.split(".")) <= 4, event.type


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("waf-signature", "waf_signature"),
        ("HA device interface failed", "ha_device_interface_failed"),
        ("  --  ", "x"),
        (None, "x"),
        ("a" * 60, "a" * 40),
    ],
)
def test_type_part(value: Any, expected: str) -> None:
    assert type_part(value, "x") == expected


def test_signatures_are_not_types() -> None:
    from tests.test_fortigate import default, parse

    raws = [
        'type="utm" subtype="ips" attack="Some-Signature.A" attackid=1 severity="high"',
        'type="utm" subtype="ips" attack="Other.Signature" attackid=2 severity="high"',
    ]
    types = {e.type for raw in raws for e in parse(default(raw))}
    assert types == {"fortigate.ips"}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            'type="event" subtype="ha" level="critical" logid="0108037893" '
            'logdesc="HA device interface failed"',
            "fortigate.ha.ha_device_interface_failed",
        ),
        (
            'type="utm" subtype="waf" eventtype="waf-signature" severity="high"',
            "fortigate.waf.signature",
        ),
        ('type="utm" subtype="virtual-patch" severity="high"', "fortigate.virtual_patch"),
        ('type="utm" subtype="file-filter"', "fortigate.file_filter"),
        (
            'type="utm" subtype="virus" eventtype="infected" virus="X" action="blocked"',
            "fortigate.av.detected",
        ),
    ],
)
def test_fortigate_vendor_values_are_normalized(raw: str, expected: str) -> None:
    from tests.test_fortigate import default, parse

    [event] = parse(default(raw))
    assert event.type == expected


def test_suricata_types_follow_the_rule_class_not_the_signature() -> None:
    from teufelsberg.plugins.eve import alert_event

    from .test_suricata import ALERT

    other = {**ALERT, "alert": {**ALERT["alert"], "signature_id": 2400999, "signature": "Other"}}
    no_class = {**ALERT, "alert": {k: v for k, v in ALERT["alert"].items() if k != "category"}}
    types = {alert_event(r, T0).type for r in (ALERT, other)}  # type: ignore[union-attr]
    assert types == {"suricata.attempted_information_leak"}
    assert alert_event(no_class, T0).type == "suricata.alert"  # type: ignore[union-attr]
