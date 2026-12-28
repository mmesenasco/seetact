"""Generic webhook collector: a mapping in the source's options
turns any JSON body into events."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, get_args

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.collectors.webhook.mapping import Category
from teufelsberg.collectors.webhook.plugin import WebhookCollector, WebhookOptions
from teufelsberg.config import ConfigError, Settings
from teufelsberg.ingest.sources import check_sources
from teufelsberg.plugins.api import CORE_CATEGORIES, EventIn, PayloadError

from .conftest import csrf_header, login
from .ingest_support import push

IDS = {
    "items": "alerts[*]",
    "category": "network",
    "type": {"path": "rule.name", "prefix": "myids."},
    "actor": {"path": "src_ip"},
    "target": {"path": "host"},
    "observed_at": {"path": "ts", "format": "iso8601"},
    "severity": {"path": "prio", "map": {"high": 70, "low": 20}, "default": 30},
    "attributes": {"rule_id": "rule.id", "dst_port": "dst.port", "note": "msg"},
}

ALERTS = {
    "alerts": [
        {
            "rule": {"name": "ET SCAN nmap", "id": 2009582},
            "src_ip": "203.0.113.7",
            "host": "nas",
            "ts": "2026-11-20T10:00:00Z",
            "prio": "high",
            "dst": {"port": 22},
            "msg": "probe from 198.51.100.4 to 192.0.2.10",
        },
        {"rule": {"name": "odd thing"}, "prio": "medium"},
    ]
}


def parse(options: dict[str, Any], body: Any) -> list[EventIn]:
    validated = WebhookOptions.model_validate(options).model_dump(mode="json")
    return WebhookCollector().parse_push(json.dumps(body).encode(), validated)


def test_batch_maps_each_item() -> None:
    first, second = parse(IDS, ALERTS)
    assert first.category == "network"
    assert first.type == "myids.ET_SCAN_nmap"
    assert first.actor == "203.0.113.7"
    assert first.target == "nas"
    assert first.observed_at == datetime(2026, 11, 20, 10, tzinfo=UTC)
    assert first.severity == 70
    assert first.attributes["rule_id"] == 2009582
    assert first.attributes["dst_port"] == 22
    # addresses only in actor: everything else is redacted
    assert first.attributes["note"] == "probe from <ip> to <ip>"
    # missing fields fall back instead of losing the event
    assert second.severity == 30
    assert second.actor is None
    assert "rule_id" not in second.attributes
    assert second.attributes["observed_at_source"] == "missing"


def test_single_object_and_bare_list() -> None:
    options = {"category": "system", "type": {"path": "kind"}}
    (one,) = parse(options, {"kind": "disk.full"})
    assert one.type == "disk.full"
    assert len(parse(options, [{"kind": "a"}, {"kind": "b"}])) == 2


def test_numeric_severity_without_map_is_used_and_clamped() -> None:
    options = {"category": "system", "type": {"path": "k"}, "severity": {"path": "s"}}
    assert [e.severity for e in parse(options, [{"k": "a", "s": 55}, {"k": "a", "s": 900}])] == [
        55,
        100,
    ]


@pytest.mark.parametrize(
    ("fmt", "value"),
    [
        ("epoch_s", 1795168800),
        ("epoch_ms", 1795168800000),
        ("iso8601", "2026-11-20T10:00:00+00:00"),
    ],
)
def test_time_formats(fmt: str, value: Any) -> None:
    options = {
        "category": "system",
        "type": {"path": "k"},
        "observed_at": {"path": "t", "format": fmt},
    }
    (event,) = parse(options, {"k": "a", "t": value})
    assert event.observed_at == datetime(2026, 11, 20, 10, tzinfo=UTC)


def test_type_default_and_sanitising() -> None:
    options = {"category": "system", "type": {"path": "k", "default": "generic"}}
    assert parse(options, {"other": 1})[0].type == "generic"
    assert parse(options, {"k": "a b/c;d" + "x" * 200})[0].type.startswith("a_b/c_d")
    assert len(parse(options, {"k": "y" * 500})[0].type) <= 80


@pytest.mark.parametrize(
    "body",
    [b"not json", b'"a string"', b"[1, 2]", b'{"alerts": "nope"}', b"\xff\xfe"],
)
def test_bad_bodies_are_payload_errors(body: bytes) -> None:
    options = WebhookOptions.model_validate(IDS).model_dump(mode="json")
    with pytest.raises(PayloadError):
        WebhookCollector().parse_push(body, options)


def test_too_many_items() -> None:
    options = {"category": "system", "type": {"path": "k"}}
    with pytest.raises(PayloadError) as exc:
        parse(options, [{"k": "a"}] * 1001)
    assert exc.value.code == "too_many_items"


@pytest.mark.parametrize(
    "options",
    [
        {"category": "nonsense", "type": {"path": "k"}},  # unknown category
        {"category": "system"},  # no type
        {"category": "system", "type": {"path": "a..b"}},  # bad path
        {"category": "system", "type": {"path": "a[*]"}},  # wildcard outside items
        {"category": "system", "type": {"path": "k"}, "items": "a.b"},  # items without [*]
        {"category": "system", "type": {"path": "k", "prefix": "bad prefix"}},
        {"category": "system", "type": {"path": "k"}, "attributes": {"Bad-Name": "x"}},
        {
            "category": "system",
            "type": {"path": "k"},
            "attributes": {f"a{i}": "x" for i in range(17)},
        },
        {"category": "system", "type": {"path": "k"}, "severity": {"map": {"x": 101}}},
        {
            "category": "system",
            "type": {"path": "k"},
            "observed_at": {"path": "t", "format": "rfc"},
        },
        {"category": "system", "type": {"path": "k"}, "typo": 1},
    ],
)
def test_invalid_mappings_are_refused(options: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        WebhookOptions.model_validate(options)


def test_categories_are_the_core_ones() -> None:
    assert set(get_args(Category)) == CORE_CATEGORIES


def test_bad_mapping_stops_startup_with_one_line(
    make_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    settings_ = make_settings(
        sources=[
            {
                "name": "ids",
                "plugin": "webhook",
                "secret_file": str(tmp_path / "s"),
                "options": {"category": "nonsense", "type": {"path": "k"}},
            }
        ]
    )
    (tmp_path / "s").write_text("x" * 32, encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        check_sources(settings_)
    message = str(exc.value)
    assert "sources.ids.options.category" in message
    assert "\n" not in message


JSON_VALUES = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=40),
    lambda children: (
        st.lists(children, max_size=5)
        | st.dictionaries(
            st.sampled_from(["alerts", "rule", "name", "src_ip", "ts", "prio", "k"])
            | st.text(max_size=8),
            children,
            max_size=6,
        )
    ),
    max_leaves=40,
)


FLAT = {**{k: v for k, v in IDS.items() if k != "items"}, "type": {"path": "k"}}


@settings(max_examples=300, deadline=None)
@given(JSON_VALUES, st.sampled_from([IDS, FLAT]))
def test_mapping_never_raises_anything_but_payload_error(value: Any, raw: dict[str, Any]) -> None:
    options = WebhookOptions.model_validate(raw).model_dump(mode="json")
    try:
        body = json.dumps(value).encode()
    except ValueError:
        return
    try:
        events = WebhookCollector().parse_push(body, options)
    except PayloadError:
        return
    for event in events:
        EventIn.model_validate(event.model_dump())  # always a valid event


# --- end to end through the ingest endpoint -------------------------------------


@pytest.fixture
def admin(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(make_settings())) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_created_through_the_api_and_ingested(admin: TestClient) -> None:
    response = admin.post(
        "/api/v1/sources",
        json={"name": "ids", "plugin": "webhook", "options": IDS, "issue_token": "ids-1"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert "curl" in json.dumps(body["setup"])
    result = push(admin, "ids", ALERTS, secret=body["token"])
    assert result.status_code == 202
    assert result.json()["accepted"] == 2


def test_api_refuses_a_bad_mapping(admin: TestClient) -> None:
    response = admin.post(
        "/api/v1/sources",
        json={
            "name": "ids",
            "plugin": "webhook",
            "options": {"category": "x", "type": {"path": "k"}},
        },
    )
    assert response.status_code == 422


def test_target_is_redacted_but_actor_is_not() -> None:
    options = {
        "category": "network",
        "type": {"path": "k"},
        "actor": {"path": "a"},
        "target": {"path": "t"},
    }
    (event,) = parse(options, {"k": "x", "a": "203.0.113.7", "t": "192.0.2.10:443"})
    assert event.actor == "203.0.113.7"  # the core pseudonymises actors by retention
    assert event.target == "<ip>:443"


def test_the_documented_example() -> None:
    """docs/integrations/webhook.md, section 4."""
    options = {
        "category": "authentication",
        "type": {"path": "event", "prefix": "vpn."},
        "actor": {"path": "user_ip"},
        "target": {"path": "service"},
        "observed_at": {"path": "time", "format": "epoch_s"},
        "severity": {"path": "level", "map": {"1": 20, "2": 40, "3": 60, "4": 80}},
    }
    body = {
        "event": "login_failed",
        "user_ip": "203.0.113.7",
        "service": "vpn",
        "time": 1795168800,
        "level": 3,
    }
    (event,) = parse(options, body)
    assert (event.category, event.type, event.actor, event.target, event.severity) == (
        "authentication",
        "vpn.login_failed",
        "203.0.113.7",
        "vpn",
        60,
    )
