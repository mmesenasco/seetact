"""CrowdSec collector: mapping (pure) and read-only liveness client."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx2
import pytest

from teufelsberg.collectors.crowdsec.liveness import LIVENESS_PROBE_IP, LapiLivenessClient
from teufelsberg.collectors.crowdsec.mapping import (
    MAX_CONTEXT_CHARS,
    MAX_CONTEXT_KEYS,
    MAX_CONTEXT_VALUES,
)
from teufelsberg.collectors.crowdsec.plugin import CrowdSecCollector
from teufelsberg.plugins.api import EventIn, PayloadError

FIXTURES = Path(__file__).parent / "fixtures" / "crowdsec"


def _batch() -> bytes:
    return (FIXTURES / "alerts_batch.json").read_bytes()


def test_batch_maps_one_event_per_alert() -> None:
    events = CrowdSecCollector().parse_push(_batch())
    assert len(events) == 2
    probe, bf = events
    assert probe.type == "crowdsecurity/http-probing"
    assert probe.category == "network"
    assert probe.actor == "203.0.113.7"
    # The target is the attacked service, not the agent that saw it.
    assert probe.target == "app.example.org"
    assert probe.attributes["detector"] == "edge-proxy-agent"
    assert probe.observed_at == datetime(2026, 11, 18, 21, 0, 0, 123456, tzinfo=UTC)
    # Native counter kept apart, never merged into Teufelsberg's count.
    assert probe.attributes["native_count"] == 11
    assert probe.attributes["decisions"] == [
        {"type": "ban", "duration": "4h", "origin": "crowdsec"}
    ]
    assert probe.attributes["simulated"] is False
    assert bf.category == "authentication"
    assert bf.target == "ssh.example.org"  # alert-level meta when events carry none
    assert bf.attributes["simulated"] is True  # flagged, not dropped


def test_single_alert_object_is_accepted() -> None:
    one = json.loads(_batch())[0]
    events = CrowdSecCollector().parse_push(json.dumps(one).encode())
    assert len(events) == 1


@pytest.mark.parametrize(
    "body",
    [b"not json", b"[1, 2]", b'{"scenario": 5}', b'[{"source": {"scope": "Ip"}}]'],
)
def test_malformed_payloads_are_rejected(body: bytes) -> None:
    with pytest.raises(PayloadError):
        CrowdSecCollector().parse_push(body)


def _one(alert: dict[str, object]) -> EventIn:
    (event,) = CrowdSecCollector().parse_push(json.dumps(alert).encode())
    return event


def test_no_ip_outside_actor() -> None:
    """Retention pseudonymizes ``actor``; no other field may keep the IP in clear."""
    events = CrowdSecCollector().parse_push(_batch())
    for event in events:
        rest = json.dumps(event.attributes) + str(event.target)
        assert event.actor is not None
        assert event.actor not in rest
        assert "203.0.113." not in rest
        assert "198.51.100." not in rest
    assert "message" not in events[0].attributes


def test_alert_context_is_kept_bounded_and_redacted() -> None:
    alert = json.loads(_batch())[0]
    alert["meta"] = [
        {"key": "target_uri", "value": json.dumps([f"/x?ip=198.51.100.{i}" for i in range(50)])},
        {"key": "user_agent", "value": json.dumps(["<script>" + "a" * 1000])},
        {"key": "source_ip", "value": '["198.51.100.9"]'},
        {"key": "Bad Key!", "value": '["v"]'},
        {"key": "status", "value": "not json"},
        {"key": "description", "value": '["at 21:00:05 from 2001:db8::1"]'},
    ] + [{"key": f"k{i}", "value": '["v"]'} for i in range(20)]
    context = _one(alert).attributes["context"]
    assert len(context["target_uri"]) == MAX_CONTEXT_VALUES
    assert all("198.51.100" not in v for v in context["target_uri"])
    assert len(context["user_agent"][0]) <= MAX_CONTEXT_CHARS
    assert context["user_agent"][0].startswith("<script>")  # data; escaping is the UI's job
    assert "source_ip" not in context
    assert "Bad Key!" not in context
    assert context["status"] == ["not json"]
    assert context["description"] == ["at 21:00:05 from <ip>"]  # times survive, IPv6 does not
    assert len(context) <= MAX_CONTEXT_KEYS


def test_several_targets_are_listed() -> None:
    alert = json.loads(_batch())[0]
    for i, event in enumerate(alert["events"]):
        for m in event["meta"]:
            if m["key"] == "target_fqdn":
                m["value"] = f"host{i % 3}.example.org"
    event = _one(alert)
    assert event.target == "host0.example.org"
    assert event.attributes["targets"] == [
        "host0.example.org",
        "host1.example.org",
        "host2.example.org",
    ]


def test_missing_target_is_none() -> None:
    alert = json.loads(_batch())[1]
    del alert["meta"]
    assert _one(alert).target is None


def test_freshness_default_depends_on_liveness() -> None:
    plugin = CrowdSecCollector()
    assert plugin.default_freshness_s({}) == 86400
    assert (
        plugin.default_freshness_s({"lapi_url": "https://lapi.example", "bouncer_key_file": "/k"})
        == 300
    )


async def test_liveness_client_only_issues_the_lookup() -> None:
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(200, text="null")

    client = LapiLivenessClient(
        "https://lapi.example:8080/", "bouncer-key", transport=httpx2.MockTransport(handler)
    )
    assert await client.check() is True
    assert len(seen) == 1
    req = seen[0]
    assert req.method == "GET"
    assert req.url.path == "/v1/decisions"
    assert dict(req.url.params) == {"ip": LIVENESS_PROBE_IP}
    assert req.headers["X-Api-Key"] == "bouncer-key"
    assert not hasattr(client, "post")
    assert not hasattr(client, "delete")


async def test_liveness_failure_is_reported() -> None:
    client = LapiLivenessClient(
        "https://lapi.example",
        "bad-key",
        transport=httpx2.MockTransport(lambda r: httpx2.Response(403)),
    )
    assert await client.check() is False


def test_an_address_is_never_a_target() -> None:
    """Requests to a bare IP (no virtual host) gave the target "<ip>", one fake entity
    shared by unrelated hosts. An address is personal data and not a service name: dropped."""
    alert = json.loads(_batch())[0]
    values = ["192.0.2.10", "198.51.100.7:443", "host1.example.org"]
    for i, event in enumerate(alert["events"]):
        for m in event["meta"]:
            if m["key"] == "target_fqdn":
                m["value"] = values[i % len(values)]
    event = _one(alert)
    assert event.target == "host1.example.org"
    assert "targets" not in event.attributes
    for event_ in alert["events"]:
        for m in event_["meta"]:
            if m["key"] == "target_fqdn":
                m["value"] = "203.0.113.9"
    assert _one(alert).target is None
