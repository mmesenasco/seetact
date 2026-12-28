"""How event lists read: blocked or not, day headings, severity bands, proxy default host."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.outcome import outcome
from teufelsberg.web import views

from .conftest import csrf_header, login
from .ingest_support import _process, ev

NOW = datetime(2026, 11, 26, 9, 30, tzinfo=UTC)


@pytest.mark.parametrize(
    ("attributes", "expected"),
    [
        ({"blocked": True}, "blocked"),
        ({"action": "allowed"}, "not_blocked"),
        ({"action": "blocked", "blocked": True}, "blocked"),
        ({"remediation": True, "decisions": [{"type": "ban", "duration": "4h"}]}, "blocked"),
        ({"remediation": True, "decisions": [{"type": "captcha"}]}, None),
        ({"remediation": False, "decisions": []}, "not_blocked"),
        ({"remediation": True, "decisions": [{"type": "ban"}], "simulated": True}, "not_blocked"),
        ({"decisions": "garbage"}, None),
        ({}, None),  # the source said nothing: unknown, never "blocked"
        ({"blocked": "yes"}, None),
    ],
)
def test_outcome(attributes: dict[str, Any], expected: str | None) -> None:
    assert outcome(attributes) == expected


def test_times_and_days_never_hide_the_date() -> None:
    yesterday_late = datetime(2026, 11, 25, 23, 48, tzinfo=UTC)  # under 24 h ago
    assert views.clock(NOW - timedelta(minutes=5), NOW) == "09:25"
    assert views.clock(yesterday_late, NOW) == "25 Nov 23:48"
    assert views.clock(datetime(2025, 12, 31, 8, 0, tzinfo=UTC), NOW) == "31 Dec 2025 08:00"
    assert views.day(NOW, NOW) == "Today"
    assert views.day(yesterday_late, NOW) == "Yesterday"
    assert views.day(datetime(2026, 11, 24, 1, 0, tzinfo=UTC), NOW) == "Tue 24 Nov"


@pytest.mark.parametrize(
    ("value", "key"),
    [(0, "info"), (19, "info"), (20, "low"), (40, "medium"), (70, "high"), (90, "critical")],
)
def test_severity_bands(value: int, key: str) -> None:
    assert views.severity_band(value)["key"] == key


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_the_list_shows_days_bands_outcome_and_the_default_host(client: TestClient) -> None:
    now = datetime.now(UTC)
    _process(
        client,
        [
            ev(
                type_="http-probing",
                target="localhost-nginx-proxy-manager",
                severity=70,
                attributes={"remediation": True, "decisions": [{"type": "ban"}]},
            )
        ],
        now,
    )
    _process(
        client,
        [ev(type_="old-probe", severity=30, attributes={"remediation": False, "decisions": []})],
        now - timedelta(days=1),
    )
    api = client.get("/api/v1/events").json()["items"]
    assert [e["outcome"] for e in api] == ["blocked", "not_blocked"]
    page = client.get("/events", params={"view": "all"}).text
    assert page.index("Today") < page.index("http-probing") < page.index("Yesterday")
    assert page.index("Yesterday") < page.index("old-probe")
    assert ">High<" in page
    assert 'title="Severity 70 of 100"' in page
    assert ">blocked<" in page
    assert ">not blocked<" in page
    assert ">the proxy's default host<" in page
    detail = client.get(f"/events/{api[0]['id']}").text
    assert "Severity 70 of 100 (High)" in detail
    assert "default host" in detail
    assert "Today" in client.get("/").text


def test_a_list_attribute_reads_as_a_list(client: TestClient) -> None:
    _process(
        client, [ev(type_="tagged", attributes={"tags": ["alpha", "beta"]})], datetime.now(UTC)
    )
    (event,) = client.get("/api/v1/events").json()["items"]
    page = client.get(f"/events/{event['id']}").text
    assert "alpha, beta" in page
    assert "[&#39;alpha&#39;" not in page


def test_the_event_page_says_what_it_means(client: TestClient) -> None:
    """ADR 0055: on the right, above the response guide; source words escaped."""
    _process(
        client,
        [
            ev(
                type_="suricata.web_application_attack",
                attributes={
                    "signature": "ET WEB <script>alert(1)</script>",
                    "category": "Web Application Attack",
                    "action": "allowed",
                },
            )
        ],
        datetime.now(UTC),
    )
    (event,) = client.get("/api/v1/events").json()["items"]
    page = client.get(f"/events/{event['id']}").text
    side = page[page.index('class="detail-side"') : page.index('class="detail-main"')]
    assert side.index('id="what-it-means"') < side.index("What it means")
    explained = side[side.index('id="what-it-means"') : side.index("</section>")]
    assert "<script>alert(1)</script>" not in explained
    assert "&lt;script&gt;" in explained
    assert "Web Application Attack" in explained
    assert "This source saw it and could not stop it" in explained
    assert "the IDS rule set" in explained  # whose words they are


def test_an_event_with_nothing_but_a_category_is_still_explained(client: TestClient) -> None:
    _process(client, [ev(type_="probe", category="system")], datetime.now(UTC))
    (event,) = client.get("/api/v1/events").json()["items"]
    page = client.get(f"/events/{event['id']}").text
    explained = page[page.index('id="what-it-means"') :]
    explained = explained[: explained.index("</section>")]
    assert "reported a change or a state of its own" in explained
    assert "come from" not in explained  # no source words, no attribution line


def test_an_ids_events_technical_fields_are_folded(client: TestClient) -> None:
    attributes = {
        "signature": "ET DROP Spamhaus DROP Listed Traffic Inbound group 9",
        "signature_id": 2400008,
        "gid": 1,
        "rev": 4321,
        "category": "Misc Attack",
        "direction": "to_server",
        "in_iface": "igb0",
        "proto": "TCP",
        "action": "allowed",
    }
    _process(client, [ev(type_="suricata.reputation", attributes=attributes)], datetime.now(UTC))
    (event,) = client.get("/api/v1/events").json()["items"]
    page = client.get(f"/events/{event['id']}").text
    shown, folded = page.split('<details class="rule-details">')
    folded = folded.split("</details>")[0]
    for label in ("Rule id", "Rule group id", "Rule revision", "Class", "Direction", "Interface"):
        assert f">{label}</dt>" in folded
        assert f">{label}</dt>" not in shown
    assert ">IDS rule</dt>" in shown
    # an event without a rule has nothing to fold
    _process(client, [ev(type_="other", attributes={"category": "x"})], datetime.now(UTC))
    other = client.get("/api/v1/events?limit=1").json()["items"][0]
    assert "rule-details" not in client.get(f"/events/{other['id']}").text


def test_an_address_list_alert_is_not_an_attack_on_the_display(client: TestClient) -> None:
    now = datetime.now(UTC)
    _process(client, [ev(type_="suricata.reputation", actor="203.0.113.7")], now)
    _process(client, [ev(type_="suricata.misc_attack", actor="203.0.113.8")], now)
    feed = client.get("/api/v1/display/feed?site=default").json()["items"]
    assert [i["type"] for i in feed] == ["suricata.misc_attack"]
    summary = client.get("/api/v1/display/summary?site=default").json()
    assert "203.0.113.7" not in str(summary)
