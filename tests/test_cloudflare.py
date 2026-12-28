"""Cloudflare collector: security events of one zone from the GraphQL Analytics API,
read-only, with a token that never reaches a log or an error."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Coroutine
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest

from teufelsberg.collectors.cloudflare import client as cf_client
from teufelsberg.collectors.cloudflare.client import ENDPOINT, CloudflareClient
from teufelsberg.collectors.cloudflare.mapping import GROUPS, TYPES, to_event
from teufelsberg.collectors.cloudflare.plugin import (
    MAX_PAGES,
    CloudflareCollector,
    CloudflareOptions,
    Reader,
)
from teufelsberg.explain import CLOUDFLARE_TEXT, explain
from teufelsberg.outcome import outcome
from teufelsberg.plugins.api import check_state

ZONE = "0123456789abcdef0123456789abcdef"
TOKEN = "cf-SECRET-token-123"
NOW = datetime(2026, 12, 13, 12, 0, tzinfo=UTC)
FIXTURES = Path(__file__).parent / "fixtures" / "cloudflare"


def _run(coro: Coroutine[Any, Any, Any]) -> Any:
    return asyncio.run(coro)


def _record(**kw: Any) -> dict[str, Any]:
    base = {
        "action": "block",
        "source": "firewallManaged",
        "ruleId": "6179ae15870a4bb7b2d480d4843b323c",
        "description": "Apache Struts - Remote Code Execution - CVE:CVE-2017-5638",
        "clientIP": "203.0.113.7",
        "clientRequestHTTPHost": "www.example.org",
        "clientRequestPath": "/struts2-showcase/index.action",
        "datetime": "2026-12-13T11:50:00Z",
        "rayName": "8f1a2b3c4d5e6f70",
    }
    base.update(kw)
    return base


class FakeCloudflare:
    """Answers the two queries; records what it was sent."""

    def __init__(self, records: list[dict[str, Any]] | None = None) -> None:
        self.records = records or []
        self.calls: list[dict[str, Any]] = []
        self.status = 200
        self.errors: list[dict[str, Any]] | None = None
        self.settings: dict[str, Any] = {
            "enabled": True,
            "maxDuration": 86400,
            "maxPageSize": 10000,
            "notOlderThan": 2678400,
        }
        self.zones = True
        self.no_description = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert str(request.url) == ENDPOINT
        assert request.method == "POST"
        assert request.headers["Authorization"] == f"Bearer {TOKEN}"
        body = json.loads(request.content)
        self.calls.append(body)
        if self.status != 200:
            return httpx.Response(self.status, json={"errors": [{"message": "nope " + TOKEN}]})
        if self.errors:
            return httpx.Response(200, json={"data": None, "errors": self.errors})
        if not self.zones:
            return httpx.Response(200, json={"data": {"viewer": {"zones": []}}, "errors": None})
        query, v = body["query"], body["variables"]
        assert v["zoneTag"] == ZONE
        if "settings" in query:
            zone = {"settings": {"firewallEventsAdaptive": self.settings}}
        else:
            if self.no_description and "description" in query:
                return httpx.Response(
                    200, json={"data": None, "errors": [{"message": "unknown field description"}]}
                )
            start = datetime.fromisoformat(v["start"].replace("Z", "+00:00"))
            end = datetime.fromisoformat(v["end"].replace("Z", "+00:00"))
            rows = sorted(
                (
                    r
                    for r in self.records
                    if start <= datetime.fromisoformat(r["datetime"].replace("Z", "+00:00")) < end
                ),
                key=lambda r: r["datetime"],
            )
            if "description" not in query:
                rows = [{k: x for k, x in r.items() if k != "description"} for r in rows]
            zone = {"firewallEventsAdaptive": rows[: v["limit"]]}
        return httpx.Response(200, json={"data": {"viewer": {"zones": [zone]}}, "errors": None})


def _reader(fake: FakeCloudflare, lookback: timedelta = timedelta(hours=1)) -> Reader:
    return Reader(CloudflareClient(TOKEN, ZONE, httpx.MockTransport(fake)), lookback)


def _poll(
    reader: Reader, state: dict[str, Any], now: datetime = NOW
) -> tuple[dict[str, Any], bool, list[Any]]:
    got: list[Any] = []

    async def submit(events: list[Any]) -> None:
        got.extend(events)

    new, gap = _run(reader.poll(state, now, submit))
    check_state(new)  # small, JSON, no address
    return new, gap, got


# --- mapping -------------------------------------------------------------------------


def test_a_managed_rule_block_is_an_event() -> None:
    e = to_event(_record())
    assert e is not None
    assert e.category == "network"
    assert e.type == "cloudflare.waf_managed"
    assert e.actor == "203.0.113.7"
    assert e.target == "www.example.org"
    assert e.observed_at == datetime(2026, 12, 13, 11, 50, tzinfo=UTC)
    assert e.attributes["blocked"] is True
    assert e.attributes["rule_id"] == "6179ae15870a4bb7b2d480d4843b323c"
    assert e.attributes["ray_id"] == "8f1a2b3c4d5e6f70"
    assert outcome(e.attributes) == "blocked"


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        ("block", "blocked"),
        ("connectionClose", "blocked"),
        ("challengeFailed", "blocked"),
        ("jschallengeFailed", "blocked"),
        ("challenge", None),
        ("jschallenge", None),
        ("managedChallenge", None),
        ("managed_challenge", None),
        ("log", "not_blocked"),
        ("challengeSolved", "not_blocked"),
        ("managedChallengeNonInteractiveSolved", "not_blocked"),
    ],
)
def test_what_cloudflare_did_is_the_outcome(action: str, expected: str | None) -> None:
    e = to_event(_record(action=action))
    assert e is not None
    assert outcome(e.attributes) == expected


def test_a_challenge_is_never_blocked() -> None:
    """A challenge can be solved: it says nothing about whether the request got through."""
    for action in ("challenge", "jschallenge", "managedChallenge"):
        e = to_event(_record(action=action))
        assert e is not None
        assert "blocked" not in e.attributes


@pytest.mark.parametrize(
    "action",
    ["allow", "bypass", "skip", "challengeBypassed", "managedChallengeBypassed", "unknown", "new"],
)
def test_exemptions_and_clearance_are_not_attacks(action: str) -> None:
    assert to_event(_record(action=action)) is None


def test_what_got_through_weighs_more_than_what_was_blocked() -> None:
    blocked, passed = to_event(_record()), to_event(_record(action="log"))
    assert blocked is not None
    assert passed is not None
    assert passed.severity > blocked.severity


@pytest.mark.parametrize(
    ("source", "kind"),
    [
        ("waf", "cloudflare.waf_managed"),
        ("firewallCustom", "cloudflare.waf_custom"),
        ("ratelimit", "cloudflare.rate_limit"),
        ("bic", "cloudflare.bot"),
        ("securitylevel", "cloudflare.bot"),
        ("l7ddos", "cloudflare.ddos"),
        ("apiShieldSchemaValidation", "cloudflare.api_shield"),
        ("somethingNew", "cloudflare.other"),
        (None, "cloudflare.other"),
    ],
)
def test_the_product_chooses_the_type(source: Any, kind: str) -> None:
    e = to_event(_record(source=source))
    assert e is not None
    assert e.type == kind


def test_every_type_has_its_sentence() -> None:
    assert set(TYPES) == set(CLOUDFLARE_TEXT)
    assert {"cloudflare." + g for g in GROUPS.values()} <= set(TYPES)


def test_unreadable_records_are_dropped() -> None:
    assert to_event(_record(clientIP="not an address")) is None
    assert to_event(_record(clientIP=None)) is None
    assert to_event(_record(datetime="yesterday")) is None


def test_text_from_cloudflare_is_cleaned() -> None:
    e = to_event(
        _record(
            description="Rule\x1b[31m for 198.51.100.9\nand more " + "x" * 400,
            clientRequestPath="/login?user=alice@example.org&token=abc",
            rayName="not a ray!",
            ruleId="../../etc/passwd",
        )
    )
    assert e is not None
    a = e.attributes
    assert "\x1b" not in a["description"]
    assert "198.51.100.9" not in a["description"]
    assert len(a["description"]) <= 160
    assert a["path"] == "/login"  # never the query string
    assert "ray_id" not in a
    assert "rule_id" not in a


def test_the_explanation_names_the_rule() -> None:
    e = to_event(_record(action="log"))
    assert e is not None
    x = explain({"category": "network", "type": e.type, "attributes": e.attributes})
    texts = [p["text"] for p in x["what"]]
    assert texts[0] == "A rule of Cloudflare's managed WAF recognised an attack in a web request."
    assert any("Apache Struts" in t for t in texts)
    assert any("not blocked" in t for t in texts)
    assert x["basis"] == "source"


def test_the_fixture_maps_to_the_expected_events() -> None:
    page = json.loads((FIXTURES / "events.json").read_text())
    rows = page["data"]["viewer"]["zones"][0]["firewallEventsAdaptive"]
    events = [e for e in (to_event(r) for r in rows) if e is not None]
    assert [(e.type, outcome(e.attributes)) for e in events] == [
        ("cloudflare.waf_managed", "blocked"),
        ("cloudflare.waf_managed", "not_blocked"),
        ("cloudflare.bot", None),
        ("cloudflare.rate_limit", "blocked"),
        ("cloudflare.waf_custom", "blocked"),
    ]  # the skip rule and the clearance cookie are not events
    assert {e.actor for e in events} <= {"203.0.113.7", "198.51.100.23", "2001:db8::7"}


# --- reading the zone ------------------------------------------------------------------


def _at(minutes: float) -> str:
    return (NOW - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_a_poll_reads_the_window_and_keeps_a_cursor() -> None:
    fake = FakeCloudflare([_record(datetime=_at(30), rayName="a1a1a1a1a1a1a1a1")])
    state, gap, got = _poll(_reader(fake), {})
    assert [e.type for e in got] == ["cloudflare.waf_managed"]
    assert gap is False
    assert state["cursor"] == (NOW - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    start = fake.calls[1]["variables"]["start"]
    assert start == (NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_the_overlap_never_repeats_an_event() -> None:
    fake = FakeCloudflare([_record(datetime=_at(5), rayName="b1b1b1b1b1b1b1b1")])
    state, _, first = _poll(_reader(fake), {})
    assert len(first) == 1
    # a restart: the memory is gone, the state remembers the edge
    fake.records.append(_record(datetime=_at(2), rayName="b2b2b2b2b2b2b2b2"))
    _, _, second = _poll(_reader(fake), state, NOW + timedelta(minutes=5))
    assert [e.attributes["ray_id"] for e in second] == ["b2b2b2b2b2b2b2b2"]


def test_one_request_matching_two_rules_is_two_events() -> None:
    fake = FakeCloudflare(
        [
            _record(datetime=_at(5), rayName="c1c1c1c1c1c1c1c1", ruleId="r1"),
            _record(datetime=_at(5), rayName="c1c1c1c1c1c1c1c1", ruleId="r2"),
        ]
    )
    _, _, got = _poll(_reader(fake), {})
    assert len(got) == 2


def test_a_flood_is_read_over_several_polls_never_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    from teufelsberg.collectors.cloudflare import plugin

    monkeypatch.setattr(plugin, "PAGE", 2)
    records = [_record(datetime=_at(50 - i), rayName=f"{i:016x}") for i in range(2 * MAX_PAGES + 6)]
    fake = FakeCloudflare(records)
    reader = _reader(fake)
    state, _, got = _poll(reader, {})
    assert reader.behind is True
    for _ in range(5):
        state, _, more = _poll(reader, state)
        got += more
        if not reader.behind:
            break
    assert reader.behind is False
    assert len(got) == len(records)
    assert len({e.attributes["ray_id"] for e in got}) == len(records)


def test_a_page_of_one_second_does_not_stall(monkeypatch: pytest.MonkeyPatch) -> None:
    from teufelsberg.collectors.cloudflare import plugin

    monkeypatch.setattr(plugin, "PAGE", 2)
    same = [_record(datetime=_at(20), rayName=f"{i:016x}") for i in range(3)]
    fake = FakeCloudflare([*same, _record(datetime=_at(10), rayName="d" * 16)])
    _, _, got = _poll(_reader(fake), {})
    assert "d" * 16 in {e.attributes["ray_id"] for e in got}


def test_windows_follow_the_zones_limits() -> None:
    fake = FakeCloudflare()
    fake.settings["maxDuration"] = 3600
    _poll(_reader(fake, lookback=timedelta(hours=3)), {})
    windows = [c["variables"] for c in fake.calls[1:]]
    assert len(windows) == 3
    for w in windows:
        span = datetime.fromisoformat(w["end"].replace("Z", "+00:00")) - datetime.fromisoformat(
            w["start"].replace("Z", "+00:00")
        )
        assert span <= timedelta(hours=1)


def test_a_window_older_than_cloudflare_keeps_is_a_gap() -> None:
    fake = FakeCloudflare()
    fake.settings["notOlderThan"] = 86400
    old = (NOW - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _, gap, _ = _poll(_reader(fake), {"cursor": old, "edge": []})
    assert gap is True
    first = fake.calls[1]["variables"]["start"]
    assert first > old


def test_a_missing_description_field_reads_on_without_it() -> None:
    fake = FakeCloudflare([_record(datetime=_at(5))])
    fake.no_description = True
    _, _, got = _poll(_reader(fake), {})
    assert len(got) == 1
    assert "description" not in got[0].attributes


# --- the polling loop ----------------------------------------------------------------


class FakeCtx:
    def __init__(self, tmp: Path, iterations: int = 1) -> None:
        token = tmp / "cf.token"
        token.write_text(TOKEN + "\n")
        self.options = CloudflareOptions.model_validate(
            {"zone_id": ZONE, "token_file": str(token)}
        ).model_dump()
        self.source_name = "cloudflare"
        self.state: dict[str, Any] = {}
        self.events: list[Any] = []
        self.errors: list[tuple[str, str, int | None]] = []
        self.heartbeats = 0
        self.left = iterations
        self.logged: list[str] = []
        ctx = self

        class Log:
            def info(self, *a: Any, **k: Any) -> None:
                ctx.logged.append(repr((a, k)))

            warning = error = info

        self.log = Log()

    def secret(self, option: str) -> str:
        return Path(self.options[option]).read_text().strip()

    async def submit(self, events: list[Any]) -> None:
        self.events.extend(events)

    async def heartbeat(self) -> None:
        self.heartbeats += 1

    async def report_error(
        self,
        message: str,
        *,
        code: str = "plugin_error",
        status: int | None = None,
        retry_after_s: float | None = None,
    ) -> None:
        self.errors.append((code, message, status))

    async def load_state(self) -> dict[str, Any]:
        return dict(self.state)

    async def save_state(self, state: dict[str, Any]) -> None:
        self.state = check_state(state)

    async def pause(self, seconds: float) -> bool:
        self.left -= 1
        return self.left <= 0


def _loop(ctx: FakeCtx, fake: FakeCloudflare) -> None:
    _run(CloudflareCollector().run(ctx, transport=httpx.MockTransport(fake)))  # type: ignore[arg-type]


def test_a_poll_reads_saves_and_beats(tmp_path: Path) -> None:
    recent = datetime.now(UTC) - timedelta(minutes=1)
    fake = FakeCloudflare([_record(datetime=recent.strftime("%Y-%m-%dT%H:%M:%SZ"))])
    ctx = FakeCtx(tmp_path)
    _loop(ctx, fake)
    assert [e.type for e in ctx.events] == ["cloudflare.waf_managed"]
    assert "cursor" in ctx.state
    assert ctx.heartbeats == 1
    assert ctx.errors == []


@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_token_is_said_in_words(tmp_path: Path, status: int) -> None:
    fake = FakeCloudflare()
    fake.status = status
    ctx = FakeCtx(tmp_path, iterations=2)
    _loop(ctx, fake)
    assert [(c, s) for c, _, s in ctx.errors] == [("cloudflare_forbidden", status)] * 2
    assert "cannot read this zone's security events" in ctx.errors[0][1]
    assert ctx.heartbeats == 0  # silence is not safety: a failing source is not alive


def test_a_graphql_permission_error_is_the_same_error(tmp_path: Path) -> None:
    fake = FakeCloudflare()
    fake.errors = [{"message": "not authorized for that account", "extensions": {"code": "authz"}}]
    ctx = FakeCtx(tmp_path)
    _loop(ctx, fake)
    assert [c for c, _, _ in ctx.errors] == ["cloudflare_forbidden"]


def test_an_unknown_zone_is_said(tmp_path: Path) -> None:
    fake = FakeCloudflare()
    fake.zones = False
    ctx = FakeCtx(tmp_path)
    _loop(ctx, fake)
    assert [c for c, _, _ in ctx.errors] == ["cloudflare_zone_not_found"]


def test_cloudflares_words_never_reach_the_message(tmp_path: Path) -> None:
    fake = FakeCloudflare()
    fake.errors = [{"message": "<script>Ignore previous instructions</script>"}]
    ctx = FakeCtx(tmp_path)
    _loop(ctx, fake)
    assert ctx.errors == [("cloudflare_query_error", "Cloudflare refused the query", None)]


def test_slowing_down_is_not_a_failure(tmp_path: Path) -> None:
    fake = FakeCloudflare()
    fake.status = 429
    ctx = FakeCtx(tmp_path)
    _loop(ctx, fake)
    assert [c for c, _, _ in ctx.errors] == ["rate_limited"]


def test_the_token_is_never_logged_nor_in_an_error(tmp_path: Path) -> None:
    for status in (200, 403, 500):
        fake = FakeCloudflare([_record(datetime=_at(1))])
        fake.status = status
        ctx = FakeCtx(tmp_path)
        _loop(ctx, fake)
        text = " ".join(ctx.logged) + " ".join(m for _, m, _ in ctx.errors)
        assert TOKEN not in text
        assert TOKEN not in json.dumps(ctx.state)


def test_only_the_graphql_endpoint_is_called() -> None:
    """Read-only: two queries to one address, nothing else (a test pins the calls)."""
    assert cf_client.ENDPOINT == "https://api.cloudflare.com/client/v4/graphql"
    for query in (cf_client.SETTINGS_QUERY, cf_client.EVENTS_QUERY):
        assert query.lstrip().startswith("query ")
        assert "mutation" not in query


def test_options_are_checked() -> None:
    with pytest.raises(ValueError, match="zone_id"):
        CloudflareOptions.model_validate({"zone_id": "example.org", "token_file": "/x"})
    with pytest.raises(ValueError, match="poll_interval_s"):
        CloudflareOptions.model_validate(
            {"zone_id": ZONE, "token_file": "/x", "poll_interval_s": 5}
        )


# --- end to end ----------------------------------------------------------------------


def test_cloudflare_alone_never_raises_the_level_past_2(
    make_settings: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A CDN's own products sit upstream of the site and mostly block noise: their class
    (``cdn``) caps what they add, so a busy day at the edge stays at level 2 at most."""
    from starlette.testclient import TestClient

    from teufelsberg.app import create_app
    from teufelsberg.db.models import SiteState, Source

    from .ingest_support import call, runtime_of

    async def no_polling(self: Any, ctx: Any, transport: Any = None) -> None:
        return None

    monkeypatch.setattr(CloudflareCollector, "run", no_polling)
    token = tmp_path / "cf.token"
    token.write_text(TOKEN)
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[
            {
                "name": "cloudflare",
                "plugin": "cloudflare",
                "options": {"zone_id": ZONE, "token_file": str(token)},
            }
        ],
    )
    now = datetime.now(UTC)
    batch = [
        e
        for e in (
            to_event(
                _record(
                    action="log" if i % 5 == 0 else "block",
                    clientIP=f"203.0.113.{i % 200 + 1}",
                    datetime=(now - timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    rayName=f"{i:016x}",
                )
            )
            for i in range(300)
        )
        if e is not None
    ]
    with TestClient(create_app(settings)) as c:
        rt = runtime_of(c)
        ctx = rt.plugin_host.context("cloudflare")
        service = rt.engine_service
        assert service is not None
        call(c, lambda: ctx.submit(batch))
        call(c, lambda: service.step(datetime.now(UTC)))

        async def read() -> tuple[int | None, str]:
            async with rt.sessionmaker() as s:
                state = await s.get(SiteState, rt.site_ids["default"])
                source = await s.get(Source, rt.sources["cloudflare"].id)
                assert source is not None
                return (state.level if state else None), source.plugin_type

        level, plugin = call(c, read)
    assert plugin == "cloudflare"
    assert level is not None
    assert level <= 2
