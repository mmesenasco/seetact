"""Events about seetact itself (ADR 0065): what the core audits becomes events of the
category ``self``, always notified, never part of the level."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import self_signals
from teufelsberg.app import create_app
from teufelsberg.bootstrap import create_user
from teufelsberg.config import Settings
from teufelsberg.db.models import Event, NotificationOutbox, Site, Source
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.explain import explain
from teufelsberg.guides import load_guides
from teufelsberg.notify import render, syslog
from teufelsberg.plugins.registry import available_plugins
from teufelsberg.vault import PII

from .conftest import csrf_header, login
from .ingest_support import call, push, runtime_of

ATTACKER = "203.0.113.7"


@pytest.fixture
def hooked(make_settings: Callable[..., Settings], secret_file: Path) -> Settings:
    """Two sites, a source each, and one channel that asked only for level changes."""
    return make_settings(
        sites=[
            {"name": "north", "internal_networks": ["192.0.2.0/24"]},
            {"name": "south", "internal_networks": ["198.51.100.0/24"]},
        ],
        sources=[
            {"name": "northecho", "plugin": "echo", "site": "north", "secret_file": secret_file},
            {"name": "southecho", "plugin": "echo", "site": "south", "secret_file": secret_file},
        ],
        notifications=[
            {
                "name": "team",
                "kind": "webhook",
                "url": "https://hooks.example.com/seetact",
                "secret_file": secret_file,
                "changes": ["level"],
                "min_level": 4,
            }
        ],
    )


@pytest.fixture
def c(hooked: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(hooked), client=("192.0.2.10", 1)) as client:
        yield client


def _audit(c: TestClient, action: str, details: dict[str, Any], **kw: Any) -> None:
    rt = runtime_of(c)
    args: dict[str, Any] = {
        "chain_id": GLOBAL_CHAIN,
        "site_id": None,
        "actor_type": "system",
        "actor_id": "system",
        "subject": "test",
        **kw,
    }
    call(c, lambda: rt.writer.append_audit(action=action, details=details, **args))


def _run(c: TestClient) -> None:
    rt = runtime_of(c)
    call(c, lambda: rt.self_signals.run_once(datetime.now(UTC)))


def _events(c: TestClient) -> list[tuple[str, str, int, dict[str, Any], str | None]]:
    """(site name, type, count, attributes, actor) of every self event."""

    async def go() -> list[tuple[str, str, int, dict[str, Any], str | None]]:
        async with runtime_of(c).sessionmaker() as s:
            rows = (
                await s.execute(
                    select(Site.name, Event.type, Event.count, Event.attributes, Event.actor)
                    .join(Site, Site.id == Event.site_id)
                    .where(Event.category == "self")
                    .order_by(Site.name, Event.type)
                )
            ).all()
            return [tuple(r) for r in rows]  # type: ignore[misc]

    return call(c, go)


def _notices(c: TestClient) -> list[dict[str, Any]]:
    async def go() -> list[dict[str, Any]]:
        async with runtime_of(c).sessionmaker() as s:
            rows = await s.scalars(
                select(NotificationOutbox).where(NotificationOutbox.kind == "self")
            )
            return [r.payload for r in rows]

    return call(c, go)


def _fail(c: TestClient, who: str = "nobody", ip: str = ATTACKER) -> None:
    _audit(c, "auth.login_failed", {"login": PII("username", who), "client_ip": PII("ip", ip)})


# --- start ----------------------------------------------------------------------------------


def test_history_is_not_replayed_at_the_first_start(c: TestClient) -> None:
    # the bootstrap admin was created before the loop started: no signal about it
    _run(c)
    assert _events(c) == []


def test_each_site_has_an_internal_source_nobody_manages(c: TestClient) -> None:
    async def go() -> list[tuple[str, str, str]]:
        async with runtime_of(c).sessionmaker() as s:
            rows = await s.execute(
                select(Source.config_ref, Source.origin, Source.status).where(
                    Source.origin == "core"
                )
            )
            return sorted(tuple(r) for r in rows)  # type: ignore[misc]

    assert call(c, go) == [("seetact.north", "core", "ok"), ("seetact.south", "core", "ok")]
    login(c)
    names = [s["name"] for s in c.get("/api/v1/sources").json()]
    assert "seetact.north" not in names
    assert "northecho" in names
    assert c.get("/api/v1/sources/seetact.north").status_code == 404
    assert "seetact.north" not in c.get("/settings/sources").text


# --- failed sign-ins ---------------------------------------------------------------------


def test_failed_sign_ins_become_one_event_from_the_threshold(c: TestClient) -> None:
    for _ in range(self_signals.FAILURE_THRESHOLD - 1):
        _fail(c)
    _run(c)
    assert _events(c) == []
    _fail(c)
    _run(c)
    events = _events(c)
    # nobody has that login: every site hears of it
    assert [(e[0], e[1], e[2]) for e in events] == [
        ("north", "seetact.signin.failures", 5),
        ("south", "seetact.signin.failures", 5),
    ]
    assert events[0][4] == ATTACKER
    # the attempted name is a pseudonym, never in clear
    assert "nobody" not in str(events[0][3])
    assert any(k.endswith("_pseudonym") for k in events[0][3])
    (notice,) = _notices(c)  # one message per channel, naming both sites
    assert notice["type"] == "self_signal"
    assert notice["signal"] == "seetact.signin.failures"
    assert notice["sites"] == ["north", "south"]
    assert ATTACKER not in str(notice)
    _fail(c)
    _run(c)
    assert [e[2] for e in _events(c)] == [6, 6]
    assert len(_notices(c)) == 1  # a repeat grows the count, without a new message


def test_failures_from_many_addresses_on_one_account_count_together(c: TestClient) -> None:
    for i in range(self_signals.FAILURE_THRESHOLD):
        _fail(c, who="admin", ip=f"203.0.113.{10 + i}")
    _run(c)
    assert {e[1] for e in _events(c)} == {"seetact.signin.failures"}


def test_failures_for_an_account_go_to_its_sites(c: TestClient) -> None:
    rt = runtime_of(c)
    call(
        c,
        lambda: create_user(
            rt.writer, "nora", "pw-north-1234", "viewer", False, "cli", site="north"
        ),
    )
    _run(c)  # creating a viewer is no signal
    assert _events(c) == []
    for i in range(self_signals.FAILURE_THRESHOLD):
        _fail(c, who="nora", ip=f"198.51.100.{20 + i}")
    _run(c)
    events = _events(c)
    assert [(e[0], e[1]) for e in events] == [("north", "seetact.signin.failures")]
    assert any(k.endswith("_ref") for k in events[0][3])  # an account: a vault token
    assert "nora" not in str(events[0][3])


def test_real_failed_sign_ins_are_signalled(c: TestClient) -> None:
    for _ in range(self_signals.FAILURE_THRESHOLD):
        assert login(c, password="wrong") == 401
    _run(c)
    assert {e[1] for e in _events(c)} == {"seetact.signin.failures"}


# --- a new place -------------------------------------------------------------------------


def _signed_in(c: TestClient, user_id: str, ip: str) -> None:
    _audit(
        c,
        "auth.login",
        {"client_ip": PII("ip", ip)},
        actor_type="user",
        actor_id=user_id,
        subject=f"user:{user_id}",
    )


def _admin_id(c: TestClient) -> str:
    from teufelsberg.db.models import User

    async def go() -> str:
        async with runtime_of(c).sessionmaker() as s:
            return str(await s.scalar(select(User.id).where(User.login == "admin")))

    return call(c, go)


def test_a_sign_in_from_a_new_network_is_signalled_once(c: TestClient) -> None:
    uid = _admin_id(c)
    _signed_in(c, uid, "192.0.2.10")  # the first place known: nothing to compare with
    _run(c)
    assert _events(c) == []
    _signed_in(c, uid, "192.0.2.77")  # the same /24
    _run(c)
    assert _events(c) == []
    _signed_in(c, uid, ATTACKER)
    _run(c)
    assert {(e[0], e[1]) for e in _events(c)} == {
        ("north", "seetact.signin.new_place"),
        ("south", "seetact.signin.new_place"),
    }
    _signed_in(c, uid, "203.0.113.99")  # now a known network
    _run(c)
    assert [e[2] for e in _events(c)] == [1, 1]


def test_places_older_than_90_days_are_forgotten(c: TestClient) -> None:
    from teufelsberg.db.models import SignInPlace

    uid = _admin_id(c)
    _signed_in(c, uid, "192.0.2.10")
    _run(c)
    rt = runtime_of(c)
    later = datetime.now(UTC) + timedelta(days=91)
    call(c, lambda: rt.self_signals.run_once(later))

    async def left() -> int:
        async with rt.sessionmaker() as s:
            return len((await s.scalars(select(SignInPlace))).all())

    assert call(c, left) == 0


# --- one action, one type ----------------------------------------------------------------

CASES: list[tuple[str, dict[str, Any], str | None]] = [
    ("token.created", {"scopes": ["read", "admin"], "sites": None}, "seetact.token.admin_created"),
    ("token.created", {"scopes": ["read"], "sites": None}, None),
    ("user.created", {"login": PII("username", "eve"), "role": "admin"}, "seetact.admin.created"),
    ("user.created", {"login": PII("username", "vic"), "role": "viewer"}, None),
    (
        "user.changed",
        {"from": {"role": "viewer", "sites": {}}, "to": {"role": "admin", "sites": {}}},
        "seetact.admin.created",
    ),
    (
        "user.changed",
        {"from": {"role": None, "sites": {}}, "to": {"role": None, "sites": {"north": "admin"}}},
        "seetact.admin.created",
    ),
    (
        "user.changed",
        {"from": {"role": "admin", "sites": {}}, "to": {"role": "viewer", "sites": {}}},
        None,
    ),
    ("auth.break_glass_used", {}, "seetact.break_glass.used"),
    ("user.second_factor_reset", {}, "seetact.second_factor.removed"),
    ("user.second_factor_removed", {}, "seetact.second_factor.removed"),
    ("auth.local_sign_in_changed", {"on": False}, "seetact.access.changed"),
    ("sso.changed", {"fields": ["issuer"]}, "seetact.access.changed"),
    ("sso.removed", {}, "seetact.access.changed"),
    # ordinary changes stay in the audit chain (ADR 0065, amended 2026-12-16)
    ("ai.connection_created", {"name": "x", "key": True}, None),
    ("ai.connection_changed", {"name": "x", "fields": [], "key": True}, None),
    ("ai.connection_deleted", {"name": "x"}, None),
    ("credential.set", {"source": "x", "option": "api_key_file"}, None),
    ("actuator.created", {"name": "x"}, None),
    ("actuator.credential_set", {"name": "x", "option": "password_file"}, None),
    ("actuator.changed", {"name": "x", "dry_run": True, "armed": False}, None),
    ("actuator.changed", {"name": "x", "enabled": True, "armed": True}, "seetact.responder.armed"),
    ("actuator.deleted", {"name": "x"}, None),
    ("autonomy.envelope_changed", {"action": "block_address", "widened": False}, None),
    (
        "autonomy.envelope_changed",
        {"action": "block_address", "widened": True},
        "seetact.autonomy.widened",
    ),
    ("actions.switch_changed", {"on": False}, None),
    ("actions.switch_changed", {"on": True}, "seetact.actions.resumed"),
    ("vault.key_rotated", {"reindexed": 1}, "seetact.vault.key_changed"),
    ("vault.key_adopted", {"reindexed": 1}, "seetact.vault.key_changed"),
    ("backup.restored", {"heads": 2}, "seetact.backup.restored"),
    ("notification.channel_changed", {"name": "team"}, "seetact.notify.channel_changed"),
    ("notification.channel_deleted", {"name": "team"}, "seetact.notify.channel_changed"),
    ("notification.channel_created", {"name": "team"}, None),
    ("event.dismissed", {}, None),
]


@pytest.mark.parametrize(("action", "details", "expected"), CASES)
def test_each_action_maps_to_its_type(
    c: TestClient, action: str, details: dict[str, Any], expected: str | None
) -> None:
    _audit(c, action, details, subject="user:00000000-0000-0000-0000-000000000000")
    _run(c)
    assert {e[1] for e in _events(c)} == ({expected} if expected else set())


def test_a_widened_envelope_is_signalled_on_its_site(c: TestClient) -> None:
    site_id = runtime_of(c).site_ids["south"]
    _audit(
        c,
        "autonomy.envelope_changed",
        {"action": "block_address", "widened": True},
        chain_id=site_id,
        site_id=site_id,
        subject="autonomy:block_address",
    )
    _run(c)
    (event,) = _events(c)
    assert (event[0], event[1]) == ("south", "seetact.autonomy.widened")
    assert event[3]["action"] == "block_address"


def test_the_label_of_a_signal() -> None:
    from teufelsberg.self_signals import TYPES, kind_of

    assert kind_of("seetact.signin.failures") == "attempt"
    assert kind_of("seetact.decoy.used") == "attempt"
    assert kind_of("seetact.autonomy.widened") == "change"
    assert {kind_of(t) for t in TYPES} == {"attempt", "change"}


def test_a_site_admin_is_signalled_on_that_site_only(c: TestClient) -> None:
    _audit(
        c,
        "user.created",
        {"login": PII("username", "sam"), "sites": {"south": "admin"}},
    )
    _run(c)
    assert [(e[0], e[1]) for e in _events(c)] == [("south", "seetact.admin.created")]


# --- never the level, always a message --------------------------------------------------


def test_self_events_never_move_the_level(c: TestClient) -> None:
    rt = runtime_of(c)
    service = rt.engine_service
    assert service is not None
    now = datetime.now(UTC)
    call(c, lambda: service.step(now))
    login(c)
    before = {x["site"]: x["level"] for x in c.get("/api/v1/level").json()}
    for _ in range(3 * self_signals.FAILURE_THRESHOLD):
        _fail(c)
    _audit(c, "auth.break_glass_used", {})
    _run(c)
    call(c, lambda: service.step(now + timedelta(seconds=30)))
    assert len(_events(c)) == 4
    assert {x["site"]: x["level"] for x in c.get("/api/v1/level").json()} == before


def test_plugins_cannot_send_the_category() -> None:
    for name, plugin in available_plugins().items():
        assert "self" not in plugin.extra_categories, name


def test_a_pushed_self_event_is_refused(c: TestClient) -> None:
    body = {"category": "self", "type": "seetact.decoy.used", "severity": 90, "actor": ATTACKER}
    assert push(c, "northecho", body).status_code in (202, 422)
    assert _events(c) == []


def test_the_overview_lists_recent_signals(c: TestClient) -> None:
    _audit(c, "auth.break_glass_used", {})
    _run(c)
    login(c)
    page = c.get("/?site=north").text
    assert "An emergency account was used" in page


def test_a_dismissed_signal_leaves_the_overview(c: TestClient) -> None:
    _audit(c, "auth.break_glass_used", {})
    _run(c)
    login(c)
    c.headers.update(csrf_header(c))
    (item,) = c.get(
        "/api/v1/events", params={"site": "north", "type": "seetact.break_glass.used"}
    ).json()["items"]
    r = c.post(
        f"/api/v1/events/{item['id']}/dismiss",
        json={"category": "authorized_activity", "reason": "planned recovery drill"},
    )
    assert r.status_code == 200, r.text
    assert "An emergency account was used" not in c.get("/?site=north").text


# --- words and guides --------------------------------------------------------------------


@pytest.mark.parametrize("kind", sorted(self_signals.TYPES))
def test_every_type_says_what_it_means(kind: str) -> None:
    x = explain({"category": "self", "type": kind, "attributes": {}})
    assert x["basis"] == "source"
    assert x["what"][0]["text"]
    assert x["means"]


def test_the_category_has_a_guide() -> None:
    assert load_guides().pick(category="self") is not None


def test_self_notifications_render_for_every_channel() -> None:
    from teufelsberg.notify.event import self_event

    at = datetime(2026, 12, 12, 18, tzinfo=UTC)
    event = self_event(
        "seetact.signin.failures",
        ["north", "south"],
        at,
        event_id="e1",
        public_url="https://seetact.example.com",
    )
    assert event["link"] == "https://seetact.example.com/events/e1"
    assert "seetact" in render.title(event)
    assert ("Sites", "north, south") in render.facts(event)
    assert render.teams_body(event)
    assert render.slack_body(event)
    assert render.email_message(event, "seetact@example.com", ["it@example.com"])["Subject"]
    assert syslog.severity(event) <= 4
    assert "|self_signal|" in syslog.cef(event)


def test_a_new_vault_key_forgets_the_networks(c: TestClient) -> None:
    uid = _admin_id(c)
    _signed_in(c, uid, "192.0.2.10")
    _run(c)
    _audit(c, "vault.key_rotated", {"reindexed": 1})
    _signed_in(c, uid, ATTACKER)  # the first network known again: nothing to compare with
    _run(c)
    assert {e[1] for e in _events(c)} == {"seetact.vault.key_changed"}


def test_the_event_page_explains_and_guides(c: TestClient) -> None:
    _audit(c, "notification.channel_deleted", {"name": "team"})
    _run(c)
    login(c)
    (item,) = c.get("/api/v1/events", params={"site": "south"}).json()["items"]
    page = c.get(f"/events/{item['id']}").text
    assert "A notification channel was changed or removed in seetact." in page
    assert "Someone acted on seetact itself" in page


# --- how lists show them (ADR 0065, amended 2026-12-16) -------------------------------------


def _widened(c: TestClient) -> None:
    site_id = runtime_of(c).site_ids["south"]
    _audit(
        c,
        "autonomy.envelope_changed",
        {"action": "block_address", "widened": True},
        chain_id=site_id,
        site_id=site_id,
        subject="autonomy:block_address",
    )
    _run(c)


@pytest.mark.parametrize("view", ["", "&view=all"])
def test_the_events_list_marks_them_as_seetact_itself(c: TestClient, view: str) -> None:
    _widened(c)
    login(c)
    page = c.get(f"/events?site=south{view}").text
    assert "Change to seetact" in page
    assert "seetact may now do more on its own, without a person." in page
    assert "Not an event of your tools: seetact itself, on site south." in page
    assert "self: seetact.autonomy.widened" not in page  # never shown as a tool's event
    assert "Change to seetact" not in c.get(f"/events?site=south&about=tools{view}").text
    assert "Change to seetact" in c.get(f"/events?site=south&about=seetact{view}").text


def test_the_api_filters_them(c: TestClient) -> None:
    _widened(c)
    login(c)
    every = c.get("/api/v1/events", params={"site": "south"}).json()["items"]
    tools = c.get("/api/v1/events", params={"site": "south", "about": "tools"}).json()["items"]
    mine = c.get("/api/v1/events", params={"site": "south", "about": "seetact"}).json()["items"]
    assert [e["category"] for e in mine] == ["self"]
    assert all(e["category"] != "self" for e in tools)
    assert len(every) == len(tools) + len(mine)
    episodes = c.get("/api/v1/episodes", params={"site": "south", "about": "tools"}).json()
    assert all(i["category"] != "self" for ep in episodes["items"] for i in ep["items"])
    assert c.get("/api/v1/events", params={"about": "other"}).status_code == 422


def test_the_live_display_keeps_them_apart(c: TestClient) -> None:
    """Failed sign-ins from an outside address are about seetact, not an attack on the
    tools: out of the counters, the tactics and the feed, counted apart (ADR 0065)."""
    from teufelsberg import display_data

    for _ in range(self_signals.FAILURE_THRESHOLD):
        _fail(c)
    _widened(c)
    rt = runtime_of(c)
    display_data.forget(rt)
    for site, expected in (("north", 1), ("south", 2)):
        summary = call(c, lambda site=site: display_data.summary(rt, site))
        assert summary["counters"]["events"] == 0, site
        assert summary["counters"]["addresses"] == 0
        assert all(t["count"] == 0 for t in summary["tactics"])
        assert summary["seetact_open"] == expected
        feed = call(c, lambda site=site: display_data.feed(rt, site, None))
        assert feed["items"] == []
