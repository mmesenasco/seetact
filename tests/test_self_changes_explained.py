"""Changes to seetact itself on the Overview (ADR 0065): one line when there are several
kinds, and an admin can mark each kind as explained in one step, audited per event."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update
from starlette.testclient import TestClient

from teufelsberg.db.models import AuditEntry, Event

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of
from .test_self_signals import _audit, _events, _run, c, hooked  # noqa: F401 - fixtures


def _changes(c: TestClient) -> None:  # noqa: F811
    _audit(c, "vault.key_rotated", {"reindexed": 1})
    _audit(c, "notification.channel_changed", {"name": "team"})
    _audit(c, "notification.channel_deleted", {"name": "ops"})
    _run(c)


def _dismissed_entries(c: TestClient) -> int:  # noqa: F811
    async def go() -> int:
        async with runtime_of(c).sessionmaker() as s:
            return int(
                await s.scalar(select(func.count()).where(AuditEntry.action == "event.dismissed"))
                or 0
            )

    return call(c, go)  # type: ignore[no-any-return]


def test_several_kinds_fold_into_one_line(c: TestClient) -> None:  # noqa: F811
    _changes(c)
    login(c)
    page = c.get("/?site=north").text
    assert "Changes to seetact itself" in page
    assert "2 kinds of change, 3 times in the last 7 days" in page
    assert page.count('action="/sites/north/self-changes/explain"') == 2
    assert "Mark 2 events as explained" in page
    assert "Mark 1 event as explained" in page


def test_marking_a_kind_as_explained_dismisses_its_events_one_by_one(c: TestClient) -> None:  # noqa: F811
    _changes(c)
    login(c)
    before = _dismissed_entries(c)
    r = c.post(
        "/sites/north/self-changes/explain",
        data={
            "type": "seetact.notify.channel_changed",
            "reason": "I moved the team channel to the new webhook",
            "csrf_token": csrf_header(c)["X-CSRF-Token"],
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    assert r.headers["location"] == "/?site=north#attention"
    assert _dismissed_entries(c) == before + 2
    page = c.get("/?site=north").text
    # one kind left: no fold, its own line
    assert "Changes to seetact itself" not in page
    assert page.count('action="/sites/north/self-changes/explain"') == 1
    # a new change raises the line again
    _audit(c, "notification.channel_changed", {"name": "team"})
    _run(c)
    assert "Changes to seetact itself" in c.get("/?site=north").text


def test_only_changes_to_seetact_of_a_known_site(c: TestClient) -> None:  # noqa: F811
    _changes(c)
    login(c)
    form = {"reason": "a reason", "csrf_token": csrf_header(c)["X-CSRF-Token"]}
    r = c.post(
        "/sites/nowhere/self-changes/explain", data={"type": "seetact.vault.key_changed", **form}
    )
    assert r.status_code == 404
    r = c.post("/sites/north/self-changes/explain", data={"type": "honeypot.login", **form})
    assert r.status_code == 422
    assert {e[1] for e in _events(c)} >= {"seetact.vault.key_changed"}


def test_show_the_events_finds_changes_older_than_a_day(c: TestClient) -> None:  # noqa: F811
    """The Overview counts 7 days, the list of episodes reads 24 hours: its link must show
    what was counted, and an empty list must say where the latest match is."""
    _changes(c)
    kind = "seetact.vault.key_changed"
    north = runtime_of(c).site_ids["north"]

    async def age() -> str:
        then = datetime.now(UTC) - timedelta(days=2)
        async with runtime_of(c).sessionmaker.begin() as s:
            await s.execute(
                update(Event).where(Event.type == kind).values(received_at=then, last_seen_at=then)
            )
            return str(
                await s.scalar(select(Event.id).where(Event.type == kind, Event.site_id == north))
            )

    event_id = call(c, age)
    login(c)
    home = c.get("/?site=north").text
    link = f"/events?view=all&amp;site=north&amp;type={kind}"
    assert f'href="{link}"' in home
    assert f'href="/events/{event_id}"' in c.get(link.replace("&amp;", "&")).text

    episodes = c.get(f"/events?site=north&type={kind}").text
    assert "No events in these 24 hours match. The latest one before them:" in episodes
    assert "Show every matching event" in episodes
    assert ">Older</a>" in episodes
