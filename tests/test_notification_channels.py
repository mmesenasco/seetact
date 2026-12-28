"""Notification channels from the API and the Settings page (ADR 0045).

Secrets are sealed and never returned; YAML channels stay read-only; changes apply
without a restart and are audited with field names only."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import notifications_api
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, ChannelCredential, NotificationOutbox
from teufelsberg.notify import outbox
from teufelsberg.notify.store import ChannelStore, check_secret, reencrypt
from teufelsberg.vault import Vault

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

URL = "/api/v1/notifications/channels"
TEAMS_URL = "https://example.webhook.office.com/webhookb2/aaaa-bbbb/IncomingWebhook/cccc/dddd"
SLACK_URL = "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXXXXXXXXXX"
HMAC_KEY = "a-long-enough-signing-key-123"
SMTP_PASSWORD = "smtp-password-not-to-leak"


@pytest.fixture(autouse=True)
def _no_delivery(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The engine notifies at startup: nothing in these tests leaves the machine."""
    delivered: list[str] = []

    async def fake_send(channel: Any, event: dict[str, Any], delivery_id: str, **_: Any) -> None:
        delivered.append(channel.name)

    monkeypatch.setattr(outbox, "send", fake_send)
    return delivered


@pytest.fixture
def yaml_channel(tmp_path: Path) -> dict[str, Any]:
    url_file = tmp_path / "teams.url"
    url_file.write_text("https://teams.invalid/webhook\n", encoding="utf-8")
    return {"name": "from-yaml", "kind": "teams", "url_file": url_file}


@pytest.fixture
def make_client(
    make_settings: Callable[..., Settings], yaml_channel: dict[str, Any]
) -> Callable[..., TestClient]:
    def _make(**overrides: Any) -> TestClient:
        base: dict[str, Any] = {
            "sites": [{"name": "default"}, {"name": "branch"}],
            "notifications": [yaml_channel],
        }
        base.update(overrides)
        return TestClient(create_app(make_settings(**base)), client=("198.51.100.5", 1))

    return _make


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _teams(name: str = "it-team", **extra: Any) -> dict[str, Any]:
    return {"name": name, "kind": "teams", "credentials": {"url": TEAMS_URL}, **extra}


def _audit(c: TestClient) -> list[AuditEntry]:
    async def go() -> list[AuditEntry]:
        async with runtime_of(c).sessionmaker() as s:
            rows = await s.scalars(
                select(AuditEntry).where(AuditEntry.action.like("notification.%"))
            )
            return list(rows)

    return call(c, go)  # type: ignore[no-any-return]


# --- creating, reading -------------------------------------------------------------------


def test_a_teams_channel_is_stored_sealed_and_used_at_once(client: TestClient) -> None:
    r = client.post(URL, json=_teams(min_level=3, digest=True))
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["origin"] == "runtime"
    assert body["credentials"]["url"]["set"] is True
    assert TEAMS_URL not in r.text
    assert TEAMS_URL not in client.get(URL).text
    channel = runtime_of(client).channels["it-team"]  # no restart
    assert channel.url == TEAMS_URL
    assert channel.settings.min_level == 3
    assert channel.settings.digest is True

    async def stored() -> list[ChannelCredential]:
        async with runtime_of(client).sessionmaker() as s:
            return list(await s.scalars(select(ChannelCredential)))

    (row,) = call(client, stored)
    assert TEAMS_URL.encode() not in row.ciphertext
    assert row.field == "url"


def test_yaml_channels_are_listed_read_only(client: TestClient) -> None:
    listed = {c["name"]: c for c in client.get(URL).json()}
    assert listed["from-yaml"]["origin"] == "config"
    assert "url" not in listed["from-yaml"]
    assert "credentials" not in listed["from-yaml"]
    assert client.post(URL, json=_teams("from-yaml")).status_code == 409
    assert client.patch(f"{URL}/from-yaml", json={"revision": 0, "min_level": 4}).status_code == 409
    assert client.delete(f"{URL}/from-yaml?revision=0").status_code == 409


@pytest.mark.parametrize(
    ("body", "fragment"),
    [
        (_teams(credentials={"url": "https://attacker.example/hook"}), "webhook.office.com"),
        (_teams(credentials={"url": "http://example.webhook.office.com/x"}), "https"),
        (_teams(credentials={}), "url is needed"),
        ({"name": "s", "kind": "slack", "credentials": {"url": TEAMS_URL}}, "hooks.slack.com"),
        (
            {
                "name": "w",
                "kind": "webhook",
                "url": "https://hooks.example/x",
                "credentials": {"secret": "short"},
            },
            "16 characters",
        ),
        (
            {
                "name": "w",
                "kind": "webhook",
                "url": "http://hooks.example/x",
                "credentials": {"secret": HMAC_KEY},
            },
            "https",
        ),
        (
            {"name": "w", "kind": "webhook", "credentials": {"secret": HMAC_KEY}},
            "url",
        ),
        (_teams(sites=["nowhere"]), "no such site"),
        (_teams(name="Bad Name"), "name"),
        (_teams(credentials={"url": TEAMS_URL, "secret": HMAC_KEY}), "takes no secret"),
        (
            {
                "name": "m",
                "kind": "email",
                "to": ["it@example.com"],
                "smtp": {"host": "mail.example", "sender": "seetact@example.com", "username": "u"},
            },
            "smtp_password is needed",
        ),
        ({"name": "y", "kind": "syslog"}, "kind"),
    ],
)
def test_invalid_channels_are_refused(
    client: TestClient, body: dict[str, Any], fragment: str
) -> None:
    r = client.post(URL, json=body)
    assert r.status_code == 422, r.text
    assert fragment in r.text
    assert HMAC_KEY not in r.text
    assert "attacker.example/hook" not in r.text


def test_power_automate_and_webhook_hosts_are_accepted() -> None:
    flow = (
        "https://prod-12.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke"
    )
    assert check_secret("teams", "url", flow) == flow
    new = "https://default1234.56.environment.api.powerplatform.com/powerautomate/x"
    assert check_secret("teams", "url", new) == new
    with pytest.raises(ValueError, match="must point to"):
        check_secret("teams", "url", "https://webhook.office.com.attacker.example/x")


def test_email_and_webhook_channels(client: TestClient) -> None:
    mail = {
        "name": "mail",
        "kind": "email",
        "to": ["it@example.com", "soc@example.com"],
        "smtp": {"host": "mail.example", "sender": "seetact@example.com", "username": "seetact"},
        "credentials": {"smtp_password": SMTP_PASSWORD},
    }
    assert client.post(URL, json=mail).status_code == 201
    assert runtime_of(client).channels["mail"].smtp_password == SMTP_PASSWORD
    hook = {
        "name": "hook",
        "kind": "webhook",
        "url": "http://192.0.2.50:8080/in",
        "allow_http": True,
        "credentials": {"secret": HMAC_KEY},
    }
    r = client.post(URL, json=hook)
    assert r.status_code == 201, r.text
    assert r.json()["url"] == "http://192.0.2.50:8080/in"  # not a secret: the key is
    assert runtime_of(client).channels["hook"].secret == HMAC_KEY.encode()
    assert SMTP_PASSWORD not in client.get(URL).text
    assert HMAC_KEY not in client.get(URL).text


# --- changing, deleting --------------------------------------------------------------------


def test_changes_need_the_last_revision_and_keep_secrets(client: TestClient) -> None:
    client.post(URL, json=_teams())
    r = client.patch(f"{URL}/it-team", json={"revision": 1, "min_level": 4, "sites": ["branch"]})
    assert r.status_code == 200, r.text
    assert r.json()["revision"] == 2
    channel = runtime_of(client).channels["it-team"]
    assert channel.settings.min_level == 4
    assert channel.settings.sites == ["branch"]
    assert channel.url == TEAMS_URL  # kept
    stale = client.patch(f"{URL}/it-team", json={"revision": 1, "min_level": 5})
    assert stale.status_code == 409
    assert client.patch(f"{URL}/it-team", json={"revision": 2, "kind": "slack"}).status_code == 422
    new_url = TEAMS_URL.replace("dddd", "eeee")
    r = client.put(f"{URL}/it-team/credentials/url", json={"value": new_url, "revision": 2})
    assert r.status_code == 200, r.text
    assert runtime_of(client).channels["it-team"].url == new_url


def test_removing_the_smtp_user_drops_the_password(client: TestClient) -> None:
    mail = {
        "name": "mail",
        "kind": "email",
        "to": ["it@example.com"],
        "smtp": {"host": "mail.example", "sender": "seetact@example.com", "username": "u"},
        "credentials": {"smtp_password": SMTP_PASSWORD},
    }
    client.post(URL, json=mail)
    smtp = {"host": "mail.example", "sender": "seetact@example.com"}
    r = client.patch(f"{URL}/mail", json={"revision": 1, "smtp": smtp})
    assert r.status_code == 200, r.text
    assert r.json()["credentials"] == {}
    assert runtime_of(client).channels["mail"].smtp_password is None


def test_deleting_a_channel_fails_what_was_queued_for_it(client: TestClient) -> None:
    client.post(URL, json=_teams())
    runtime = runtime_of(client)
    now = datetime.now(UTC)

    async def queue() -> None:
        async with runtime.sessionmaker.begin() as s:
            s.add(
                NotificationOutbox(
                    site_id=runtime.site_ids["default"],
                    channel="it-team",
                    kind="level",
                    created_at=now,
                    status="pending",
                    attempts=0,
                    next_attempt_at=now,
                    payload={"type": "level_changed"},
                )
            )

    call(client, queue)
    assert client.delete(f"{URL}/it-team?revision=0").status_code == 409
    assert client.delete(f"{URL}/it-team?revision=1").status_code == 204
    assert "it-team" not in runtime.channels
    assert client.get(f"{URL}/it-team").status_code == 404
    call(client, lambda: runtime.notifier.run_once(datetime.now(UTC)))

    async def rows() -> list[NotificationOutbox]:
        async with runtime.sessionmaker() as s:
            query = select(NotificationOutbox).where(NotificationOutbox.channel == "it-team")
            return list(await s.scalars(query))

    (row,) = call(client, rows)
    assert (row.status, row.last_error) == ("failed", "channel_removed")


def test_the_audit_names_fields_never_values(client: TestClient) -> None:
    mail = {
        "name": "mail",
        "kind": "email",
        "to": ["anna@example.com"],
        "smtp": {"host": "mail.example", "sender": "seetact@example.com", "username": "u"},
        "credentials": {"smtp_password": SMTP_PASSWORD},
    }
    client.post(URL, json=mail)
    client.patch(f"{URL}/mail", json={"revision": 1, "to": ["bruno@example.com"]})
    client.post(URL, json=_teams())
    client.delete(f"{URL}/it-team?revision=1")
    entries = _audit(client)
    assert [e.action for e in entries] == [
        "notification.channel_created",
        "notification.channel_changed",
        "notification.channel_created",
        "notification.channel_deleted",
    ]
    text = json.dumps([e.details for e in entries])
    for secret in (SMTP_PASSWORD, TEAMS_URL, "anna@example.com", "bruno@example.com"):
        assert secret not in text
    assert entries[0].details["credentials"] == ["smtp_password"]
    assert entries[1].details["fields"] == ["to"]


def test_only_admins(make_client: Callable[..., TestClient]) -> None:
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        token = c.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
        c.cookies.clear()
        auth = {"Authorization": f"Bearer {token}"}
        assert c.get(URL, headers=auth).status_code == 403
        assert c.post(URL, json=_teams(), headers=auth).status_code == 403
        assert c.get("/api/v1/settings/digest", headers=auth).status_code == 200
        bad = {"weekday": "friday", "hour": 7, "revision": 0}
        assert c.put("/api/v1/settings/digest", json=bad, headers=auth).status_code == 403


# --- persistence, keys ---------------------------------------------------------------------


def test_channels_survive_a_restart(make_client: Callable[..., TestClient]) -> None:
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        assert c.post(URL, json=_teams()).status_code == 201
    with make_client() as c:
        assert runtime_of(c).channels["it-team"].url == TEAMS_URL


def test_a_yaml_channel_added_later_hides_the_runtime_one(
    make_client: Callable[..., TestClient], yaml_channel: dict[str, Any]
) -> None:
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        c.post(URL, json=_teams("it-team"))
    with make_client(notifications=[yaml_channel, {**yaml_channel, "name": "it-team"}]) as c:
        store = runtime_of(c).channel_store
        assert store.shadowed == ["it-team"]
        origins = [ch["origin"] for ch in store.public() if ch["name"] == "it-team"]
        assert origins == ["config"]


def test_vault_rotation_reencrypts_channel_secrets(client: TestClient) -> None:
    client.post(URL, json=_teams())
    runtime = runtime_of(client)
    new = Vault(bytes(range(32)))

    async def rotate() -> int:
        async with runtime.sessionmaker.begin() as s:
            return await reencrypt(s, runtime.vault, new)

    assert call(client, rotate) == 1

    async def reload() -> dict[str, Any]:
        channels: dict[str, Any] = {}
        await ChannelStore(runtime.sessionmaker, new, runtime.settings, channels).load()
        return channels

    assert call(client, reload)["it-team"].url == TEAMS_URL

    async def old_key() -> dict[str, Any]:
        channels: dict[str, Any] = {}
        store = ChannelStore(runtime.sessionmaker, runtime.vault, runtime.settings, channels)
        await store.load()
        return {"channels": channels, "public": store.public()}

    stale = call(client, old_key)
    assert "it-team" not in stale["channels"]  # cannot be opened: not usable, and said so
    assert [c["usable"] for c in stale["public"] if c["name"] == "it-team"] == [False]


# --- the test button -----------------------------------------------------------------------


def test_a_test_notification(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[tuple[str, dict[str, Any]]] = []

    async def fake_send(channel: Any, event: dict[str, Any], delivery_id: str) -> str | None:
        sent.append((channel.name, event))
        return "http_404" if channel.name == "from-yaml" else None

    monkeypatch.setattr(notifications_api, "send", fake_send)
    client.post(URL, json=_teams(sites=["branch"]))
    assert client.post(f"{URL}/it-team/test").json() == {
        "name": "it-team",
        "delivered": True,
        "error": None,
    }
    assert sent[0][1]["site"] == "branch"
    assert client.post(f"{URL}/from-yaml/test").json()["error"] == "http_404"
    assert client.post(f"{URL}/nowhere/test").status_code == 404


def test_a_webhook_channel_delivers_signed(client: TestClient) -> None:
    hook = {
        "name": "hook",
        "kind": "webhook",
        "url": "https://hooks.example/in",
        "credentials": {"secret": HMAC_KEY},
    }
    client.post(URL, json=hook)
    seen: list[httpx.Request] = []

    def receiver(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(204)

    from teufelsberg.notify.channels import send, sign

    channel = runtime_of(client).channels["hook"]
    error = call(
        client,
        lambda: send(channel, {"type": "test"}, "d1", transport=httpx.MockTransport(receiver)),
    )
    assert error is None
    request = seen[0]
    expected = sign(HMAC_KEY.encode(), request.headers["X-Teufelsberg-Timestamp"], request.content)
    assert request.headers["X-Teufelsberg-Signature"] == expected


# --- the digest schedule -------------------------------------------------------------------


def test_the_digest_schedule_is_a_runtime_setting(client: TestClient) -> None:
    assert client.get("/api/v1/settings/digest").json() == {
        "weekday": "monday",
        "hour": 8,
        "origin": "default",
        "revision": 0,
    }
    r = client.put("/api/v1/settings/digest", json={"weekday": "friday", "hour": 17, "revision": 0})
    assert r.status_code == 200, r.text
    assert r.json() == {"weekday": "friday", "hour": 17, "origin": "runtime", "revision": 1}
    assert runtime_of(client).settings_store.digest().weekday == "friday"
    stale = {"weekday": "monday", "hour": 8, "revision": 0}
    assert client.put("/api/v1/settings/digest", json=stale).status_code == 409
    bad = {"weekday": "someday", "hour": 8, "revision": 1}
    assert client.put("/api/v1/settings/digest", json=bad).status_code == 422


def test_a_digest_schedule_in_the_yaml_wins(make_client: Callable[..., TestClient]) -> None:
    with make_client(digest={"weekday": "sunday", "hour": 20}) as c:
        login(c)
        c.headers.update(csrf_header(c))
        assert c.get("/api/v1/settings/digest").json()["origin"] == "config"
        body = {"weekday": "monday", "hour": 8, "revision": 0}
        assert c.put("/api/v1/settings/digest", json=body).status_code == 409


# --- the page ------------------------------------------------------------------------------


def _form_csrf(c: TestClient) -> str:
    return c.headers["X-CSRF-Token"]


def test_the_page_lists_and_adds_channels(client: TestClient) -> None:
    page = client.get("/settings/notifications")
    assert page.status_code == 200
    assert "from-yaml" in page.text
    assert "Set in the configuration file" in page.text
    assert TEAMS_URL not in page.text
    form = client.get("/settings/notifications?new=slack")
    assert 'name="url_secret"' in form.text
    r = client.post(
        "/settings/notifications/new",
        data={
            "csrf_token": _form_csrf(client),
            "kind": "slack",
            "name": "ops",
            "url_secret": SLACK_URL,
            "changes": ["level", "confidence"],
            "min_level": "3",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    channel = runtime_of(client).channels["ops"]
    assert channel.url == SLACK_URL
    assert channel.settings.changes == ["level", "confidence"]
    edit = client.get("/settings/notifications?edit=ops")
    assert SLACK_URL not in edit.text
    assert 'name="revision" value="1"' in edit.text
    # an empty secret field keeps the stored one
    r = client.post(
        "/settings/notifications/ops/edit",
        data={
            "csrf_token": _form_csrf(client),
            "revision": "1",
            "min_level": "4",
            "changes": ["level"],
            "url_secret": "",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    assert runtime_of(client).channels["ops"].url == SLACK_URL
    assert runtime_of(client).channels["ops"].settings.min_level == 4


def test_the_page_shows_errors_without_echoing_secrets(client: TestClient) -> None:
    r = client.post(
        "/settings/notifications/new",
        data={
            "csrf_token": _form_csrf(client),
            "kind": "teams",
            "name": "it-team",
            "url_secret": "https://attacker.example/hook-secret",
            "changes": ["level"],
            "min_level": "1",
        },
    )
    assert r.status_code == 422
    assert "webhook.office.com" in r.text
    assert "hook-secret" not in r.text
    assert 'value="it-team"' in r.text  # what was typed comes back, secrets excepted


def test_the_page_needs_a_csrf_token(client: TestClient) -> None:
    client.headers.pop("X-CSRF-Token")
    r = client.post(
        "/settings/notifications/new",
        data={"kind": "slack", "name": "ops", "url_secret": SLACK_URL, "changes": ["level"]},
    )
    assert r.status_code in (400, 403)
    assert "ops" not in runtime_of(client).channels


def test_the_page_deletes_and_sets_the_digest(client: TestClient) -> None:
    client.post(URL, json=_teams())
    confirm = client.get("/settings/notifications?delete=it-team")
    assert "Delete channel it-team?" in confirm.text
    r = client.post(
        "/settings/notifications/it-team/delete",
        data={"csrf_token": _form_csrf(client), "revision": "1"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert "it-team" not in runtime_of(client).channels
    r = client.post(
        "/settings/notifications/digest",
        data={"csrf_token": _form_csrf(client), "weekday": "tuesday", "hour": "9", "revision": "0"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert runtime_of(client).settings_store.digest().hour == 9
