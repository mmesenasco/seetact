"""Notifications (ADR 0028): settings, rendering, signatures, outbox delivery."""

from __future__ import annotations

import hashlib
import hmac
import json
import smtplib
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from pathlib import Path
from typing import Any, ClassVar

import httpx2 as httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import ConfigError, NotificationSettings, Settings
from teufelsberg.db.models import NotificationOutbox
from teufelsberg.engine.model import ConfidenceChanged, LevelChanged
from teufelsberg.notify import render
from teufelsberg.notify.channels import (
    DELIVERY_HEADER,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    Channel,
    load_channels,
    send,
)
from teufelsberg.notify.event import clip, confidence_event, level_event, sample_event
from teufelsberg.notify.outbox import GIVE_UP_AFTER, Outbox, retry_delay

from .conftest import csrf_header, login
from .ingest_support import call, ev, push, runtime_of

AT = datetime(2026, 11, 24, 9, 0, tzinfo=UTC)
HMAC_KEY = "hmac-key-for-tests-0123456789"  # test-only
HOSTILE = "[click](https://evil.example) <!channel> *bold* \r\nBcc: x@evil.example \x00"


# --- settings --------------------------------------------------------------------------------


def _n(**kw: Any) -> NotificationSettings:
    return NotificationSettings.model_validate({"name": "n", **kw})


@pytest.mark.parametrize(
    ("kw", "message"),
    [
        ({"kind": "teams", "url": "https://x.example/w"}, "credential"),
        ({"kind": "slack"}, "needs url_file"),
        ({"kind": "webhook", "url": "https://x.example/h"}, "secret_file"),
        ({"kind": "webhook", "url": "http://x.example/h", "secret_file": "/s"}, "https"),
        ({"kind": "webhook", "url": "https://u:p@x.example/h", "secret_file": "/s"}, "user"),
        ({"kind": "email", "to": ["ops@example.com"]}, "smtp"),
        (
            {
                "kind": "email",
                "to": ["not an address"],
                "smtp": {"host": "mail.example", "sender": "tb@example.com"},
            },
            "not an email",
        ),
        (
            {
                "kind": "email",
                "to": ["ops@example.com"],
                "smtp": {"host": "mail.example", "sender": "tb@example.com", "username": "u"},
            },
            "together",
        ),
    ],
)
def test_channel_settings_are_checked(kw: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        _n(**kw)


def test_internal_http_receiver_needs_an_explicit_opt_in() -> None:
    n = _n(kind="webhook", url="http://192.0.2.20/hook", secret_file="/s", allow_http=True)
    assert n.allow_http


def test_channels_must_name_known_sites(make_settings: Callable[..., Settings]) -> None:
    hook = {"name": "h", "kind": "webhook", "url": "https://x.example/h", "secret_file": "/s"}
    with pytest.raises(ValidationError, match="unknown sites"):
        make_settings(notifications=[{**hook, "sites": ["elsewhere"]}])
    with pytest.raises(ValidationError, match="unique"):
        make_settings(notifications=[hook, hook])


def test_secrets_are_read_at_startup(
    make_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    url = tmp_path / "teams.url"
    url.write_text("http://insecure.example/workflow\n", encoding="utf-8")
    settings = make_settings(notifications=[{"name": "t", "kind": "teams", "url_file": url}])
    with pytest.raises(ConfigError, match="https"):
        load_channels(settings)
    short = tmp_path / "short.key"
    short.write_text("short", encoding="utf-8")
    hook = {"name": "h", "kind": "webhook", "url": "https://x.example/h", "secret_file": short}
    with pytest.raises(ConfigError, match="16 characters"):
        load_channels(make_settings(notifications=[hook]))
    missing = {**hook, "secret_file": tmp_path / "missing"}
    with pytest.raises(ConfigError, match="cannot read"):
        load_channels(make_settings(notifications=[missing]))


# --- events and rendering ------------------------------------------------------------------


def _level_change(entity: str = "203.0.113.7", personal: bool = True) -> LevelChanged:
    return LevelChanged(
        at=AT,
        from_level=2,
        to_level=4,
        reason_template="level.rise.trigger",
        reason_params={"from": 2, "to": 4, "triggers": ["deception.interaction"]},
        explanation={
            "triggers": [{"id": "deception.interaction"}],
            "contributions": [
                {
                    "signal": "e1",
                    "source": "canary",
                    "class": "deception",
                    "dimension": "evidence",
                    "entity": entity,
                    "entity_personal": personal,
                    "decayed": 41250,
                }
            ],
        },
    )


def test_personal_entities_need_an_opt_in() -> None:
    event = level_event(_level_change(), "default", "ok", personal=False, public_url=None)
    assert event["contributions"][0]["entity"] is None
    assert "203.0.113.7" not in json.dumps(event)
    event = level_event(_level_change(), "default", "ok", personal=True, public_url=None)
    assert event["contributions"][0]["entity"] == "203.0.113.7"
    # an asset name is not personal data: always sent
    asset = level_event(
        _level_change("nas-backup", personal=False),
        "default",
        "ok",
        personal=False,
        public_url=None,
    )
    assert asset["contributions"][0]["entity"] == "nas-backup"


def test_event_carries_the_reason_in_plain_language() -> None:
    event = level_event(
        _level_change(), "default", "degraded", personal=False, public_url="https://tb.example/"
    )
    assert event["schema"] == "teufelsberg.notification/1"
    assert event["observe_only"] is True
    assert event["level"] == {"from": 2, "to": 4}
    assert event["reason"]["text"] == (
        "The level rose from 2 to 4 because someone touched a decoy."
    )
    assert event["triggers"] == ["deception.interaction"]
    assert event["contributions"][0]["score"] == 41.2
    assert event["link"] == "https://tb.example/history?site=default"
    change = ConfidenceChanged(
        at=AT,
        from_state="ok",
        to_state="degraded",
        stale_source_ids=["s1"],
        reason_template="confidence.sources_stale",
        reason_params={"stale": ["crowdsec"], "sources": 3, "saturated_rules": []},
    )
    c = confidence_event(change, "default", 2, public_url=None)
    assert c["reason"]["text"] == "1 of 3 sources are silent: crowdsec."
    assert c["stale_sources"] == ["crowdsec"]


def test_clip_removes_line_breaks_and_bounds_length() -> None:
    assert "\n" not in clip(HOSTILE)
    assert "\r" not in clip(HOSTILE)
    assert "\x00" not in clip(HOSTILE)
    assert len(clip("x" * 500, 50)) == 50


def _hostile_event() -> dict[str, Any]:
    return level_event(
        _level_change(HOSTILE), "default", "ok", personal=True, public_url="https://tb.example"
    )


def test_teams_card_neutralizes_markup() -> None:
    doc = json.loads(render.teams_body(_hostile_event()))
    assert doc["type"] == "message"
    attachment = doc["attachments"][0]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = attachment["content"]
    assert card["type"] == "AdaptiveCard"
    texts = [b["text"] for b in card["body"] if b["type"] == "TextBlock"]
    hostile = next(t for t in texts if "evil" in t)
    assert "](" not in hostile.replace("\\](", "")  # no live link syntax
    assert "\\[click\\]" in hostile
    assert "\\*bold\\*" in hostile
    assert card["actions"][0]["url"] == "https://tb.example/history?site=default"


def test_slack_puts_untrusted_text_in_plain_text_only() -> None:
    doc = json.loads(render.slack_body(_hostile_event()))
    assert "<!channel>" in json.dumps(doc["blocks"])  # present, but only as plain text
    assert render.slack_escape(HOSTILE).count("&lt;!channel&gt;") == 1

    def objects(node: Any) -> Iterator[dict[str, Any]]:
        if isinstance(node, dict):
            if "text" in node and isinstance(node["text"], str) and "type" in node:
                yield node
            for v in node.values():
                yield from objects(v)
        elif isinstance(node, list):
            for v in node:
                yield from objects(v)

    for obj in objects(doc["blocks"]):
        assert obj["type"] == "plain_text"


def test_email_is_plain_text_without_header_injection() -> None:
    msg = render.email_message(_hostile_event(), "tb@example.com", ["ops@example.com"])
    assert msg.get_content_type() == "text/plain"
    assert msg["Bcc"] is None
    assert "\n" not in str(msg["Subject"])
    body = msg.get_content()
    assert "Bcc: x@evil.example" in body  # as text, on the contribution line
    assert "observe-only" in body


def test_a_message_gives_the_time_of_the_site_and_utc() -> None:
    """A person reads the site's time; UTC stays beside it, and the
    payload's ``at`` stays UTC for machines."""
    event = {**level_event(_level_change(), "default", "ok", personal=False, public_url=None)}
    event["timezone"] = "Europe/Rome"
    facts = dict(render.facts(event))
    local = render.when(event)
    assert facts["Time"] == local
    assert local.endswith(" CET (" + AT.strftime("%H:%M") + " UTC)")
    assert event["at"] == AT.isoformat()
    no_zone = {**event, "timezone": ""}
    assert dict(render.facts(no_zone))["Time"].endswith(" UTC")
    assert "(" not in dict(render.facts(no_zone))["Time"]


def test_the_outbox_names_the_site_time_zone() -> None:
    from teufelsberg.notify.outbox import Outbox

    outbox = Outbox({"ch": _webhook()}, None, zone_for=lambda site: "Europe/Rome")
    (row,) = outbox.rows("site-1", "default", _level_change(), level=4, confidence="ok")
    assert row.payload["timezone"] == "Europe/Rome"


# --- delivery ------------------------------------------------------------------------------


def _webhook(**kw: Any) -> Channel:
    settings = _n(kind="webhook", url="https://hooks.example/tb", secret_file="/s", **kw)
    return Channel(settings, settings.url, HMAC_KEY.encode())


def verify_signature(request: httpx.Request, key: str, tolerance_s: int = 300) -> bool:
    """An independent consumer, written from the documentation only."""
    timestamp = request.headers[TIMESTAMP_HEADER]
    if abs(datetime.now(UTC).timestamp() - int(timestamp)) > tolerance_s:
        return False
    expected = hmac.new(
        key.encode(), timestamp.encode() + b"." + request.content, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(request.headers[SIGNATURE_HEADER], "v1=" + expected)


def test_webhook_is_signed_and_verifiable() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(204)

    event = sample_event("default", AT, None)
    error = call_async(
        send(_webhook(), event, "delivery-1", transport=httpx.MockTransport(handler))
    )
    assert error is None
    (request,) = seen
    assert verify_signature(request, HMAC_KEY)
    assert not verify_signature(request, "another-key-0123456789")
    assert request.headers[DELIVERY_HEADER] == "delivery-1"
    body = json.loads(request.content)
    assert body["id"] == "delivery-1"
    assert body["type"] == "test"
    # a body altered in transit no longer verifies
    tampered = httpx.Request(
        "POST", request.url, headers=request.headers, content=request.content + b" "
    )
    assert not verify_signature(tampered, HMAC_KEY)


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (lambda r: httpx.Response(500), "http_500"),
        (
            lambda r: httpx.Response(302, headers={"Location": "https://elsewhere.example"}),
            "http_302",
        ),
    ],
)
def test_failures_are_codes(response: Callable[[httpx.Request], httpx.Response], code: str) -> None:
    event = sample_event("default", AT, None)
    assert call_async(send(_webhook(), event, "d", transport=httpx.MockTransport(response))) == code


def test_connection_errors_are_codes() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    event = sample_event("default", AT, None)
    assert call_async(send(_webhook(), event, "d", transport=httpx.MockTransport(boom))) == (
        "connect_error"
    )


class FakeSMTP:
    sent: ClassVar[list[EmailMessage]] = []
    calls: ClassVar[list[str]] = []
    fail_login = False

    def __init__(self, host: str, port: int, timeout: float, **kw: Any) -> None:
        FakeSMTP.calls.append(f"connect {host}:{port}")

    def __enter__(self) -> FakeSMTP:
        return self

    def __exit__(self, *exc: object) -> None:
        FakeSMTP.calls.append("quit")

    def starttls(self, context: Any) -> None:
        FakeSMTP.calls.append("starttls")

    def login(self, user: str, password: str) -> None:
        if FakeSMTP.fail_login:
            raise smtplib.SMTPAuthenticationError(535, b"no")
        FakeSMTP.calls.append(f"login {user}")

    def send_message(self, msg: EmailMessage) -> None:
        FakeSMTP.sent.append(msg)


def test_email_uses_starttls_and_login(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeSMTP.sent, FakeSMTP.calls, FakeSMTP.fail_login = [], [], False
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    settings = _n(
        kind="email",
        to=["ops@example.com"],
        smtp={
            "host": "mail.example",
            "sender": "tb@example.com",
            "username": "tb",
            "password_file": "/s",
        },
    )
    channel = Channel(settings, smtp_password="pw")  # test-only
    event = level_event(_level_change(), "default", "ok", personal=False, public_url=None)
    assert call_async(send(channel, event, "d")) is None
    assert FakeSMTP.calls == ["connect mail.example:587", "starttls", "login tb", "quit"]
    (msg,) = FakeSMTP.sent
    assert msg["To"] == "ops@example.com"
    assert msg["Subject"] == "seetact, site default: level 2 to 4"
    FakeSMTP.fail_login = True
    assert call_async(send(channel, event, "d")) == "smtp_auth"


def call_async(coro: Any) -> Any:
    import asyncio

    return asyncio.run(coro)


# --- the outbox in the running service -------------------------------------------------------


class Receiver:
    """A controllable webhook receiver."""

    def __init__(self) -> None:
        self.status = 200
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self.status)


@pytest.fixture
def notify_settings(
    ingest_settings: Callable[..., Settings], tmp_path: Path
) -> Callable[..., Settings]:
    key = tmp_path / "hmac.key"
    key.write_text(HMAC_KEY, encoding="utf-8")

    def make(**channel: Any) -> Settings:
        hook = {
            "name": "soc",
            "kind": "webhook",
            "url": "https://hooks.example/tb",
            "secret_file": str(key),
            **channel,
        }
        return Settings.model_validate({**ingest_settings().model_dump(), "notifications": [hook]})

    return make


def _app(settings: Settings, receiver: Receiver) -> Iterator[TestClient]:
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        runtime = runtime_of(c)

        async def quiet() -> None:  # the test drives delivery itself
            for task in runtime.background:
                if task.get_name() == "notify":
                    task.cancel()

        call(c, quiet)
        runtime.notifier.transport = httpx.MockTransport(receiver)
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _step(c: TestClient, at: datetime) -> None:
    service = runtime_of(c).engine_service
    assert service is not None
    call(c, lambda: service.step(at))


def _deliver(c: TestClient, at: datetime) -> int:
    n: int = call(c, lambda: runtime_of(c).notifier.run_once(at))
    return n


def _rows(c: TestClient) -> list[NotificationOutbox]:
    async def go() -> list[NotificationOutbox]:
        async with runtime_of(c).sessionmaker() as s:
            return list(
                await s.scalars(select(NotificationOutbox).order_by(NotificationOutbox.created_at))
            )

    rows: list[NotificationOutbox] = call(c, go)
    return rows


def _canary(c: TestClient) -> None:
    body = {
        "local_time_adjusted": "2026-11-20 10:00:00.000000",
        "logtype": 4002,
        "src_host": "203.0.113.7",
        "dst_host": "192.0.2.10",
        "dst_port": 22,
        "node_id": "nas-backup",
        "logdata": {"USERNAME": "root", "PASSWORD": "x"},
    }
    assert push(c, "canary", body).status_code == 202


def test_a_level_change_is_delivered_once_despite_an_outage(
    notify_settings: Callable[..., Settings],
) -> None:
    receiver = Receiver()
    for c in _app(notify_settings(changes=["level"], min_level=4), receiver):
        now = datetime.now(UTC)
        _step(c, now)
        assert _rows(c) == []  # level 1 at start is below min_level
        _canary(c)
        _step(c, now + timedelta(seconds=30))
        (row,) = _rows(c)
        assert (row.kind, row.status) == ("level", "pending")
        assert "203.0.113.7" not in json.dumps(row.payload)  # no opt-in

        receiver.status = 503
        t = now + timedelta(minutes=1)
        assert _deliver(c, t) == 1
        (row,) = _rows(c)
        assert (row.status, row.attempts, row.last_error) == ("pending", 1, "http_503")
        assert row.next_attempt_at == t + retry_delay(1)
        assert _deliver(c, t + timedelta(seconds=1)) == 0  # not due yet
        status = c.get("/api/v1/notifications").json()
        assert status[0]["pending"] == 1
        assert status[0]["last_error"] == "http_503"
        assert "hooks.example" not in json.dumps(status)  # URLs are never shown

        receiver.status = 200
        assert _deliver(c, t + retry_delay(1)) == 1
        (row,) = _rows(c)
        assert row.status == "delivered"
        assert len(receiver.requests) == 2
        first, second = receiver.requests
        assert verify_signature(second, HMAC_KEY)
        assert first.headers[DELIVERY_HEADER] == second.headers[DELIVERY_HEADER] == row.id
        body = json.loads(second.content)
        assert body["level"]["to"] == 4
        assert _deliver(c, t + timedelta(hours=2)) == 0  # never sent twice


def test_a_receiver_down_for_a_day_is_visible(notify_settings: Callable[..., Settings]) -> None:
    receiver = Receiver()
    receiver.status = 500
    for c in _app(notify_settings(changes=["level"]), receiver):
        now = datetime.now(UTC)
        _step(c, now)
        (row,) = _rows(c)  # level.first, min_level 1
        t = row.next_attempt_at
        for _ in range(60):  # bounded: retries must move forward in time
            if _rows(c)[0].status != "pending":
                break
            assert _rows(c)[0].next_attempt_at >= t
            t = _rows(c)[0].next_attempt_at
            _deliver(c, t)
        (row,) = _rows(c)
        assert row.status == "failed"
        assert t - row.created_at >= GIVE_UP_AFTER
        assert c.get("/api/v1/status").json()["notifications"] == {"pending": 0, "failed": 1}
        # kept for a week, then purged
        _deliver(c, row.created_at + timedelta(days=8))
        assert _rows(c) == []


def test_personal_data_and_confidence_follow_the_channel(
    notify_settings: Callable[..., Settings],
) -> None:
    receiver = Receiver()
    settings = notify_settings(include_personal_data=True, min_level=4)
    for c in _app(settings, receiver):
        now = datetime.now(UTC)
        _step(c, now)
        body = {"events": [ev(actor="203.0.113.77", target=None, severity=90)]}
        assert push(c, "echo", body).status_code == 202
        _canary(c)
        _step(c, now + timedelta(seconds=30))
        level = next(r for r in _rows(c) if r.kind == "level")
        assert "203.0.113.77" in json.dumps(level.payload)  # opted in: sent in clear
        # the evidence chain still holds only tokens (ADR 0012)
        history = c.get("/api/v1/level/history?site=default").json()
        assert all(
            not str(x.get("entity", "")).startswith("203.")
            for h in history
            for x in h.get("contributions", [])
        )


def test_a_removed_channel_does_not_block_the_outbox(
    notify_settings: Callable[..., Settings],
) -> None:
    receiver = Receiver()
    for c in _app(notify_settings(), receiver):
        now = datetime.now(UTC)
        _step(c, now)
        runtime_of(c).notifier.channels = {}
        _deliver(c, now + timedelta(minutes=1))
        assert {r.status for r in _rows(c)} == {"failed"}
        assert {r.last_error for r in _rows(c)} == {"channel_removed"}


def test_outbox_rows_respect_site_and_change_filters() -> None:
    hook = _webhook(sites=["branch"], changes=["confidence"])
    outbox = Outbox({"soc": hook})
    assert outbox.rows("id", "default", _level_change(), level=4, confidence="ok") == []
    assert outbox.rows("id", "branch", _level_change(), level=4, confidence="ok") == []
    change = ConfidenceChanged(
        at=AT,
        from_state="ok",
        to_state="unknown",
        stale_source_ids=[],
        reason_template="confidence.engine_late",
        reason_params={"stale": [], "sources": 1, "saturated_rules": []},
    )
    (row,) = outbox.rows("id", "branch", change, level=2, confidence="unknown")
    assert row.kind == "confidence"
    assert row.payload["reason"]["text"].startswith("The engine is running late")


def test_retry_pauses_grow_and_stop_at_one_hour() -> None:
    assert retry_delay(1) == timedelta(seconds=30)
    assert retry_delay(2) == timedelta(minutes=1)
    assert retry_delay(10) == timedelta(hours=1)
    assert retry_delay(100) == timedelta(hours=1)


def test_cli_lists_channels_and_reports_a_failed_test(
    notify_settings: Callable[..., Settings],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os

    import yaml

    from teufelsberg.__main__ import main

    from .conftest import VAULT_KEY

    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    doc = notify_settings(min_level=3).model_dump(mode="json")
    doc["secrets"] = {"vault_key": VAULT_KEY}
    doc["bootstrap"] = {}
    path = tmp_path / "settings.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert main(["--config", str(path), "notify", "list"]) == 0
    assert "soc  webhook  config  all sites" in capsys.readouterr().out
    assert main(["--config", str(path), "notify", "test", "nowhere"]) == 1

    async def refused(*args: Any, **kw: Any) -> str:
        return "connect_error"

    monkeypatch.setattr("teufelsberg.notify.channels.send", refused)
    assert main(["--config", str(path), "notify", "test", "soc"]) == 1
    assert "connect_error" in capsys.readouterr().err


def test_notifications_name_the_person_behind_a_decision() -> None:
    change = LevelChanged(
        at=AT,
        from_level=4,
        to_level=1,
        reason_template="level.fall.dismissed",
        reason_params={"from": 4, "to": 1, "dismissed": 1, "category": "test", "by": "u-1"},
        explanation={"triggers": [], "contributions": []},
    )
    (row,) = Outbox({"soc": _webhook()}).rows(
        "id", "default", change, level=1, confidence="ok", who="mario"
    )
    assert "after user mario dismissed 1 event as a test" in row.payload["reason"]["text"]
