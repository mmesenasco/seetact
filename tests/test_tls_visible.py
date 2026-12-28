"""The certificate is easy to find, and a change of it is never silent (problem 12 of the
lab notes, ADR 0046/0049): the HTTPS box on push sources and the site settings, the
"only localhost" warning, and the notice after a change until push sources send again."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import update
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import Source
from teufelsberg.tls import note_change

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

LOOPBACK_ONLY = "covers only localhost"
CHANGED = "The HTTPS connection to seetact changed"


def _settings(ingest_settings: Callable[..., Settings], **server: Any) -> Settings:
    doc = ingest_settings().model_dump()
    doc["server"].update(server)
    return Settings.model_validate(doc)


def _client(settings: Settings) -> TestClient:
    scheme = "https" if settings.server.tls.mode != "off" else "http"
    return TestClient(
        create_app(settings), base_url=f"{scheme}://testserver", client=("198.51.100.5", 1)
    )


@pytest.fixture
def https(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = _settings(
        ingest_settings,
        public_url="https://seetact.example.com",
        tls={"mode": "self-signed", "hostnames": ["192.0.2.50"]},
    )
    with _client(settings) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


# --- where to find the certificate --------------------------------------------------------


def test_push_sources_show_the_certificate(https: TestClient) -> None:
    info = runtime_of(https).tls
    assert info is not None
    page = https.get("/settings/sources/canary").text
    assert info.fingerprint in page
    assert 'href="/api/v1/tls/certificate"' in page
    assert "192.0.2.50" in page  # the names it covers
    assert f"{info.not_after:%Y-%m-%d}" in page
    # opened as "testserver", which the certificate does not cover
    assert "does not cover testserver" in page


def test_the_site_settings_show_it_with_the_push_sources(https: TestClient) -> None:
    info = runtime_of(https).tls
    assert info is not None
    page = https.get("/settings/site").text
    assert info.fingerprint in page
    assert 'href="/settings/sources/canary"' in page
    assert 'href="/settings/sources/crowdsec"' in page


def test_no_box_without_https(ingest_settings: Callable[..., Settings]) -> None:
    with _client(_settings(ingest_settings)) as c:
        login(c)
        assert "Download the certificate" not in c.get("/settings/sources/canary").text
        assert "Download the certificate" not in c.get("/settings/site").text


# --- a certificate nobody on the network can verify --------------------------------------


def test_only_localhost_is_said(ingest_settings: Callable[..., Settings]) -> None:
    bare = _settings(ingest_settings, tls={"mode": "self-signed"})
    with _client(bare) as c:
        login(c)
        assert LOOPBACK_ONLY in c.get("/").text
    named = _settings(ingest_settings, tls={"mode": "self-signed", "hostnames": ["192.0.2.50"]})
    with _client(named) as c:
        login(c)
        assert LOOPBACK_ONLY not in c.get("/").text


# --- a change of certificate or protocol --------------------------------------------------


T0 = datetime(2026, 12, 5, 9, 0, tzinfo=UTC)


def test_the_first_start_records_without_a_change(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings()
    assert note_change(settings, "AA", T0) is None
    assert note_change(settings, "AA", T0 + timedelta(hours=1)) is None


def test_a_new_fingerprint_or_protocol_is_a_change(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings()
    note_change(settings, None, T0)  # plain HTTP
    change = note_change(settings, "AA", T0 + timedelta(hours=1))
    assert change is not None
    assert (change.at, change.previous, change.current) == (T0 + timedelta(hours=1), None, "AA")
    # the change stays known across restarts
    again = note_change(settings, "AA", T0 + timedelta(hours=2))
    assert again == change
    later = note_change(settings, "BB", T0 + timedelta(hours=3))
    assert later is not None
    assert (later.previous, later.current) == ("AA", "BB")


def test_a_damaged_record_is_started_again(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings()
    path = Path(settings.data_dir) / "tls" / "served"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json", encoding="utf-8")
    assert note_change(settings, "AA", T0) is None
    assert note_change(settings, "AA", T0) is None


def _last_seen(c: TestClient, name: str, at: datetime) -> None:
    rt = runtime_of(c)

    async def go() -> None:
        async with rt.sessionmaker() as s, s.begin():
            await s.execute(
                update(Source)
                .where(Source.config_ref == name)
                .values(last_event_at=at, last_success_at=at, status="ok")
            )

    call(c, go)


def test_after_a_change_push_sources_that_did_not_send_again_are_named(
    ingest_settings: Callable[..., Settings],
) -> None:
    settings = _settings(ingest_settings)  # plain HTTP first
    note_change(settings, None, datetime.now(UTC) - timedelta(days=3))
    https = _settings(ingest_settings, tls={"mode": "self-signed", "hostnames": ["192.0.2.50"]})
    with _client(https) as c:
        login(c)
        rt = runtime_of(c)
        assert rt.tls_change is not None
        before = rt.tls_change.at - timedelta(hours=1)
        _last_seen(c, "canary", before)
        _last_seen(c, "crowdsec", before)
        page = c.get("/").text
        assert CHANGED in page
        assert 'href="/settings/sources/canary"' in page
        assert 'href="/settings/sources/crowdsec"' in page
        assert "has not sent since" in c.get("/settings/sources/canary").text
        # crowdsec sends again: only canary is left
        _last_seen(c, "crowdsec", rt.tls_change.at + timedelta(minutes=1))
        page = c.get("/").text
        assert (
            'href="/settings/sources/crowdsec"' not in page.split(CHANGED, 1)[1].split("</li>")[0]
        )
        _last_seen(c, "canary", rt.tls_change.at + timedelta(minutes=2))
        assert CHANGED not in c.get("/").text
        assert "has not sent since" not in c.get("/settings/sources/canary").text
