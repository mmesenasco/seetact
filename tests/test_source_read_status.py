"""What a source seetact reads says about its reads: a failed last
read beside a status that still counts as working, an error that a later good read
cleared, and the outcome of "Fetch now" instead of a notice that never changes."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.db.models import Source
from teufelsberg.web.sources import read_state

from .ingest_support import call, runtime_of
from .test_feed_errors import _poll, client  # noqa: F401 - fixture

NOW = datetime(2026, 12, 13, 16, 41, tzinfo=UTC)
GOOD = b"198.51.100.66\n"


def _set(c: TestClient, **values: object) -> None:
    rt = runtime_of(c)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            row = (await s.execute(select(Source).where(Source.config_ref == "ti"))).scalar_one()
            for k, v in values.items():
                setattr(row, k, v)

    call(c, go)


# --- in words ---------------------------------------------------------------------------------


def test_a_failed_read_after_a_good_one_is_said_beside_the_status() -> None:
    said = read_state(
        "ok", NOW - timedelta(hours=25), NOW - timedelta(hours=13), "http_error", 502, "x", NOW
    )
    assert said["failing"] == (
        "last read failed 13 h ago (HTTP 502); what it read 25 h ago stays in use"
    )
    assert said["cleared"] is None


def test_an_error_before_the_last_good_read_is_history() -> None:
    said = read_state(
        "ok", NOW - timedelta(seconds=29), NOW - timedelta(hours=25), "http_error", 502, "x", NOW
    )
    assert said["failing"] is None
    assert said["cleared"] == "Cleared by the read 29 s ago."


def test_a_rate_limit_and_an_error_state_keep_their_own_words() -> None:
    limited = read_state("ok", NOW - timedelta(hours=2), NOW, "rate_limited", 429, "x", NOW)
    assert limited["failing"] is None  # the refusal has its own lines
    failing = read_state("error", NOW - timedelta(hours=2), NOW, "http_error", 502, "x", NOW)
    assert failing["failing"] is None  # the status already says it


# --- on the pages -----------------------------------------------------------------------------


def test_the_threatfox_case(client: TestClient) -> None:  # noqa: F811
    """13 December 2026: OK, 25 h since the last read, last error HTTP 502. On main a
    failed read puts the source in error at once; whatever leaves it OK meanwhile, the
    page and the list now say that the last read failed."""
    _poll(client, 200, GOOD)
    _poll(client, 502)
    assert client.get("/api/v1/sources/ti").json()["status"] == "error"
    now = datetime.now(UTC)
    _set(
        client,
        status="ok",
        last_success_at=now - timedelta(hours=25),
        last_error_at=now - timedelta(hours=13),
    )
    page = client.get("/settings/sources/ti").text
    assert "last read failed 13 h ago (HTTP 502); what it read 25 h ago stays in use" in page
    assert "Last good read" in page
    listed = client.get("/settings/sources").text
    assert "last read failed 13 h ago (HTTP 502)" in listed


def test_a_good_read_after_an_error_shows_it_as_history(client: TestClient) -> None:  # noqa: F811
    _poll(client, 502)
    page = client.get("/settings/sources/ti").text
    assert "Last error" in page
    _poll(client, 200, GOOD)
    page = client.get("/settings/sources/ti").text
    assert "Earlier error" in page
    assert "Cleared by the read" in page
    assert "<dt>Last error</dt>" not in page


def test_fetch_now_shows_the_outcome(client: TestClient) -> None:  # noqa: F811
    _poll(client, 200, GOOD)
    asked = client.post("/settings/sources/ti/fetch", follow_redirects=False)
    url = asked.headers["location"]
    page = client.get(url).text
    assert "Reading now: this page reloads until the read ends." in page
    assert '<meta http-equiv="refresh" content="10">' in page
    _set(client, last_success_at=datetime.now(UTC) + timedelta(seconds=2))
    page = client.get(url).text
    assert "it succeeded" in page
    assert "Read requested" not in page
    assert 'http-equiv="refresh"' not in page

    asked = client.post("/settings/sources/ti/fetch", follow_redirects=False)
    url = asked.headers["location"]
    _set(
        client,
        last_success_at=datetime.now(UTC) - timedelta(minutes=1),
        last_error_at=datetime.now(UTC) + timedelta(seconds=2),
        last_error_status=502,
    )
    page = client.get(url).text
    assert "The read asked for failed at" in page
    assert "HTTP 502" in page
