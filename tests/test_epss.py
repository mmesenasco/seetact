"""EPSS scores for the CVEs matched to the inventory. Score files are synthetic, in
FIRST's published layout; the CVEs come from the synthetic KEV fixtures."""

from __future__ import annotations

import asyncio
import gzip
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import EpssScore, Event, KevMatch, Source
from teufelsberg.feeds import core_feeds
from teufelsberg.feeds.epss import EpssFeed, evaluate, parse_scores, record, watched
from teufelsberg.feeds.http import FeedError
from teufelsberg.plugins.api import EventIn

from .ingest_support import call, runtime_of

KEV = Path(__file__).parent / "fixtures" / "kev" / "kev-2026-11-01.json"
FORTI = {"vendor": "Fortinet", "product": "FortiOS", "version": "7.4.3"}
T0 = datetime(2026, 11, 25, 14, tzinfo=UTC)


def score_file(scores: dict[str, float], *, gz: bool = True) -> bytes:
    lines = [
        "#model_version:v2025.03.14,score_date:2026-11-25T12:55:00+0000",
        "cve,epss,percentile",
    ]
    lines += [f"{cve},{value:.5f},{min(1.0, value + 0.5):.5f}" for cve, value in scores.items()]
    lines += [f"CVE-2099-9{n:03d},0.00100,0.10000" for n in range(50)]  # not ours
    raw = ("\n".join(lines) + "\n").encode()
    return gzip.compress(raw) if gz else raw


# --- the file -------------------------------------------------------------------------


@pytest.mark.parametrize("gz", [True, False])
def test_only_watched_cves_are_kept(gz: bool) -> None:
    raw = score_file({"CVE-2099-0001": 0.42, "CVE-2099-0004": 0.9}, gz=gz)
    scores = parse_scores(raw, {"CVE-2099-0001"})
    assert scores.values == {"CVE-2099-0001": (0.42, 0.92)}
    assert scores.model_version == "v2025.03.14"
    assert scores.score_date == "2026-11-25T12:55:00+0000"


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b"\x1f\x8bnot gzip", "invalid_file"),
        (b"a,b,c\n1,2,3\n", "invalid_file"),
        (b"#model_version:x\ncve,epss,percentile\n", "empty_file"),
    ],
)
def test_bad_files_have_codes(raw: bytes, code: str) -> None:
    with pytest.raises(FeedError) as err:
        parse_scores(raw, set())
    assert err.value.code == code


def test_a_decompression_bomb_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    import teufelsberg.feeds.epss as epss

    monkeypatch.setattr(epss, "MAX_UNCOMPRESSED", 1000)
    with pytest.raises(FeedError) as err:
        parse_scores(score_file({}), set())
    assert err.value.code == "too_large"


# --- evaluation -----------------------------------------------------------------------


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[{"name": "default", "inventory": [FORTI]}],
        sources=[
            {"name": "kev", "plugin": "kev", "options": {"file": str(KEV), "interval_h": 168}}
        ],
    )
    with TestClient(create_app(settings)) as c:
        # The KEV baseline event is handed over before its matches are recorded: wait
        # for the matches, which are what EPSS watches.
        _wait(c, lambda: _count(c) == 1 and _kev_matches(c) == 2)
        yield c


def _kev_matches(client: TestClient) -> int:
    async def go() -> int:
        async with runtime_of(client).sessionmaker() as s:
            return len((await s.execute(select(KevMatch))).scalars().all())

    return int(call(client, go))


def _count(client: TestClient) -> int:
    async def go() -> int:
        async with runtime_of(client).sessionmaker() as s:
            return len((await s.execute(select(Event))).scalars().all())

    return int(call(client, go))


def _wait(client: TestClient, predicate: Callable[[], bool]) -> None:
    for _ in range(100):
        if predicate():
            return
        call(client, lambda: asyncio.sleep(0.05))
    raise AssertionError("condition not reached")


def _run(client: TestClient, scores: dict[str, float], threshold: float = 0.1) -> list[EventIn]:
    rt = runtime_of(client)
    site_id = rt.site_ids["default"]

    async def go() -> list[EventIn]:
        async with rt.sessionmaker() as s:
            reasons = await watched(s, site_id)
            parsed = parse_scores(score_file(scores), set(reasons))
            evaluation = await evaluate(s, site_id, parsed, reasons, threshold, T0)
        async with rt.sessionmaker.begin() as s:
            await record(s, evaluation, T0)
        return evaluation.events

    return list(call(client, go))


def test_kev_matches_are_watched(client: TestClient) -> None:
    rt = runtime_of(client)

    async def go() -> list[str]:
        async with rt.sessionmaker() as s:
            return sorted(await watched(s, rt.site_ids["default"]))

    assert call(client, go) == ["CVE-2099-0001", "CVE-2099-0002"]


def test_first_run_is_a_baseline_then_each_rise_is_an_event(client: TestClient) -> None:
    [baseline] = _run(client, {"CVE-2099-0001": 0.3, "CVE-2099-0002": 0.01})
    assert baseline.type == "epss.baseline"
    assert baseline.attributes["count"] == 1
    assert baseline.attributes["source"] == "FIRST EPSS"
    assert _run(client, {"CVE-2099-0001": 0.35, "CVE-2099-0002": 0.02}) == []  # no change
    [rise] = _run(client, {"CVE-2099-0001": 0.35, "CVE-2099-0002": 0.62})
    assert rise.type == "epss.high"
    assert rise.target == "fortinet fortios / CVE-2099-0002"
    assert rise.severity == 60
    assert rise.attributes["via"] == ["kev"]
    assert rise.attributes["epss"] == 0.62
    assert rise.attributes["model_version"] == "v2025.03.14"


def test_falling_back_is_silent_and_a_new_rise_counts_again(client: TestClient) -> None:
    _run(client, {"CVE-2099-0001": 0.01, "CVE-2099-0002": 0.01})  # baseline: nothing above
    [first] = _run(client, {"CVE-2099-0001": 0.2})
    assert first.severity == 50
    assert _run(client, {"CVE-2099-0001": 0.05}) == []
    [again] = _run(client, {"CVE-2099-0001": 0.2})
    assert again.type == "epss.high"


def test_scores_are_kept_only_for_watched_cves(client: TestClient) -> None:
    _run(client, {"CVE-2099-0001": 0.2, "CVE-2099-0004": 0.9})

    async def go() -> list[tuple[str, bool]]:
        async with runtime_of(client).sessionmaker() as s:
            rows = (await s.execute(select(EpssScore).order_by(EpssScore.cve_id))).scalars()
            return [(r.cve_id, r.above) for r in rows]

    assert call(client, go) == [("CVE-2099-0001", True)]


# --- running as a source ----------------------------------------------------------------


def test_the_feed_runs_from_a_file(make_settings: Callable[..., Settings], tmp_path: Path) -> None:
    scores = tmp_path / "epss.csv.gz"
    scores.write_bytes(score_file({}))
    settings = make_settings(
        sites=[{"name": "default", "inventory": [FORTI]}],
        sources=[{"name": "epss", "plugin": "epss", "options": {"file": str(scores)}}],
    )
    with TestClient(create_app(settings)) as c:

        async def status() -> str:
            async with runtime_of(c).sessionmaker() as s:
                row = (
                    await s.execute(select(Source).where(Source.config_ref == "epss"))
                ).scalar_one()
                return row.status

        _wait(c, lambda: call(c, status) == "ok")


def test_registered_as_a_core_feed() -> None:
    feeds: dict[str, Any] = core_feeds()
    assert feeds["epss"] is EpssFeed
    assert EpssFeed.source_class == "vulnerability-feed"


def test_csaf_advisories_are_watched_too(
    make_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    import json

    from .test_csaf import advisory

    folder = tmp_path / "csaf"
    folder.mkdir()
    doc = advisory(
        tracking="TEST-2099-777",
        products=[("Fortinet", "FortiOS", None, "vers:intdot/<7.4.5", "known_affected")],
    )
    doc["vulnerabilities"][0]["cve"] = "CVE-2099-0500"
    (folder / "a.json").write_text(json.dumps(doc), encoding="utf-8")
    settings = make_settings(
        sites=[{"name": "default", "inventory": [FORTI]}],
        sources=[{"name": "advisories", "plugin": "csaf", "options": {"directory": str(folder)}}],
    )
    with TestClient(create_app(settings)) as c:
        rt = runtime_of(c)

        async def go() -> dict[str, list[str]]:
            async with rt.sessionmaker() as s:
                found = await watched(s, rt.site_ids["default"])
            return {cve: [r.via for r in reasons] for cve, reasons in found.items()}

        _wait(c, lambda: bool(call(c, go)))
        assert call(c, go) == {"CVE-2099-0500": ["TEST-2099-777"]}
