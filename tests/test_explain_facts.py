"""Gathering what seetact knows about a CVE never fails the event page (ADR 0055)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import InventoryItem, KevMatch
from teufelsberg.explain_facts import cve_facts

from .conftest import csrf_header, login
from .ingest_support import _process, call, ev, runtime_of


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_a_broken_runtime_gives_no_facts_and_no_error() -> None:
    async def run() -> Any:
        return await cve_facts(SimpleNamespace(), "site", "CVE-2019-18935")  # type: ignore[arg-type]

    import asyncio

    found = asyncio.run(run())
    assert found is None or found.kev == "unknown"


def test_a_malformed_cve_gives_no_facts(client: TestClient) -> None:
    rt = runtime_of(client)
    site = rt.site_ids["default"]
    for bad in ("", "CVE-19-1", "x" * 200, None, 7):
        assert call(client, lambda bad=bad: cve_facts(rt, site, bad)) is None  # type: ignore[misc]


def test_the_event_page_names_the_affected_product(client: TestClient) -> None:
    rt = runtime_of(client)
    site = rt.site_ids["default"]

    async def seed() -> None:
        async with rt.sessionmaker.begin() as s:
            item = InventoryItem(
                site_id=site, vendor="Progress", product="Telerik UI", version="2019.3"
            )
            s.add(item)
            await s.flush()
            s.add(KevMatch(site_id=site, inventory_item_id=item.id, cve_id="CVE-2019-18935"))

    call(client, seed)
    _process(
        client,
        [ev(type_="cve-probe", attributes={"cve": "CVE-2019-18935"})],
        datetime.now(UTC),
    )
    (event,) = client.get("/api/v1/events").json()["items"]
    page = client.get(f"/events/{event['id']}").text
    explained = page[page.index('id="what-it-means"') :]
    explained = explained[: explained.index("</section>")]
    assert "Progress Telerik UI 2019.3 in your inventory is affected" in explained


def test_the_page_still_explains_when_the_facts_fail(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from teufelsberg import explain_facts

    async def boom(*args: Any, **kw: Any) -> Any:
        raise RuntimeError("database gone")

    monkeypatch.setattr(explain_facts, "_inventory", boom)
    monkeypatch.setattr(explain_facts, "_epss", boom)
    _process(
        client, [ev(type_="cve-probe", attributes={"cve": "CVE-2019-18935"})], datetime.now(UTC)
    )
    (event,) = client.get("/api/v1/events").json()["items"]
    page = client.get(f"/events/{event['id']}")
    assert page.status_code == 200
    assert "CVE-2019-18935" in page.text[page.text.index('id="what-it-means"') :]
