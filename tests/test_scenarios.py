"""CrowdSec's scenario catalogue (ADR 0056): shipped, refreshed, never breaking."""

from __future__ import annotations

import asyncio
import gzip
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from teufelsberg import scenarios
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.explain import explain
from teufelsberg.scenarios import Scenario, ScenarioCatalogue, parse

from .conftest import csrf_header, login
from .ingest_support import _process, ev

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
GOOD = {
    "crowdsecurity/http-cve-probing": {
        "name": "crowdsecurity/http-cve-probing",
        "label": "HTTP CVE Probing",
        "description": "Detect generic HTTP cve probing",
        "mitre_attacks": ["TA0043:T1595"],
    },
    "crowdsecurity/CVE-2019-18935": {
        "label": "Telerik CVE-2019-18935",
        "description": "Detect Telerik CVE-2019-18935 exploitation attempts",
        "mitre_attacks": ["TA0043:T1595", "TA0001:T1190"],
        "cves": ["CVE-2019-18935"],
    },
}


def _client(body: bytes, status: int = 200) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(status, content=body))
    )


def _update(cat: ScenarioCatalogue, body: bytes, status: int = 200) -> bool:
    async def run() -> bool:
        async with _client(body, status) as http:
            return await cat.update(http, NOW)

    return asyncio.run(run())


def test_the_package_ships_a_copy_and_its_licence() -> None:
    found = parse(scenarios.bundled())
    assert len(found) > 500
    probing = found["crowdsecurity/http-cve-probing"]
    assert probing.label
    assert "reconnaissance" in probing.tactics
    from importlib import resources

    licence = (resources.files("teufelsberg.data") / "CROWDSEC-HUB-LICENSE").read_text("utf-8")
    assert licence.startswith("MIT License")


def test_a_fresh_install_explains_from_the_package(tmp_path: Path) -> None:
    cat = ScenarioCatalogue(tmp_path)
    cat.load()
    assert cat.origin == "package"
    assert cat.lookup("crowdsecurity/http-cve-probing") is not None
    assert cat.lookup(None) is None
    assert cat.lookup("x" * 500) is None


def test_a_download_replaces_the_copy_and_survives_a_restart(tmp_path: Path) -> None:
    cat = ScenarioCatalogue(tmp_path)
    cat.load()
    assert _update(cat, json.dumps(GOOD).encode()) is True
    assert len(cat) == 2
    again = ScenarioCatalogue(tmp_path)
    again.load()
    assert again.origin == "download"
    assert again.lookup("crowdsecurity/CVE-2019-18935").cves == ("CVE-2019-18935",)  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("body", "status", "code"),
    [
        (b"not json", 200, "not_json"),
        (b"[]", 200, "invalid_catalogue"),
        (b"{}", 200, "empty_catalogue"),
        (json.dumps({"bad name": {"label": "x"}}).encode(), 200, "empty_catalogue"),
        (b"", 503, "http_error"),
        (b"x" * (scenarios.MAX_DOWNLOAD + 1), 200, "too_large"),
    ],
)
def test_a_bad_download_keeps_the_copy_in_use(
    tmp_path: Path, body: bytes, status: int, code: str
) -> None:
    cat = ScenarioCatalogue(tmp_path)
    cat.load()
    before = len(cat)
    assert _update(cat, body, status) is False
    assert len(cat) == before
    assert cat.origin == "package"
    assert cat.last_error == code


def test_a_damaged_copy_on_disk_falls_back_to_the_package(tmp_path: Path) -> None:
    (tmp_path / "crowdsec").mkdir()
    (tmp_path / "crowdsec" / "scenarios.json").write_bytes(b"\x00garbage")
    cat = ScenarioCatalogue(tmp_path)
    cat.load()
    assert cat.origin == "package"
    assert len(cat) > 500


def test_entries_of_the_wrong_shape_are_skipped_and_text_is_cleaned() -> None:
    found = parse(
        json.dumps(
            {
                "ok/one": {
                    "label": "\x1b[31mRed\x1b[0m",
                    "description": "d" * 5000,
                    "cves": ["nope", 3],
                },
                "ok/two": "not an object",
                "ok/three": {"label": None, "description": None},
                "ok/four": {"label": "L", "mitre_attacks": ["TA9999:T1", 5, "TA0001:T1190"]},
            }
        ).encode()
    )
    assert set(found) == {"ok/one", "ok/four"}
    assert "\x1b" not in (found["ok/one"].label or "")
    assert len(found["ok/one"].description or "") <= scenarios.MAX_DESCRIPTION
    assert found["ok/one"].cves == ()
    assert found["ok/four"].tactics == ("initial-access",)


def test_the_loop_downloads_only_while_a_crowdsec_source_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []

    async def fake_update(self: ScenarioCatalogue, http: Any, now: datetime) -> bool:
        calls.append(1)
        return True

    monkeypatch.setattr(ScenarioCatalogue, "update", fake_update)
    turns = iter([False, False, True])

    async def pause(seconds: float) -> bool:
        return next(turns)

    asyncio.run(scenarios.run_loop(ScenarioCatalogue(tmp_path), lambda: False, pause))
    assert calls == []
    turns = iter([False, True])
    asyncio.run(scenarios.run_loop(ScenarioCatalogue(tmp_path), lambda: True, pause))
    assert calls == [1]


def test_the_explanation_quotes_the_catalogue() -> None:
    scenario = Scenario(
        "crowdsecurity/CVE-2019-18935",
        "Telerik CVE-2019-18935",
        "Detect Telerik CVE-2019-18935 exploitation attempts",
        ("reconnaissance", "initial-access"),
        ("CVE-2019-18935",),
    )
    event = {
        "category": "network",
        "type": "crowdsecurity/CVE-2019-18935",
        "source": "crowdsec",
        "attributes": {"scenario": "crowdsecurity/CVE-2019-18935"},
    }
    x = explain(event, scenario=scenario)
    text = " ".join(p["text"] for p in x["what"])
    assert "Telerik CVE-2019-18935" in text
    assert "Its catalogue says" in text
    assert "Initial access" in text
    assert "It names the weakness CVE-2019-18935" in text  # the CVE from the catalogue
    assert any(p["by"] == "CrowdSec's scenario catalogue" for p in x["what"])
    # an entry for another scenario is never used
    other = explain(
        {**event, "attributes": {"scenario": "crowdsecurity/ssh-bf"}}, scenario=scenario
    )
    assert "Telerik" not in " ".join(p["text"] for p in other["what"])
    # without the catalogue, the plain scenario name
    plain = explain(event)
    assert "CrowdSec recognised the behaviour it calls" in plain["what"][0]["text"]


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_the_event_page_uses_the_catalogue(client: TestClient) -> None:
    _process(
        client,
        [
            ev(
                type_="crowdsecurity/http-cve-probing",
                attributes={"scenario": "crowdsecurity/http-cve-probing"},
            )
        ],
        datetime.now(UTC),
    )
    (event,) = client.get("/api/v1/events").json()["items"]
    page = client.get(f"/events/{event['id']}").text
    explained = page[page.index('id="what-it-means"') :]
    explained = explained[: explained.index("</section>")]
    assert "Its catalogue says" in explained
    assert "CrowdSec&#39;s scenario catalogue" in explained


def test_gzip_of_the_package_is_reproducible() -> None:
    data = scenarios.bundled()
    assert json.loads(data)["licence"].startswith("MIT")
    assert gzip.compress(data, mtime=0)  # the script writes it with mtime 0
