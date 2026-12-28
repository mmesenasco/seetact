"""``seetact ai audit`` (done when): no stored triage request holds a clear
address, host or account name of its episode, nor any address written out."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.ai.audit import audit
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AiTriage

from .conftest import VAULT_KEY, csrf_header, login
from .ingest_support import call, push, runtime_of

CANARY = {
    "local_time_adjusted": "2026-12-07 09:41:05.000000",
    "logtype": 4002,
    "src_host": "203.0.113.7",
    "dst_host": "192.0.2.10",
    "dst_port": 22,
    "node_id": "nas-backup",
    "logdata": {"USERNAME": "svc-backup", "PASSWORD": "hunter2"},
}


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _event_id(c: TestClient) -> str:
    assert push(c, "canary", CANARY).status_code == 202
    r = c.get("/api/v1/events", params={"limit": 1})
    assert r.status_code == 200, r.text
    return str(r.json()["items"][0]["id"])


def _triage(c: TestClient, event_id: str, payload: dict[str, Any], days_ago: int = 0) -> None:
    rt = runtime_of(c)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            s.add(
                AiTriage(
                    site_id=rt.site_ids["default"],
                    first_event_id=event_id,
                    event_ids=[event_id],
                    trigger="manual",
                    role="triage",
                    status="ok",
                    input=payload,
                    fingerprint={},
                    created_at=datetime.now(UTC) - timedelta(days=days_ago),
                )
            )

    call(c, go)


def _audit(c: TestClient, since: datetime | None = None) -> Any:
    rt = runtime_of(c)

    async def go() -> Any:
        return await audit(rt.sessionmaker, since)

    return call(c, go)


CLEAN = {
    "events": [
        {"ref": "e1", "actor": "ip-1", "target": "host-1", "accounts": {"user": "account-1"}}
    ],
    "entities": {"ip-1": {"kind": "ip", "internal": False}, "host-1": {"kind": "host"}},
}


def test_a_clean_request_passes(client: TestClient) -> None:
    _triage(client, _event_id(client), CLEAN)
    report = _audit(client)
    assert (report.checked, report.findings) == (1, [])


@pytest.mark.parametrize(
    ("leak", "kind"),
    [
        ({"actor": "203.0.113.7"}, "address"),  # the episode's own actor
        ({"note": "seen from 198.51.100.200 too"}, "address"),  # any address written out
        ({"note": "and from 2001:db8::5"}, "address"),
        ({"target": "nas-backup"}, "known_value"),  # the target's host name
        ({"note": "the decoy nas-backup was touched"}, "known_value"),
    ],
)
def test_a_clear_value_is_found(client: TestClient, leak: dict[str, Any], kind: str) -> None:
    event_id = _event_id(client)
    payload = {"events": [{**CLEAN["events"][0], **leak}], "entities": CLEAN["entities"]}
    _triage(client, event_id, payload)
    report = _audit(client)
    assert report.checked == 1
    (finding,) = report.findings
    assert finding.kind == kind
    assert finding.path.startswith("events[0].")
    # the report names where, never the value itself
    assert "203.0.113.7" not in repr(finding)
    assert "nas-backup" not in repr(finding)


def test_versions_and_times_are_not_addresses(client: TestClient) -> None:
    payload = {**CLEAN, "notes": ["agent 10.4.3", "at 12:30:45", "1.2.3", "rule 1:2"]}
    _triage(client, _event_id(client), payload)
    assert _audit(client).findings == []


def test_since_limits_the_check(client: TestClient) -> None:
    event_id = _event_id(client)
    _triage(client, event_id, {"events": [{"actor": "203.0.113.7"}]}, days_ago=10)
    _triage(client, event_id, CLEAN)
    report = _audit(client, datetime.now(UTC) - timedelta(days=7))
    assert (report.checked, report.findings) == (1, [])


def test_the_command_says_how_many_it_checked(
    tmp_path: Path, db_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for var in list(os.environ):
        if var.startswith(("TEUFELSBERG_", "SEETACT_")):
            monkeypatch.delenv(var)
    config = tmp_path / "config.yaml"
    config.write_text(
        yaml.safe_dump({"data_dir": str(tmp_path / "data"), "database": {"url": db_url}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_KEY", VAULT_KEY)
    assert main(["--config", str(config), "migrate"]) == 0
    assert main(["--config", str(config), "ai", "audit", "--since", "2026-12-01"]) == 0
    out = capsys.readouterr().out
    assert "0 triage requests checked" in out
    assert "no clear value found" in out


def test_the_triage_inputs_of_every_scenario_pass() -> None:
    """The real thing: each labelled episode's input, as the triage builds it, against the
    clear values behind its aliases. No finding, and no false alarm from the audit."""
    from teufelsberg.ai.audit import check
    from teufelsberg.ai.eval import case_input, cases
    from teufelsberg.engine.config import load_engine_config
    from teufelsberg.engine.correlation.rules import load_rules
    from teufelsberg.engine.scenarios import load_scenarios

    config, rules = load_engine_config(None), load_rules(None)
    for case in cases(load_scenarios()):
        built = case_input(case, config, rules)
        known = set(built.aliases.values())
        assert known, case.scenario.name
        assert check("t", datetime.now(UTC), built.payload, known) == [], case.scenario.name
