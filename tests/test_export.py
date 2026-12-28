"""JSONL export and offline replay (ADR 0012, 0013)."""

from __future__ import annotations

import itertools
import json
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry
from teufelsberg.engine import replay
from teufelsberg.engine.config import load_engine_config
from teufelsberg.export import Exporter, ExportFileError, lines, read

from .conftest import VAULT_KEY, csrf_header, login
from .ingest_support import call, runtime_of
from .test_pages import _raise_to_4

REASON = "Mario tested from 192.0.2.153"


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        _raise_to_4(c)
        event_id = c.get("/api/v1/events", params={"source": "canary"}).json()["items"][0]["id"]
        r = c.post(
            f"/api/v1/events/{event_id}/dismiss", json={"category": "test", "reason": REASON}
        )
        assert r.status_code == 200, r.text
        yield c


def _export(c: TestClient, personal_data: bool) -> list[str]:
    rt = runtime_of(c)
    site_id = rt.site_ids["default"]

    async def go() -> list[str]:
        from datetime import UTC, datetime

        exporter = Exporter(rt.vault, site_id, personal_data=personal_data)
        async with rt.sessionmaker() as s:
            records = await exporter.records(s, None, None)
            header = await exporter.header(s, None, None, datetime.now(UTC))
        return list(lines(header, records))

    return list(call(c, go))


def _records(out: list[str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in out]


def test_default_export_holds_no_personal_data(client: TestClient) -> None:
    out = _export(client, personal_data=False)
    text = "\n".join(out)
    assert "203.0.113." not in text  # the attacker address from the decoy
    assert "192.0.2.153" not in text
    assert "Mario" not in text
    recs = _records(out)
    assert recs[0]["type"] == "export"
    assert recs[0]["personal_data"] is False
    assert recs[-1]["type"] == "end"
    events = [r for r in recs if r["type"] == "event"]
    inputs = [r for r in recs if r["type"] == "engine_input" and r["kind"] == "event"]
    assert events
    assert inputs
    assert all(e["actor"].startswith("ps:") for e in events if e["actor"])
    # the same address gets the same pseudonym in events and in the input log
    assert {e["actor"] for e in events} >= {
        i["payload"]["actor"] for i in inputs if i["payload"]["actor"]
    }
    dismissed = [e for e in events if e["dismissed"]]
    assert dismissed
    assert "reason" not in dismissed[0]["dismissed"]
    audit = [r for r in recs if r["type"] == "audit" and r["action"] == "event.dismissed"]
    assert audit[0]["details"]["reason"].startswith("pd:")
    assert "resolved" not in audit[0]
    counts = recs[-1]["counts"]
    assert counts["event"] == len(events)
    assert counts["level_change"] >= 1


def test_export_with_personal_data_resolves_tokens_and_keeps_hashes(client: TestClient) -> None:
    recs = _records(_export(client, personal_data=True))
    assert recs[0]["personal_data"] is True
    events = [r for r in recs if r["type"] == "event"]
    assert any((e["actor"] or "").startswith("203.0.113.") for e in events)
    dismissed = next(e for e in events if e["dismissed"])
    assert dismissed["dismissed"]["reason"] == REASON
    audit = next(r for r in recs if r["type"] == "audit" and r["action"] == "event.dismissed")
    token = audit["details"]["reason"]
    assert token.startswith("pd:")  # the record stays as stored, so its hash still holds
    assert audit["resolved"][token] == REASON
    # evidence records carry their chain links in order
    chain = [r for r in recs if r["type"] in ("audit", "level_change", "confidence_change")]
    for prev, cur in itertools.pairwise(chain):
        if cur["seq"] == prev["seq"] + 1:
            assert cur["prev_hash"] == prev["row_hash"]


def test_reading_checks_the_digest(client: TestClient) -> None:
    out = _export(client, personal_data=False)
    text = "".join(line + "\n" for line in out)
    header, records = read(text)
    assert header["site"] == "default"
    assert len(records) == sum(json.loads(out[-1])["counts"].values())
    with pytest.raises(ExportFileError, match="changed"):
        read(text.replace('"severity":', '"severity" :', 1))
    with pytest.raises(ExportFileError, match="truncated"):
        read("".join(line + "\n" for line in out[:-2]))
    with pytest.raises(ExportFileError, match="not a seetact export"):
        read('{"type": "x"}\n{"type": "end"}\n')


@pytest.mark.parametrize("personal_data", [False, True])
def test_an_export_replays_offline_like_the_database(
    client: TestClient, personal_data: bool
) -> None:
    _, records = read("".join(line + "\n" for line in _export(client, personal_data)))
    from_file = replay.from_export(records)
    rt = runtime_of(client)

    async def from_db() -> replay.Recorded:
        async with rt.sessionmaker() as s:
            return await replay.load(s, rt.site_ids["default"])

    db = call(client, from_db)
    assert len(from_file.inputs) == len(db.inputs)
    assert from_file.changes == db.changes
    config = load_engine_config(None)
    report = replay.verify(
        from_file.inputs, from_file.changes, config, config_versions=from_file.config_versions
    )
    assert report.ok, report.mismatches


# --- CLI -------------------------------------------------------------------------------------


@pytest.fixture
def cli(client: TestClient, tmp_path: Path, db_url: str, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The CLI on the same database and vault key as the app above."""
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(tmp_path / "cli-data"))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", db_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)
    config = tmp_path / "cli.yaml"
    config.write_text(
        "sites:\n  - name: default\n    internal_networks: [192.0.2.0/24]\n", encoding="utf-8"
    )
    return tmp_path


def test_cli_export_is_private_audited_and_replayable(
    client: TestClient, cli: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = cli / "site.jsonl"
    assert (
        main(["--config", str(cli / "cli.yaml"), "export", "--site", "default", "-o", str(target)])
        == 0
    )
    assert oct(target.stat().st_mode & 0o777) == "0o600"
    header, _ = read(target.read_text(encoding="utf-8"))
    assert header["personal_data"] is False

    async def audit() -> list[AuditEntry]:
        async with runtime_of(client).sessionmaker() as s:
            q = select(AuditEntry).where(AuditEntry.action == "export.created")
            return list((await s.scalars(q)).all())

    (entry,) = call(client, audit)
    assert entry.details["personal_data"] is False
    assert entry.details["sha256"] == json.loads(target.read_text().splitlines()[-1])["sha256"]
    capsys.readouterr()
    assert main(["--config", str(cli / "cli.yaml"), "replay", "--file", str(target)]) == 0
    captured = capsys.readouterr()
    assert "replay" in captured.out.lower() or "ok" in captured.out
    assert "pseudonyms" in captured.err
    # an edited file is refused
    target.write_text(target.read_text().replace('"count":1', '"count":2', 1), encoding="utf-8")
    assert main(["--config", str(cli / "cli.yaml"), "replay", "--file", str(target)]) == 1
    assert main(["--config", str(cli / "cli.yaml"), "export", "--site", "nowhere"]) == 1
