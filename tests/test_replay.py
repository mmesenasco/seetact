"""Replay: verify the recorded timeline, or compare another computation."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import EngineInput
from teufelsberg.engine import replay
from teufelsberg.engine.config import EngineConfig, load_engine_config, parse_engine_config
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.model import Input
from teufelsberg.engine.pipeline import Pipeline
from teufelsberg.engine.scenarios import T0, _Builder, config_for, load_scenarios

from .conftest import VAULT_KEY, csrf_header, login
from .ingest_support import call, ev, push, runtime_of

# --- pure ------------------------------------------------------------------------------------


def _recorded(name: str) -> tuple[list[Input], list[replay.StoredChange], EngineConfig]:
    """What the service would have logged and stored for a scenario."""
    scenario = next(s for s in load_scenarios() if s.name == name)
    config = config_for(load_engine_config(None), scenario)
    applied = Pipeline(config, load_rules(None)).feed_all(_Builder(scenario).inputs())
    stored = [
        replay._stored(c)
        for a in applied
        for c in a.changes
        if isinstance(c, replay.LevelChanged | replay.ConfidenceChanged)
    ]
    return [a.input for a in applied], stored, config


@pytest.mark.parametrize("name", ["ransomware_chain", "vpn_bruteforce_compromise"])
def test_a_recorded_log_reproduces_its_timeline(name: str) -> None:
    inputs, stored, config = _recorded(name)
    report = replay.verify(inputs, stored, config, config_versions=[config.version_hash])
    assert report.ok, report.mismatches
    assert report.recorded.public() == report.replayed.public()
    assert report.replayed.correlations  # hits come from the log, not recomputed


def test_an_altered_stored_change_is_a_mismatch() -> None:
    inputs, stored, config = _recorded("ransomware_chain")
    i = next(i for i, c in enumerate(stored) if c.kind == "level" and c.contributions)
    sig, value = stored[i].contributions[0]
    stored[i] = replace(stored[i], contributions=((sig, value + 5), *stored[i].contributions[1:]))
    report = replay.verify(inputs, stored, config, config_versions=[config.version_hash])
    assert not report.ok
    assert "contributions differ" in report.mismatches[0]


def test_one_milli_point_is_tolerated() -> None:
    inputs, stored, config = _recorded("ransomware_chain")
    i = next(i for i, c in enumerate(stored) if c.kind == "level" and c.contributions)
    sig, value = stored[i].contributions[0]
    stored[i] = replace(stored[i], contributions=((sig, value + 1), *stored[i].contributions[1:]))
    assert replay.verify(inputs, stored, config, config_versions=[config.version_hash]).ok


def test_an_altered_input_is_a_mismatch() -> None:
    inputs, stored, config = _recorded("allowlisted_scanner")
    hits = [i for i, inp in enumerate(inputs) if getattr(inp, "category", None) == "honeypot"]
    inputs[hits[-1]] = replace(inputs[hits[-1]], severity=1)  # type: ignore[call-arg]
    report = replay.verify(inputs, stored, config, config_versions=[config.version_hash])
    assert not report.ok
    assert report.mismatches


def test_another_configuration_is_never_called_a_mismatch() -> None:
    inputs, stored, config = _recorded("ransomware_chain")
    report = replay.verify(inputs, stored, config, config_versions=["0123456789abcdef"])
    assert not report.ok
    assert "what-if" in report.mismatches[0]


def _deception_at_3(config: EngineConfig) -> EngineConfig:
    doc = config.model_dump(mode="json")
    for t in doc["triggers"]:
        if t["id"].startswith("deception."):
            t["min_level"] = 3
    return parse_engine_config(doc, "test")


def test_what_if_reports_a_different_computation() -> None:
    inputs, stored, config = _recorded("allowlisted_scanner")
    other = _deception_at_3(config)
    report = replay.what_if(
        inputs, stored, other, load_rules(None), config_versions=[config.version_hash]
    )
    assert report.mode == "what_if"
    assert report.ok
    assert report.label.startswith("different computation")
    assert config.version_hash in report.label
    assert other.version_hash in report.label
    assert report.recorded.public() != report.replayed.public()
    # same configuration and rules: the same story, correlations recomputed
    same = replay.what_if(
        inputs, stored, config, load_rules(None), config_versions=[config.version_hash]
    )
    assert same.recorded.public() == same.replayed.public()


def test_what_if_without_rules_drops_recorded_correlations() -> None:
    inputs, stored, config = _recorded("vpn_bruteforce_compromise")
    report = replay.what_if(inputs, stored, config, [], config_versions=[config.version_hash])
    assert report.recorded.correlations
    assert not report.replayed.correlations


def test_summary_counts_time_transitions_and_rises() -> None:
    at = T0
    changes = [
        replay.StoredChange("level", at, None, 1, "level.first"),
        replay.StoredChange("level", at + timedelta(hours=1), 1, 4, "level.rise.trigger"),
        replay.StoredChange("level", at + timedelta(hours=3), 4, 2, "level.fall.dwell"),
        replay.StoredChange("confidence", at + timedelta(hours=2), "ok", "degraded", "x"),
    ]
    s = replay.summarize(changes, [(at, "corr.a")], at, at + timedelta(hours=4)).public()
    assert s["share_per_level"] == {"1": 0.25, "2": 0.25, "4": 0.5}
    assert s["transitions"] == 2
    assert s["rises_to"] == {"4": 1}
    assert s["confidence_changes"] == 1
    assert s["correlations"] == {"corr.a": 1}
    # a window that starts mid-way takes the level in force then
    later = replay.summarize(changes, [], at + timedelta(hours=2), at + timedelta(hours=4))
    assert later.public()["share_per_level"] == {"2": 0.5, "4": 0.5}


def test_a_partial_log_is_not_verifiable() -> None:
    inputs, stored, config = _recorded("ransomware_chain")
    report = replay.verify(
        inputs[10:], stored, config, config_versions=[config.version_hash], partial=True
    )
    assert not report.ok
    assert not report.verifiable
    assert "partial" in report.label


# --- against the running service -------------------------------------------------------------


def _step(c: TestClient, minutes: float) -> None:
    service = runtime_of(c).engine_service
    assert service is not None
    from datetime import UTC, datetime

    now = datetime.now(UTC) + timedelta(minutes=minutes)
    call(c, lambda: service.step(now))


def _load(c: TestClient) -> replay.Recorded:
    async def go() -> replay.Recorded:
        async with runtime_of(c).sessionmaker() as s:
            return await replay.load(s, runtime_of(c).site_ids["default"])

    result: replay.Recorded = call(c, go)
    return result


def _activity(c: TestClient) -> None:
    login(c)
    c.headers.update(csrf_header(c))
    _step(c, 0)
    auth: dict[str, Any] = {"category": "authentication", "type_": "login", "target": "vpn"}
    push(
        c,
        "echo",
        {"events": [ev(actor="198.51.100.40", attributes={"outcome": "failure"}, **auth)]},
    )
    push(
        c,
        "echo",
        {"events": [ev(actor="198.51.100.41", attributes={"outcome": "failure"}, **auth)]},
    )
    _step(c, 1)
    push(
        c,
        "echo",
        {"events": [ev(actor="198.51.100.40", attributes={"outcome": "success"}, **auth)]},
    )
    _step(c, 2)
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
    _step(c, 3)


def test_the_service_log_verifies(ingest_settings: Callable[..., Settings]) -> None:
    settings = ingest_settings()
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        _activity(c)
        rec = _load(c)
    # a restart in the middle resumes from the snapshot; replay starts from the log
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        _step(c, 30)
        rec = _load(c)
    assert not rec.partial
    assert any(ch.kind == "level" and ch.to_value == 4 for ch in rec.changes)
    config = load_engine_config(settings.engine.rules_file)
    report = replay.verify(rec.inputs, rec.changes, config, config_versions=rec.config_versions)
    assert report.ok, report.mismatches


def test_a_tampered_input_row_is_reported(ingest_settings: Callable[..., Settings]) -> None:
    settings = ingest_settings()
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        _activity(c)

        async def tamper() -> None:
            async with runtime_of(c).sessionmaker() as s, s.begin():
                rows = (
                    await s.scalars(select(EngineInput).where(EngineInput.kind == "event"))
                ).all()
                row = next(r for r in rows if r.payload.get("category") == "honeypot")
                row.payload = {**row.payload, "category": "network"}

        call(c, tamper)
        rec = _load(c)
    config = load_engine_config(settings.engine.rules_file)
    report = replay.verify(rec.inputs, rec.changes, config, config_versions=rec.config_versions)
    assert not report.ok
    assert report.mismatches


def test_cli_replay(
    ingest_settings: Callable[..., Settings],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = ingest_settings()
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        _activity(c)
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    doc = settings.model_dump(mode="json")
    doc["secrets"] = {"vault_key": VAULT_KEY}
    doc["bootstrap"] = {}
    path = tmp_path / "settings.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")

    assert main(["--config", str(path), "replay", "--site", "default"]) == 0
    assert ": ok" in capsys.readouterr().out

    engine = tmp_path / "engine.yaml"
    other = _deception_at_3(load_engine_config(None)).model_dump(mode="json")
    engine.write_text(yaml.safe_dump(other), encoding="utf-8")
    args = ["--config", str(path), "replay", "--engine-config", str(engine), "--json"]
    assert main(args) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mode"] == "what_if"
    assert data["label"].startswith("different computation")
    assert data["recorded"]["rises_to"] != data["replayed"]["rises_to"]

    assert main(["--config", str(path), "replay", "--site", "nowhere"]) == 1
