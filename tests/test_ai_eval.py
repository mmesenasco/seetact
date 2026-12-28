"""``seetact ai eval`` (ADR 0047, point 9): the triage over the shipped scenarios, scored
against the hypotheses each scenario accepts. Opt-in, never in CI: every test here
answers from a fake provider."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
import yaml
from sqlalchemy import func, select

from teufelsberg.__main__ import main
from teufelsberg.ai.connections import AiStore
from teufelsberg.ai.eval import Result, case_input, cases, evaluate, summary
from teufelsberg.ai.triage import HARMLESS, HYPOTHESES, MALICIOUS
from teufelsberg.bootstrap import make_vault
from teufelsberg.config import ConfigError, Settings
from teufelsberg.db.engine import make_engine, make_sessionmaker
from teufelsberg.db.migrate import upgrade_to_head
from teufelsberg.db.models import AiTriage
from teufelsberg.engine.config import load_engine_config
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.scenarios import load_scenarios, parse_scenario

from .conftest import VAULT_KEY
from .test_ai_triage import Provider, answer

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def shipped() -> list[Any]:
    return cases(load_scenarios())


def _input(shipped: list[Any], scenario: str, actor: str) -> Any:
    case = next(c for c in shipped if c.scenario.name == scenario and c.actor == actor)
    return case_input(case, load_engine_config(None), load_rules(None))


# --- the cases ----------------------------------------------------------------------------


def test_the_shipped_scenarios_carry_labelled_cases(shipped: list[Any]) -> None:
    assert len(shipped) >= 5
    for case in shipped:
        assert case.expect, case
        assert set(case.expect) <= set(HYPOTHESES), case


def test_every_shipped_scenario_says_what_to_expect_of_a_triage() -> None:
    """A labelled case, or ``triage: []`` with the reason: nothing goes unlabelled by
    omission (step 7)."""
    unlabelled = [s.name for s in load_scenarios() if not s.labelled]
    assert unlabelled == []


def test_harmless_cases_measure_false_alarms(shipped: list[Any]) -> None:
    """Enough harmless episodes, of every harmless kind, to see a model that calls
    everything an intrusion."""
    harmless = [c for c in shipped if set(c.expect) <= HARMLESS]
    malicious = [c for c in shipped if set(c.expect) <= MALICIOUS]
    assert len(harmless) >= 5
    assert len(malicious) >= 5
    for kind in HARMLESS:
        assert any(c.expect == (kind,) for c in shipped) or kind == "test_or_admin", kind
    assert any("test_or_admin" in c.expect for c in harmless)
    assert all(set(c.expect) <= HARMLESS or set(c.expect) <= MALICIOUS for c in shipped)


@pytest.mark.parametrize(
    "bad",
    [
        [{"actor": "192.0.2.1", "at": "1h"}],
        [{"actor": "192.0.2.1", "at": "1h", "expect": "intrusion_likely"}],
        [{"at": "1h", "expect": ["unknown"]}],
        [{"actor": "192.0.2.1", "at": "1h", "expect": ["unknown"], "extra": 1}],
        {"actor": "192.0.2.1"},
    ],
)
def test_a_triage_case_has_a_shape(bad: Any) -> None:
    doc = {"name": "x", "sources": {"s": "ids"}, "triage": bad}
    with pytest.raises(ConfigError, match="triage"):
        parse_scenario(doc, "x")


@pytest.mark.parametrize(
    "bad",
    [
        {"vendor": "Synology"},
        [{"vendor": "Synology"}],
        [{"vendor": "", "product": "DSM"}],
        [{"vendor": "Synology", "product": "DSM", "cves": ["not-a-cve"]}],
        [{"vendor": "Synology", "product": "DSM", "colour": "blue"}],
    ],
)
def test_a_scenario_inventory_has_a_shape(bad: Any) -> None:
    doc = {"name": "x", "sources": {"s": "ids"}, "inventory": bad}
    with pytest.raises(ConfigError, match="inventory"):
        parse_scenario(doc, "x")


def test_the_input_reads_the_scenarios_inventory(shipped: list[Any]) -> None:
    unowned = _input(shipped, "exploit_unowned_product", "203.0.113.80").payload["episode"]
    assert unowned["inventory"] == {"products": 3, "vendors": ["fortinet", "synology"]}
    assert unowned["cves"] == [{"cve": "CVE-2017-6077", "in_inventory": False}]
    assert unowned["other_actors_same_type_24h"] == 3
    assert unowned["tools"] == ["edge-detection"]  # the scenario's sources
    owned = _input(shipped, "exploit_unowned_product", "198.51.100.90").payload
    assert owned["episode"]["cves"] == [{"cve": "CVE-2024-21762", "in_inventory": True}]
    assert owned["events"][0]["attributes"]["known_exploited"] is True
    # a scenario without an inventory says nothing about one
    scanner = _input(shipped, "research_scanner", "198.51.100.20").payload
    assert "inventory" not in scanner["episode"]
    # ADR 0070: the scenario says what seetact knows of the address's network
    assert scanner["entities"]["ip-1"]["network"] == {
        "asn": 64511,
        "organisation": "Example Research Scanning, Inc.",
        "research_scanner": "Censys",
        "proxy": False,
    }


def test_the_input_is_the_triages_own(shipped: list[Any]) -> None:
    built = _input(shipped, "vpn_bruteforce_compromise", "198.51.100.66")
    assert "198.51.100.66" not in built.text
    events = built.payload["events"]
    assert len(events) == 31
    assert any("corr.burst_then_success" in e.get("rules", []) for e in events)
    assert built.payload["entities"]["ip-1"]["internal"] is False


def test_a_dismissal_is_in_the_input(shipped: list[Any]) -> None:
    built = _input(shipped, "decoy_test_dismissed", "192.0.2.153")
    assert {e.get("dismissed") for e in built.payload["events"]} == {"test"}


def test_the_input_carries_what_seetact_knows(shipped: list[Any]) -> None:
    noise = _input(shipped, "open_proxy_probe", "203.0.113.40").payload["episode"]
    assert noise["history"] == {"earlier_events_30d": 0}
    assert noise["other_actors_same_type_24h"] == 4
    assert (noise["intel"], noise["level"], noise["outcome"]) == (
        "no_lists",
        {"raised": False},
        "blocked",
    )
    listed = _input(shipped, "open_proxy_probe", "198.51.100.77").payload["episode"]
    assert listed["intel"] == "match"
    assert listed["events"] == 6
    attacker = _input(shipped, "allowlisted_scanner", "192.0.2.17").payload["episode"]
    assert attacker["level"]["raised"] is True
    assert attacker["level"]["to"] >= 4


# --- a run --------------------------------------------------------------------------------


@pytest.fixture
async def store(make_settings: Callable[..., Settings], tmp_path: Path) -> Any:
    key = tmp_path / "mistral.key"
    key.write_text("mistral-key-not-to-leak-0123456789\n", encoding="utf-8")
    settings = make_settings(
        ai={
            "connections": [
                {"name": "mistral", "preset": "mistral", "monthly_tokens": 10_000, "key_file": key}
            ]
        }
    )
    engine = make_engine(settings)
    await upgrade_to_head(engine)
    store = AiStore(make_sessionmaker(engine), make_vault(settings), settings)
    await store.load()
    yield store
    await engine.dispose()


def _cases(shipped: list[Any], n: int) -> list[Any]:
    return shipped[:n]


async def test_scores_count_hits_misses_and_invalid_answers(
    store: AiStore, shipped: list[Any]
) -> None:
    picked = _cases(shipped, 3)
    right = answer(hypothesis=picked[0].expect[0], relies_on=["e1"])
    wrong = answer(hypothesis="unknown" if "unknown" not in picked[1].expect else "benign_scan")
    wrong["relies_on"] = ["e1"]
    store.transport = httpx.MockTransport(Provider(right, wrong, "not json", "not json"))
    results = await evaluate(store, "mistral", None, picked, NOW)
    assert [r.correct for r in results] == [True, False, False]
    assert results[2].error == "invalid_answer"
    assert results[0].input_tokens == 1200
    s = summary(results)
    assert (s["correct"], s["total"], s["invalid"]) == (1, 3, 1)


async def test_the_budget_counts_and_stops_the_run(store: AiStore, shipped: list[Any]) -> None:
    store.transport = httpx.MockTransport(Provider(answer(relies_on=["e1"])))
    results = await evaluate(store, "mistral", None, _cases(shipped, 3), NOW)
    # 1500 tokens a call against 10,000: still within budget for all three
    assert all(r.error is None for r in results)
    budget = await store.budget("mistral", NOW)
    assert budget["tokens"] == 4500
    assert budget["calls"] == 3
    # 4500 + 4 x 1500 passes 10,000 at the fourth call: the fifth case is not run
    results = await evaluate(store, "mistral", None, _cases(shipped * 2, 5), NOW)
    assert results[-1].error == "budget_exhausted"


async def test_no_triage_rows(store: AiStore, shipped: list[Any]) -> None:
    store.transport = httpx.MockTransport(Provider(answer(relies_on=["e1"])))
    await evaluate(store, "mistral", None, _cases(shipped, 2), NOW)
    async with store.sessionmaker() as s:
        assert await s.scalar(select(func.count()).select_from(AiTriage)) == 0


def test_a_result_shows_expected_and_got() -> None:
    r = Result(
        scenario="x",
        actor="192.0.2.1",
        expect=("intrusion_likely",),
        got="unknown",
        confidence="low",
        error=None,
        input_tokens=10,
        output_tokens=5,
    )
    assert r.correct is False
    assert summary([r])["tokens"] == 15


def _r(expect: tuple[str, ...], got: str | None, error: str | None = None) -> Result:
    return Result("x", "192.0.2.1", expect, got, "medium", error)


def test_the_summary_counts_discarded_answers_by_kind() -> None:
    """Whether a model always errs the same way."""
    results = [
        _r(("benign_scan",), None, "unknown_reference"),
        _r(("benign_scan",), None, "unknown_reference"),
        _r(("benign_scan",), None, "link"),
        _r(("benign_scan",), None, "timeout"),
    ]
    results[0].cited = ["e7", "ip-3"]
    results[1].cited = ["ip-3"]
    results[3].warnings = ["inconsistent"]
    s = summary(results)
    assert (s["inconsistent"], s["unknown_cve"]) == (1, 0)
    assert s["invalid"] == 3
    assert s["invalid_by"] == {"unknown_reference": 2, "link": 1}
    assert s["cited"] == {"ip-3": 2, "e7": 1}


def test_the_summary_tells_false_alarms_from_misses() -> None:
    results = [
        _r(("benign_scan",), "benign_scan"),
        _r(("benign_scan",), "intrusion_attempt"),  # a false alarm
        _r(("misconfiguration",), "unknown"),  # neither: no judgement
        _r(("intrusion_likely",), "intrusion_attempt"),  # wrong, but not missed
        _r(("intrusion_likely",), "test_or_admin"),  # missed
        _r(("intrusion_attempt", "intrusion_likely"), None, "invalid_answer"),
    ]
    s = summary(results)
    assert (s["harmless"], s["false_alarms"]) == (3, 1)
    assert (s["malicious"], s["missed"]) == (3, 1)
    assert s["matrix"]["benign_scan"] == {"benign_scan": 1, "intrusion_attempt": 1}
    assert s["matrix"]["intrusion_likely"] == {"intrusion_attempt": 1, "test_or_admin": 1}
    assert s["matrix"]["intrusion_attempt|intrusion_likely"] == {"invalid": 1}


# --- the command line ---------------------------------------------------------------------


def test_the_command(
    tmp_path: Path, db_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for var in list(os.environ):
        if var.startswith(("TEUFELSBERG_", "SEETACT_")):
            monkeypatch.delenv(var)
    key = tmp_path / "mistral.key"
    key.write_text("mistral-key-not-to-leak-0123456789\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "data_dir": str(tmp_path / "data"),
                "database": {"url": db_url},
                "ai": {
                    "connections": [
                        {
                            "name": "mistral",
                            "preset": "mistral",
                            "monthly_tokens": 1_000_000,
                            "key_file": str(key),
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_KEY", VAULT_KEY)
    fake = Provider(answer(hypothesis="intrusion_likely", relies_on=["e1"]))
    load = AiStore.load

    async def load_with_fake(self: AiStore) -> None:
        await load(self)
        self.transport = httpx.MockTransport(fake)

    monkeypatch.setattr(AiStore, "load", load_with_fake)
    assert main(["--config", str(config), "migrate"]) == 0
    code = main(
        ["--config", str(config), "ai", "eval", "mistral", "--scenario", "ransomware_chain"]
    )
    out = capsys.readouterr().out
    assert code == 0, out
    assert "1 call" in out
    assert "ransomware_chain" in out
    assert "intrusion_likely" in out
    assert "1/1 correct" in out
    assert "false alarms: 0 of 0 harmless" in out
    assert "missed: 0 of 1 intrusion" in out
    sent = json.dumps(fake.calls)
    assert "192.0.2.33" not in sent
    assert main(["--config", str(config), "ai", "eval", "nope"]) == 1
