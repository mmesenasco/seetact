"""``seetact ai eval --role investigation`` (ADR 0060, point 8): the triage, then an
investigation from it, on the shipped scenarios. The checks read a world built from the
scenario, never the instance; no test reaches a provider."""

from __future__ import annotations

import argparse
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import func, select

from teufelsberg.ai.checks import AliasBook, CheckContext, run_check
from teufelsberg.ai.connections import AiStore
from teufelsberg.ai.eval import (
    InvestigationResult,
    _replay,
    cases,
    evaluate_investigations,
    investigation_summary,
)
from teufelsberg.ai.eval_world import world
from teufelsberg.config import ConfigError
from teufelsberg.db.models import AiCheck, AiTriage, Event
from teufelsberg.engine.config import load_engine_config
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.scenarios import T0, load_scenarios, parse_scenario

from .test_ai_eval import NOW, store  # noqa: F401 - fixture
from .test_ai_investigation import asks, concludes
from .test_ai_triage import Provider, answer

CONFIG = load_engine_config(None)
RULES = load_rules(None)


def _case(scenario: str, actor: str) -> Any:
    (case,) = [
        c for c in cases(load_scenarios()) if c.scenario.name == scenario and c.actor == actor
    ]
    return case


def _alias(built: Any, value: str) -> str:
    return next(a for a, v in built.aliases.items() if v == value)


async def _check(case: Any, name: str, value: str | None, **params: Any) -> dict[str, Any]:
    built, replayed = _replay(case, CONFIG, RULES)
    until = T0 + timedelta(seconds=case.at_s)
    async with world(case.scenario, replayed, until, RULES) as w:
        ctx = CheckContext(w, w.site_id, AliasBook.of(built.aliases), now=until)
        if value is not None:
            params["alias"] = _alias(built, value)
        return await run_check(ctx, name, params)


# --- the world answers as the instance would ---------------------------------------------


async def test_history_reaches_back_two_months() -> None:
    result = await _check(
        _case("research_scanner", "198.51.100.20"), "actor_history", "198.51.100.20", days=90
    )
    assert result["covers_days"] == 90
    # 4 sweeps replayed this week (8 + 3 + 8 + 8 + 3 = 30) and 27 from the history
    assert result["events"] == 30 + 27
    assert result["active_days"] == 7


async def test_the_targeted_gateway_runs_the_vulnerable_product() -> None:
    case = _case("exploit_unowned_product", "198.51.100.90")
    found = await _check(case, "asset", "vpn.example.com")
    assert found["known"] is True
    assert found["zone"] == "exposed"
    (fortios,) = [p for p in found["products"] if p["product"] == "FortiOS"]
    assert fortios["kev_matches"] == 1
    cve = await _check(case, "vulnerability", None, cve="CVE-2024-21762")
    assert [(p["product"], p["kev"]) for p in cve["matched_products"]] == [("FortiOS", True)]


async def test_others_sent_the_same() -> None:
    result = await _check(
        _case("exploit_unowned_product", "203.0.113.80"), "related_actors", "203.0.113.80", hours=24
    )
    assert result["same_type_actors"] == 3


async def test_correlations_are_where_the_check_finds_them() -> None:
    case = _case("vpn_bruteforce_compromise", "198.51.100.66")
    result = await _check(case, "correlations", "198.51.100.66", days=1)
    rules = {r["rule"] for r in result["rules"]}
    assert "corr.burst_then_success" in rules


async def test_the_world_is_gone_afterwards() -> None:
    case = _case("research_scanner", "198.51.100.20")
    _built, replayed = _replay(case, CONFIG, RULES)
    async with world(case.scenario, replayed, T0, RULES) as w:
        url = str(w.sessionmaker.kw["bind"].url)
    assert not Path(url.split("///", 1)[1]).parent.exists()


# --- the evaluation -----------------------------------------------------------------------


def _scripted(case: Any, *turns: dict[str, Any] | str) -> Provider:
    triage = answer(hypothesis="intrusion_attempt", confidence="low", relies_on=["e1"])
    return Provider(triage, *turns)


async def test_an_investigation_that_asks_the_wanted_checks(
    store: AiStore,  # noqa: F811
) -> None:
    case = _case("exploit_unowned_product", "198.51.100.90")
    built, _ = _replay(case, CONFIG, RULES)
    host = _alias(built, "vpn.example.com")
    store.transport = httpx.MockTransport(
        _scripted(
            case,
            asks(
                {"check": "asset", "alias": host},
                {"check": "vulnerability", "cve": "CVE-2024-21762"},
            ),
            concludes(hypothesis="intrusion_attempt", evidence=[{"ref": "c1", "says": "FortiOS"}]),
        )
    )
    (r,) = await evaluate_investigations(store, "mistral", None, [case], NOW)
    assert (r.triage_got, r.got, r.error) == ("intrusion_attempt", "intrusion_attempt", None)
    assert r.asked == ["asset", "vulnerability"]
    assert r.wanted_asked == 2
    assert r.rounds == 1
    assert r.triage_tokens == 1500
    assert r.tokens == 3000
    # nothing of the scenario or the run is left in the instance's database
    async with store.sessionmaker() as s:
        for table in (AiTriage, AiCheck, Event):
            assert await s.scalar(select(func.count()).select_from(table)) == 0
    # but the calls are in the budget
    assert (await store.budget("mistral", NOW))["calls"] == 3


async def test_a_failed_triage_is_not_investigated(store: AiStore) -> None:  # noqa: F811
    case = _case("research_scanner", "198.51.100.20")
    store.transport = httpx.MockTransport(Provider("not json", "not json"))
    (r,) = await evaluate_investigations(store, "mistral", None, [case], NOW)
    assert r.error == "triage_invalid_answer"
    assert r.got is None
    assert r.asked == []
    assert r.tokens == 0


async def test_an_invalid_investigation_is_counted(store: AiStore) -> None:  # noqa: F811
    case = _case("research_scanner", "198.51.100.20")
    store.transport = httpx.MockTransport(_scripted(case, "not json", "not json"))
    (r,) = await evaluate_investigations(store, "mistral", None, [case], NOW)
    assert r.triage_got == "intrusion_attempt"
    assert (r.got, r.error) == (None, "invalid_answer")


async def test_the_budget_stops_the_run(store: AiStore) -> None:  # noqa: F811
    case = _case("research_scanner", "198.51.100.20")
    triage = answer(hypothesis="benign_scan", relies_on=["e1"])
    store.transport = httpx.MockTransport(
        Provider(*[triage, concludes(hypothesis="benign_scan")] * 4)
    )
    # 10,000 tokens a month: three cases of 1500 + 1500 fit, the fourth does not start
    results = await evaluate_investigations(store, "mistral", None, [case] * 4, NOW)
    assert [r.error for r in results][:3] == [None, None, None]
    assert results[3].error == "budget_exhausted"


def test_the_summary_compares_with_the_triage() -> None:
    def r(
        expect: str, triage: str, got: str | None, wanted: tuple[str, ...], asked: list[str]
    ) -> InvestigationResult:
        return InvestigationResult(
            "s",
            "192.0.2.1",
            (expect,),
            wanted,
            triage_got=triage,
            got=got,
            asked=asked,
            rounds=1,
            tokens=100,
        )

    s = investigation_summary(
        [
            r(
                "benign_scan",
                "intrusion_attempt",
                "benign_scan",
                ("actor_history",),
                ["actor_history"],
            ),
            r(
                "intrusion_likely",
                "unknown",
                "intrusion_likely",
                ("asset", "vulnerability"),
                ["asset"],
            ),
            r("benign_scan", "benign_scan", "unknown", (), ["intel"]),
            r("benign_scan", "benign_scan", None, ("intel",), []),  # failed: left out
        ]
    )
    assert s["not_applicable"] == {}
    assert (s["investigated"], s["triage_correct"], s["correct"]) == (3, 1, 2)
    assert (s["triage_unknown"], s["unknown"]) == (1, 1)
    assert (s["triage_false_alarms"], s["false_alarms"]) == (1, 0)
    assert (s["wanted_checks"], s["wanted_asked"]) == (3, 2)
    assert (s["checks"], s["rounds"], s["failed"]) == (3, 3, 1)


async def test_the_command_prints_both_readings(
    store: AiStore,  # noqa: F811
    capsys: pytest.CaptureFixture[str],
) -> None:
    from teufelsberg.__main__ import _ai_eval

    case = _case("research_scanner", "198.51.100.20")
    built, _ = _replay(case, CONFIG, RULES)
    store.transport = httpx.MockTransport(
        _scripted(
            case,
            asks({"check": "actor_history", "alias": _alias(built, "198.51.100.20"), "days": 60}),
            concludes(hypothesis="benign_scan"),
        )
    )
    args = argparse.Namespace(
        connection="mistral", model=None, scenario="research_scanner", role="investigation"
    )
    assert await _ai_eval(store, args, NOW) == 0
    out = capsys.readouterr().out
    assert "up to 60,000 tokens" in out
    assert "triage intrusion_attempt (low)  investigation benign_scan (medium)" in out
    assert "wanted checks asked 1/1" in out
    assert "triage 0/1 correct, investigation 1/1" in out


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("history", [{"days_ago": 91, "source": "s", "category": "network", "type": "x"}]),
        ("history", [{"days_ago": 3, "source": "nowhere", "category": "network", "type": "x"}]),
        ("history", [{"days_ago": 3, "source": "s", "category": "network"}]),
        ("history", [{"days_ago": 3, "source": "s", "category": "network", "type": "x", "sql": 1}]),
        ("assets", [{"name": "no address"}]),
        ("assets", [{"ip": "192.0.2.1", "colour": "red"}]),
        (
            "triage",
            [{"actor": "192.0.2.1", "at": "1h", "expect": ["benign_scan"], "checks": "asset"}],
        ),
    ],
)
def test_the_new_scenario_keys_have_a_shape(key: str, value: Any) -> None:
    with pytest.raises(ConfigError):
        parse_scenario({"name": "x", "sources": {"s": "ids"}, key: value}, "x")


def test_an_unknown_check_in_a_label_is_refused() -> None:
    doc = {
        "name": "x",
        "sources": {"s": "ids"},
        "triage": [
            {"actor": "192.0.2.1", "at": "1h", "expect": ["benign_scan"], "checks": ["sql"]}
        ],
    }
    with pytest.raises(ValueError, match="unknown check 'sql'"):
        cases([parse_scenario(doc, "x")])


def test_the_summary_counts_checks_asked_for_the_wrong_entity() -> None:
    result = InvestigationResult(
        "s",
        "192.0.2.1",
        ("benign_scan",),
        (),
        got="benign_scan",
        asked=["asset", "target_history", "asset"],
        not_applicable=["asset", "target_history", "asset"],
        warnings=["timeline_unanchored"],
    )
    summary = investigation_summary([result])
    assert summary["not_applicable"] == {"asset": 2, "target_history": 1}
    assert summary["report_warnings"] == {"timeline_unanchored": 1}
