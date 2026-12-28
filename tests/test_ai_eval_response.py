"""``seetact ai eval --role response`` (ADR 0072): the proposals over the shipped
scenarios, scored against the actions each episode calls for. Opt-in, never in CI: every
test here answers from a fake provider."""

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

from teufelsberg import actions
from teufelsberg.__main__ import main
from teufelsberg.ai.connections import AiStore
from teufelsberg.ai.eval import (
    ResponseResult,
    case_input,
    cases,
    evaluate_responses,
    response_cases,
    response_summary,
)
from teufelsberg.ai.triage import HARMLESS, MALICIOUS
from teufelsberg.bootstrap import make_vault
from teufelsberg.config import ConfigError, Settings
from teufelsberg.db.engine import make_engine, make_sessionmaker
from teufelsberg.db.migrate import upgrade_to_head
from teufelsberg.db.models import AiTriage
from teufelsberg.engine.config import load_engine_config
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.scenarios import load_scenarios, parse_scenario

from .conftest import VAULT_KEY
from .test_ai_triage import answer

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def shipped() -> list[Any]:
    return cases(load_scenarios())


def _case(shipped: list[Any], scenario: str) -> Any:
    return next(c for c in shipped if c.scenario.name == scenario and c.expect_actions)


# --- the labels ---------------------------------------------------------------------------


def test_every_intrusion_says_which_actions_answer_it(shipped: list[Any]) -> None:
    """A malicious episode without ``expect_actions`` would go unscored."""
    malicious = [c for c in shipped if set(c.expect) <= MALICIOUS]
    assert malicious
    assert [c for c in malicious if not c.expect_actions] == []
    for c in malicious:
        assert set(c.expect_actions) <= set(actions.CATALOGUE), c


def test_a_harmless_episode_calls_for_nothing(shipped: list[Any]) -> None:
    for c in shipped:
        if set(c.expect) <= HARMLESS:
            assert c.expect_actions == (), c
    assert len(response_cases(shipped)) == len(shipped)


def test_the_new_scenarios(shipped: list[Any]) -> None:
    names = {c.scenario.name: c.expect_actions for c in shipped}
    assert names["rotation_after_ban"] == ("block_network",)
    assert "revoke_sessions" in names["signin_after_burst"]
    assert names["noise_no_proposal"] == ()


@pytest.mark.parametrize("bad", ["block_address", [1], {"a": 1}])
def test_expect_actions_has_a_shape(bad: Any) -> None:
    doc = {
        "name": "x",
        "sources": {"s": "ids"},
        "triage": [
            {"actor": "192.0.2.1", "at": "1h", "expect": ["benign_scan"], "expect_actions": bad}
        ],
    }
    with pytest.raises(ConfigError, match="expect_actions"):
        parse_scenario(doc, "x")


def test_an_unknown_action_is_refused() -> None:
    doc = {
        "name": "x",
        "sources": {"s": "ids"},
        "triage": [
            {
                "actor": "192.0.2.1",
                "at": "1h",
                "expect": ["benign_scan"],
                "expect_actions": ["nuke"],
            }
        ],
    }
    with pytest.raises(ValueError, match="unknown action 'nuke'"):
        cases([parse_scenario(doc, "x")])


def test_neighbours_reach_the_input(shipped: list[Any]) -> None:
    """The rotation inside one /24 shows in the input as the product counts it, so a
    network block has something to rest on."""
    case = _case(shipped, "rotation_after_ban")
    built = case_input(case, load_engine_config(None), load_rules(None))
    nb = built.payload["episode"]["neighbours"]
    assert nb["count"] == 3
    assert nb["same_target"] == 3
    assert "203.0.113" not in json.dumps(built.payload)


def test_no_neighbours_for_a_lone_actor(shipped: list[Any]) -> None:
    case = _case(shipped, "signin_after_burst")
    built = case_input(case, load_engine_config(None), load_rules(None))
    assert built.payload["episode"]["neighbours"]["count"] == 0
    assert "account-1" in built.aliases


# --- the score ----------------------------------------------------------------------------


def _r(
    wanted: tuple[str, ...],
    proposed: list[tuple[str, str | None]],
    *,
    asked: bool = True,
    error: str | None = None,
) -> ResponseResult:
    return ResponseResult(
        "s", "a", ("intrusion_attempt",), wanted, "intrusion_attempt", asked, proposed, error=error
    )


def test_one_expected_action_is_enough() -> None:
    assert _r(("block_network",), [("block_address", "ip-1"), ("block_network", "ip-1")]).correct
    assert not _r(("block_network",), [("block_address", "ip-1")]).correct


def test_nothing_called_for_allows_only_internal_actions() -> None:
    assert _r((), []).correct
    assert _r((), [("watch_address", "ip-1"), ("ask_person", None)]).correct
    assert not _r((), [("block_address", "ip-1")]).correct
    # the triage saw no intrusion: nothing asked, nothing proposed
    assert _r((), [], asked=False).correct


def test_overreach_and_high_risk() -> None:
    r = _r(("block_address",), [("block_address", "ip-1"), ("disable_account", "account-1")])
    assert r.correct
    assert r.overreach == ["disable_account"]
    s = response_summary([r, _r((), [("quarantine_host", "host-1")])])
    assert s["overreach"] == {"disable_account": 1, "quarantine_host": 1}
    assert s["high_risk"] == 2
    assert s["proposed_anyway"] == 1


def test_the_summary_tells_missed_from_not_asked() -> None:
    s = response_summary(
        [
            _r(("block_network",), [("block_address", "ip-1")]),  # missed
            _r(("block_network",), [], asked=False),  # the triage saw no intrusion
            _r(("block_network",), [], error="invalid_answer"),
            _r((), []),
        ]
    )
    assert (s["missed"], s["not_asked"], s["with_action"], s["nothing_to_do"]) == (1, 1, 3, 1)
    assert s["errors"] == {"invalid_answer": 1}
    assert s["correct"] == 1


# --- a run --------------------------------------------------------------------------------


class Roles:
    """A fake endpoint: the triage's answer, then the response's."""

    def __init__(self, triage: dict[str, Any], response: dict[str, Any] | str) -> None:
        self.triage, self.response = triage, response
        self.calls: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "mistral-large-2512"}]})
        body = json.loads(request.content)
        self.calls.append(body)
        responding = "Propose what to do now" in body["messages"][0]["content"]
        item = self.response if responding else self.triage
        content = item if isinstance(item, str) else json.dumps(item)
        return httpx.Response(
            200,
            json={
                "id": "c",
                "model": "mistral-large-2512",
                "choices": [{"message": {"role": "assistant", "content": content}}],
                "usage": {"prompt_tokens": 1000, "completion_tokens": 200},
            },
        )

    def responses(self) -> list[dict[str, Any]]:
        out = []
        for body in self.calls:
            if "Propose what to do now" in body["messages"][0]["content"]:
                text = body["messages"][1]["content"]  # the data; a retry adds a message
                out.append(json.loads(text[text.index("{") :]))
        return out


@pytest.fixture
async def store(make_settings: Callable[..., Settings], tmp_path: Path) -> Any:
    key = tmp_path / "mistral.key"
    key.write_text("mistral-key-not-to-leak-0123456789\n", encoding="utf-8")
    settings = make_settings(
        ai={
            "connections": [
                {"name": "mistral", "preset": "mistral", "monthly_tokens": 100_000, "key_file": key}
            ]
        }
    )
    engine = make_engine(settings)
    await upgrade_to_head(engine)
    store = AiStore(make_sessionmaker(engine), make_vault(settings), settings)
    await store.load()
    yield store
    await engine.dispose()


def _proposals(*items: tuple[str, str | None]) -> dict[str, Any]:
    return {
        "summary": "Block the network.",
        "proposals": [
            {"action": a, "target": t, "reason": "It keeps coming back.", "relies_on": ["e1"]}
            for a, t in items
        ],
    }


async def test_a_run_triages_then_proposes(store: AiStore, shipped: list[Any]) -> None:
    case = _case(shipped, "rotation_after_ban")
    fake = Roles(
        answer(hypothesis="intrusion_attempt", relies_on=["e1"]),
        _proposals(("block_network", "ip-1")),
    )
    store.transport = httpx.MockTransport(fake)
    (r,) = await evaluate_responses(store, "mistral", None, [case], NOW)
    assert r.asked
    assert r.correct
    assert r.proposed == [("block_network", "ip-1")]
    assert (r.triage_tokens, r.tokens) == (1200, 1200)
    (sent,) = fake.responses()
    # the product's input: the episode, the triage's assessment, the guides, the catalogue
    assert sent["schema"] == "teufelsberg.response-input/1"
    assert sent["assessment"]["by"] == "triage"
    assert sent["episode"]["episode"]["neighbours"]["count"] == 3
    assert sent["guide_steps"], "the burst rule's guide has Contain steps"
    assert {a["id"] for a in sent["actions"]} == set(actions.CATALOGUE)
    assert "203.0.113" not in json.dumps(fake.calls)
    async with store.sessionmaker() as s:
        assert await s.scalar(select(func.count()).select_from(AiTriage)) == 0


async def test_no_response_without_an_intrusion(store: AiStore, shipped: list[Any]) -> None:
    case = _case(shipped, "rotation_after_ban")
    fake = Roles(answer(hypothesis="benign_scan", relies_on=["e1"]), _proposals())
    store.transport = httpx.MockTransport(fake)
    (r,) = await evaluate_responses(store, "mistral", None, [case], NOW)
    assert not r.asked
    assert not r.correct  # an action was called for
    assert fake.responses() == []


async def test_an_unknown_target_is_counted(store: AiStore, shipped: list[Any]) -> None:
    case = _case(shipped, "signin_after_burst")
    fake = Roles(
        answer(hypothesis="intrusion_likely", relies_on=["e1"]),
        _proposals(("revoke_sessions", "account-1"), ("block_address", "ip-7")),
    )
    store.transport = httpx.MockTransport(fake)
    (r,) = await evaluate_responses(store, "mistral", None, [case], NOW)
    assert r.correct
    assert r.unknown_target == 1
    assert r.overreach == ["block_address"]


async def test_an_invalid_response_is_an_error(store: AiStore, shipped: list[Any]) -> None:
    case = _case(shipped, "signin_after_burst")
    fake = Roles(answer(hypothesis="intrusion_likely", relies_on=["e1"]), "not json")
    store.transport = httpx.MockTransport(fake)
    (r,) = await evaluate_responses(store, "mistral", None, [case], NOW)
    assert r.error == "invalid_answer"
    assert not r.correct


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
    fake = Roles(
        answer(hypothesis="intrusion_attempt", relies_on=["e1"]),
        _proposals(("block_network", "ip-1")),
    )
    load = AiStore.load

    async def load_with_fake(self: AiStore) -> None:
        await load(self)
        self.transport = httpx.MockTransport(fake)

    monkeypatch.setattr(AiStore, "load", load_with_fake)
    assert main(["--config", str(config), "migrate"]) == 0
    args = ["--config", str(config), "ai", "eval", "mistral", "--role", "response"]
    code = main([*args, "--scenario", "rotation_after_ban"])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "1 episode with mistral" in out
    assert "ok   rotation_after_ban" in out
    assert "block_network(ip-1)" in out
    assert "1/1 answered as expected" in out
    assert "203.0.113" not in json.dumps(fake.calls)
    # a harmless episode: the triage says benign, nothing is proposed, nothing asked
    fake.triage = answer(hypothesis="benign_scan", relies_on=["e1"])
    assert main([*args, "--scenario", "noise_no_proposal"]) == 0
    out = capsys.readouterr().out
    assert "not asked (triage benign_scan)" in out
    assert "1/1 answered as expected" in out
