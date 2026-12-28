"""``seetact ai eval --role verify`` (ADR 0071, point 5): the look after an action over
the shipped scenarios, judged by code as the product judges it, then read by the model.
Opt-in, never in CI: every test here answers from a fake provider."""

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

from teufelsberg.__main__ import main
from teufelsberg.ai.connections import AiStore
from teufelsberg.ai.eval import (
    VerifyResult,
    evaluate_verifications,
    verify_cases,
    verify_checks,
    verify_summary,
)
from teufelsberg.bootstrap import make_vault
from teufelsberg.config import ConfigError, Settings
from teufelsberg.db.engine import make_engine, make_sessionmaker
from teufelsberg.db.migrate import upgrade_to_head
from teufelsberg.engine.config import load_engine_config
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.scenarios import load_scenarios, parse_scenario

from .conftest import VAULT_KEY

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def shipped() -> list[Any]:
    return verify_cases(load_scenarios())


def _case(shipped: list[Any], scenario: str) -> Any:
    return next(c for c in shipped if c.scenario.name == scenario)


# --- the labels and the code's verdict ------------------------------------------------------


def test_the_shipped_looks(shipped: list[Any]) -> None:
    labels = {c.scenario.name: c.expect for c in shipped}
    assert labels == {
        "rotation_after_ban": "still_present",
        "ban_then_quiet": "fixed",
        "ban_then_silence": "cannot_confirm",
    }


def test_the_evidence_alone_gets_every_look_right(shipped: list[Any]) -> None:
    """The labels are what the product's code concludes: the model is scored against
    them, and can only make a ``fixed`` more cautious."""
    config, rules = load_engine_config(None), load_rules(None)
    for case in shipped:
        assert verify_checks(case, config, rules)["verdict"] == case.expect, case.scenario.name


def test_what_makes_the_rotation_still_present(shipped: list[Any]) -> None:
    checks = verify_checks(
        _case(shipped, "rotation_after_ban"), load_engine_config(None), load_rules(None)
    )
    assert checks["target"] == {"blocked": 1, "active": 0}  # the ban itself, not counted
    assert checks["neighbours"]["active"] > 0
    assert checks["rules"] == ["corr.authentication_failure_burst"]


def test_silence_is_not_safety(shipped: list[Any]) -> None:
    checks = verify_checks(
        _case(shipped, "ban_then_silence"), load_engine_config(None), load_rules(None)
    )
    assert checks["target"]["active"] == checks["neighbours"]["active"] == 0
    assert checks["sources_alive"] is False


@pytest.mark.parametrize(
    ("item", "match"),
    [
        ({"actor": "192.0.2.1", "action_at": "1h", "check_at": "2h"}, "has actor"),
        ({"actor": "x", "action_at": "1h", "check_at": "2h", "expect": "gone"}, "one of"),
        ({"actor": "x", "action_at": "2h", "check_at": "1h", "expect": "fixed"}, "after"),
        ({"actor": "x", "action_at": "soon", "check_at": "1h", "expect": "fixed"}, "verify"),
    ],
)
def test_a_look_has_a_shape(item: dict[str, Any], match: str) -> None:
    doc = {"name": "x", "sources": {"s": "ids"}, "verify": [item]}
    with pytest.raises(ConfigError, match=match):
        parse_scenario(doc, "x")


# --- the score ------------------------------------------------------------------------------


def test_the_score() -> None:
    fixed_doubted = VerifyResult("s", "a", "fixed", "fixed", "cannot_confirm", "cannot_confirm")
    cleared = VerifyResult("s", "a", "still_present", "still_present", "fixed", "still_present")
    right = VerifyResult("s", "a", "fixed", "fixed", "fixed", "fixed")
    s = verify_summary([fixed_doubted, cleared, right])
    assert (s["total"], s["correct"], s["evidence_correct"], s["model_agrees"]) == (3, 2, 3, 1)
    assert (s["needless_doubt"], s["would_clear"]) == (1, 1)


# --- a run ----------------------------------------------------------------------------------


class Fake:
    def __init__(self, verdict: str | dict[str, Any] = "fixed") -> None:
        self.verdict = verdict
        self.calls: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "mistral-large-2512"}]})
        body = json.loads(request.content)
        self.calls.append(body)
        content = (
            {"verdict": self.verdict, "summary": "As counted.", "relies_on": ["target"]}
            if isinstance(self.verdict, str)
            else self.verdict
        )
        return httpx.Response(
            200,
            json={
                "id": "c",
                "model": "mistral-large-2512",
                "choices": [{"message": {"role": "assistant", "content": json.dumps(content)}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
            },
        )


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


async def test_a_model_never_clears_what_is_still_there(store: AiStore, shipped: list[Any]) -> None:
    fake = Fake("fixed")
    store.transport = httpx.MockTransport(fake)
    (r,) = await evaluate_verifications(
        store, "mistral", None, [_case(shipped, "rotation_after_ban")], NOW
    )
    assert (r.evidence, r.model_got, r.final, r.verdict_by) == (
        "still_present",
        "fixed",
        "still_present",
        "evidence",
    )
    assert r.correct
    assert r.would_clear
    sent = fake.calls[0]["messages"][-1]["content"]
    assert "203.0.113" not in sent
    assert '"schema":"teufelsberg.verify-input/1"' in sent


async def test_a_doubt_makes_a_fix_uncertain(store: AiStore, shipped: list[Any]) -> None:
    store.transport = httpx.MockTransport(Fake("cannot_confirm"))
    (r,) = await evaluate_verifications(
        store, "mistral", None, [_case(shipped, "ban_then_quiet")], NOW
    )
    assert (r.final, r.verdict_by) == ("cannot_confirm", "model")
    assert not r.correct
    assert r.needless_doubt


async def test_an_invalid_answer_is_an_error(store: AiStore, shipped: list[Any]) -> None:
    store.transport = httpx.MockTransport(Fake({"verdict": "fixed", "summary": "http://x.example"}))
    (r,) = await evaluate_verifications(
        store, "mistral", None, [_case(shipped, "ban_then_quiet")], NOW
    )
    assert r.error == "link"
    assert (r.final, r.verdict_by) == ("fixed", "evidence")


# --- the command line -----------------------------------------------------------------------


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in list(os.environ):
        if var.startswith(("TEUFELSBERG_", "SEETACT_")):
            monkeypatch.delenv(var)


def test_the_command(
    tmp_path: Path,
    db_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    clean_env: None,
) -> None:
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
    fake = Fake("fixed")
    load = AiStore.load

    async def load_with_fake(self: AiStore) -> None:
        await load(self)
        self.transport = httpx.MockTransport(fake)

    monkeypatch.setattr(AiStore, "load", load_with_fake)
    assert main(["--config", str(config), "migrate"]) == 0
    args = ["--config", str(config), "ai", "eval", "mistral", "--role", "verify"]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "3 calls to mistral" in out
    assert "ok   ban_then_quiet" in out
    assert "ok   rotation_after_ban" in out
    assert "final cannot_confirm (by evidence)" in out
    assert "3/3 final verdicts as expected" in out
    assert "the model said fixed where it was not (seetact kept the evidence): 2" in out
    assert main([*args, "--scenario", "noise_no_proposal"]) == 1
    assert "no look after an action" in capsys.readouterr().err
