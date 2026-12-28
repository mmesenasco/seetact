"""Onboarding status (step 2): waiting, received, or rejected with the reason."""

from __future__ import annotations

import io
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
from teufelsberg.db.models import IngestToken, Source

from .conftest import VAULT_KEY, csrf_header, login
from .ingest_support import call, push, runtime_of

CANARY_IP = "192.0.2.9"


@pytest.fixture
def admin(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(make_settings()), client=(CANARY_IP, 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _connect(client: TestClient, **body: Any) -> str:
    response = client.post(
        "/api/v1/sources",
        json={"name": "canary", "plugin": "opencanary", "issue_token": "c-1", **body},
    )
    assert response.status_code == 201
    token: str = response.json()["token"]
    return token


def _status(client: TestClient) -> dict[str, Any]:
    response = client.get("/api/v1/sources/canary/onboarding")
    assert response.status_code == 200
    data: dict[str, Any] = response.json()
    return data


def test_waiting_then_received(admin: TestClient) -> None:
    token = _connect(admin)
    assert _status(admin)["status"] == "waiting"
    assert push(admin, "canary", {"logtype": 1001}, secret=token).status_code == 202
    status = _status(admin)
    assert status["status"] == "received"
    assert status["at"] is not None


@pytest.mark.parametrize(
    ("mangle", "reason"),
    [
        (lambda t: t.replace("_", "\\_"), "malformed_token"),
        (lambda t: t[:-1] + ("A" if t[-1] != "A" else "B"), "unknown_source_or_auth"),
    ],
)
def test_rejected_with_the_reason(
    admin: TestClient, mangle: Callable[[str], str], reason: str
) -> None:
    token = _connect(admin)
    assert push(admin, "canary", {"logtype": 1001}, secret=mangle(token)).status_code == 401
    status = _status(admin)
    assert status["status"] == "rejected"
    assert status["reason"] == reason
    assert token not in str(status)


def test_ip_not_allowed_shows_the_address_seen(admin: TestClient) -> None:
    token = _connect(admin, allowed_ips=["198.51.100.0/24"])
    assert push(admin, "canary", {"logtype": 1001}, secret=token).status_code == 403
    status = _status(admin)
    assert status["reason"] == "ip_not_allowed"
    assert status["seen_from"] == CANARY_IP  # what to put in allowed_ips


def test_a_new_token_starts_waiting_again(admin: TestClient) -> None:
    token = _connect(admin)
    push(admin, "canary", {"logtype": 1001}, secret=token)
    admin.post("/api/v1/sources/canary/tokens", json={"name": "c-2"})
    assert _status(admin)["status"] == "waiting"  # follows the newest token


def test_a_later_success_clears_an_earlier_rejection(admin: TestClient) -> None:
    token = _connect(admin)
    push(admin, "canary", {"logtype": 1001}, secret=token.replace("_", "\\_"))
    push(admin, "canary", {"logtype": 1001}, secret=token)
    assert _status(admin)["status"] == "received"


def test_cli_status_wait(
    admin: TestClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rt = runtime_of(admin)
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    cfg = tmp_path / "cli.yaml"
    cfg.write_text("sites:\n  - name: default\n", encoding="utf-8")
    monkeypatch.setenv("TEUFELSBERG_CONFIG", str(cfg))
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(rt.settings.data_dir))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", rt.settings.database_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    token = _connect(admin)
    monkeypatch.setattr("teufelsberg.__main__.WATCH_POLL_S", 0.05)
    assert main(["source", "status", "canary", "--wait", "0.2"]) == 1  # nothing yet: timeout
    assert "waiting" in capsys.readouterr().out.lower()
    push(admin, "canary", {"logtype": 1001}, secret=token.replace("_", "\\_"))
    assert main(["source", "status", "canary"]) == 1
    assert "copy" in capsys.readouterr().out  # the malformed-token advice
    push(admin, "canary", {"logtype": 1001}, secret=token)
    assert main(["source", "status", "canary", "--wait", "5"]) == 0
    assert "received" in capsys.readouterr().out.lower()


def test_repeated_rejections_write_the_row_once(
    admin: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _connect(admin)
    writes: list[str] = []
    recorder = runtime_of(admin).rejections
    original = recorder.sessionmaker

    def counting() -> Any:
        writes.append("w")
        return original.begin()

    monkeypatch.setattr(recorder, "sessionmaker", type("S", (), {"begin": staticmethod(counting)}))
    bad = token.replace("_", "\\_")
    for _ in range(5):
        push(admin, "canary", {"logtype": 1001}, secret=bad)
    assert len(writes) == 1  # same reason within the interval: one UPDATE
    push(admin, "canary", {"logtype": 1001}, secret=token[:-1] + ("A" if token[-1] != "A" else "B"))
    assert len(writes) == 2  # a different reason is news


def _row(client: TestClient) -> Source:
    async def get() -> Source:
        async with runtime_of(client).sessionmaker() as s:
            row = (await s.execute(select(Source).where(Source.config_ref == "canary"))).scalar()
            assert row is not None
            return row

    result: Source = call(client, get)
    return result


def test_accepted_push_clears_the_address_seen(admin: TestClient) -> None:
    token = _connect(admin)
    push(admin, "canary", {"logtype": 1001}, secret=token.replace("_", "\\_"))
    assert _row(admin).last_rejection_ip == CANARY_IP
    push(admin, "canary", {"logtype": 1001}, secret=token)
    row = _row(admin)
    assert row.last_rejection_ip is None
    assert row.last_rejection is None
    assert row.last_rejected_at is None


def test_a_rejection_older_than_the_last_use_does_not_count(admin: TestClient) -> None:
    """Without relying on the clearing above (paused source, or a race)."""
    token = _connect(admin)
    push(admin, "canary", {"logtype": 1001}, secret=token)

    async def older_rejection() -> None:
        async with runtime_of(admin).sessionmaker.begin() as s:
            row = (await s.execute(select(Source).where(Source.config_ref == "canary"))).scalar()
            token_row = (await s.execute(select(IngestToken))).scalars().all()[-1]
            assert row is not None
            assert token_row.last_used_at is not None
            # after the token was created, before it was used
            middle = (token_row.last_used_at - token_row.created_at) / 2
            row.last_rejected_at = token_row.created_at + middle
            row.last_rejection = "hard_limit"

    call(admin, older_rejection)
    assert _status(admin)["status"] == "received"


def test_unknown_token_id_is_404(admin: TestClient) -> None:
    _connect(admin)
    assert admin.get("/api/v1/sources/canary/onboarding?token_id=nope").status_code == 404
    assert admin.get("/api/v1/sources/nope/onboarding").status_code == 404
