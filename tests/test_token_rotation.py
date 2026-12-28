"""Token rotation with a grace period (step 4 of the proposal)."""

from __future__ import annotations

import io
import json
import os
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.ingest.tokens import find_ingest_token

from .conftest import VAULT_KEY, csrf_header, login
from .helpers import run_sql
from .ingest_support import call, push, runtime_of

CANARY_IP = "192.0.2.9"
ROTATE = "/api/v1/sources/canary/tokens/rotate"


@pytest.fixture
def admin(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(make_settings()), client=(CANARY_IP, 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _connect(client: TestClient) -> str:
    response = client.post(
        "/api/v1/sources", json={"name": "canary", "plugin": "opencanary", "issue_token": "c-1"}
    )
    assert response.status_code == 201
    token: str = response.json()["token"]
    return token


def _tokens(client: TestClient) -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = client.get("/api/v1/sources/canary/tokens").json()
    return data


def _valid_at(client: TestClient, raw: str, at: datetime) -> bool:
    source_id = runtime_of(client).sources["canary"].id

    async def check() -> bool:
        async with runtime_of(client).sessionmaker() as s:
            return await find_ingest_token(s, source_id, raw, at) is not None

    result: bool = call(client, check)
    return result


def test_rotate_keeps_the_old_token_for_the_grace_period(admin: TestClient) -> None:
    old = _connect(admin)
    response = admin.post(ROTATE, json={})
    assert response.status_code == 201
    body = response.json()
    new = body["token"]
    assert new != old
    assert new in json.dumps(body["setup"])  # a fresh ready-to-paste block
    assert body["replaces"]["id"] == _tokens(admin)[0]["id"]
    assert _tokens(admin)[0]["replaced_by"] == body["id"]

    # both work now: the tool can be updated without a gap
    assert push(admin, "canary", {"logtype": 1001}, secret=old).status_code == 202
    assert push(admin, "canary", {"logtype": 1001}, secret=new).status_code == 202
    now = datetime.now(UTC)
    assert _valid_at(admin, old, now + timedelta(hours=23))
    assert not _valid_at(admin, old, now + timedelta(hours=25))  # expired by itself
    assert _valid_at(admin, new, now + timedelta(days=365))

    # rotating again picks the new token: one already being replaced is not a candidate
    again = admin.post(ROTATE, json={})
    assert again.status_code == 201
    assert again.json()["replaces"]["id"] == body["id"]


def test_grace_zero_revokes_at_once(admin: TestClient) -> None:
    old = _connect(admin)
    assert admin.post(ROTATE, json={"grace_hours": 0}).status_code == 201
    assert push(admin, "canary", {"logtype": 1001}, secret=old).status_code == 401
    assert _tokens(admin)[0]["revoked_at"] is not None


def test_an_earlier_expiry_is_kept(admin: TestClient) -> None:
    _connect(admin)
    short = admin.post("/api/v1/sources/canary/tokens", json={"name": "s", "expires_days": 1})
    admin.delete(f"/api/v1/sources/canary/tokens/{_tokens(admin)[0]['id']}")
    before = short.json()["expires_at"]
    admin.post(ROTATE, json={"grace_hours": 72})
    assert next(t for t in _tokens(admin) if t["name"] == "s")["expires_at"] == before


def test_several_active_tokens_need_a_choice(admin: TestClient) -> None:
    _connect(admin)
    admin.post("/api/v1/sources/canary/tokens", json={"name": "c-2"})
    response = admin.post(ROTATE, json={})
    assert response.status_code == 409
    assert {t["name"] for t in response.json()["active_tokens"]} == {"c-1", "c-2"}
    chosen = next(t for t in _tokens(admin) if t["name"] == "c-2")
    response = admin.post(ROTATE, json={"token_id": chosen["id"]})
    assert response.status_code == 201
    assert response.json()["replaces"]["name"] == "c-2"
    c1 = next(t for t in _tokens(admin) if t["name"] == "c-1")
    assert c1["expires_at"] is None  # the other sender is untouched


def test_nothing_to_rotate(admin: TestClient) -> None:
    _connect(admin)
    token_id = _tokens(admin)[0]["id"]
    admin.delete(f"/api/v1/sources/canary/tokens/{token_id}")
    assert admin.post(ROTATE, json={}).status_code == 409  # no active token
    assert admin.post(ROTATE, json={"token_id": token_id}).status_code == 409  # revoked
    assert admin.post(ROTATE, json={"token_id": "nope"}).status_code == 404


@pytest.mark.parametrize("hours", [-1, 169])
def test_grace_is_bounded(admin: TestClient, hours: int) -> None:
    _connect(admin)
    assert admin.post(ROTATE, json={"grace_hours": hours}).status_code == 422


def test_rotation_is_audited_without_values(admin: TestClient) -> None:
    old = _connect(admin)
    new = admin.post(ROTATE, json={}).json()["token"]
    rows = run_sql(
        runtime_of(admin).settings,
        text("SELECT action, details FROM audit_entry WHERE action LIKE 'ingest_token.%'"),
    )
    actions = [r[0] for r in rows]
    assert actions.count("ingest_token.created") == 2
    assert "ingest_token.rotated" in actions
    dumped = json.dumps([r[1] for r in rows], default=str)
    assert old not in dumped
    assert new not in dumped


def test_onboarding_follows_the_new_token(admin: TestClient) -> None:
    old = _connect(admin)
    push(admin, "canary", {"logtype": 1001}, secret=old)
    admin.post(ROTATE, json={})
    assert admin.get("/api/v1/sources/canary/onboarding").json()["status"] == "waiting"


def test_cli_rotate(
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

    old = _connect(admin)
    assert main(["source-token", "rotate", "canary"]) == 0
    captured = capsys.readouterr()
    new = captured.out.split("Bearer ")[1].split('"')[0]
    assert new.startswith("tbi_")
    assert new != old
    assert "valid until" in captured.err  # when the old one stops working
    assert push(admin, "canary", {"logtype": 1001}, secret=new).status_code == 202

    assert main(["source-token", "list", "canary"]) == 0
    listing = capsys.readouterr().out
    assert "expires" in listing

    admin.post("/api/v1/sources/canary/tokens", json={"name": "c-3"})
    assert main(["source-token", "rotate", "canary"]) == 1  # several active: choose
    assert "--token" in capsys.readouterr().err
    old_row = next(t for t in _tokens(admin) if t["name"] == "c-3")
    assert (
        main(["source-token", "rotate", "canary", "--token", old_row["id"], "--grace-hours", "0"])
        == 0
    )
    capsys.readouterr()
    revoked = next(t for t in _tokens(admin) if t["id"] == old_row["id"])
    assert revoked["revoked_at"] is not None
