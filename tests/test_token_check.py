"""Token diagnostics: malformed tokens are named as such; a CLI check never echoes the token."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path

import pytest
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.ingest.tokens import is_well_formed

from .conftest import VAULT_KEY, csrf_header, login
from .helpers import run_sql
from .ingest_support import push, runtime_of


def _token(client: TestClient, source: str = "echo") -> str:
    login(client)
    response = client.post(
        f"/api/v1/sources/{source}/tokens", json={"name": "t"}, headers=csrf_header(client)
    )
    token: str = response.json()["token"]
    return token


def test_well_formed() -> None:
    assert is_well_formed("tbi_" + "A" * 43)
    assert not is_well_formed("tbi\\_" + "A" * 43)  # markdown-escaped underscore
    assert not is_well_formed("tbi_" + "A" * 42)
    assert not is_well_formed("tbi_" + "A" * 42 + "!")


def test_malformed_token_is_named_in_the_evidence(ingest_client: TestClient) -> None:
    token = _token(ingest_client)
    escaped = token.replace("_", "\\_")
    assert push(ingest_client, "echo", {"events": []}, secret=escaped).status_code == 401
    rows = run_sql(
        runtime_of(ingest_client).settings,
        text("SELECT details FROM audit_entry WHERE action = 'ingest.rejected'"),
    )
    reasons = [(d if isinstance(d, dict) else json.loads(d))["reason"] for (d,) in rows]
    assert reasons == ["malformed_token"]
    assert token[4:12] not in json.dumps([r for (r,) in rows], default=str)


@pytest.fixture
def cli(ingest_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    rt = runtime_of(ingest_client)
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    cfg = tmp_path / "cli.yaml"
    cfg.write_text("sites:\n  - name: default\n", encoding="utf-8")  # differs from the server's
    monkeypatch.setenv("TEUFELSBERG_CONFIG", str(cfg))
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(rt.settings.data_dir))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", rt.settings.database_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)
    return ingest_client


def _check(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    source: str,
    supplied: str,
) -> tuple[int, str]:
    monkeypatch.setattr("sys.stdin", io.StringIO(supplied + "\n"))
    code = main(["source-token", "check", source])
    out = capsys.readouterr()
    assert supplied.strip() not in out.out + out.err  # never echoed
    return code, out.out + out.err


def test_check_valid_escaped_revoked_and_foreign(
    cli: TestClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    token = _token(cli)
    code, out = _check(monkeypatch, capsys, "echo", token)
    assert code == 0
    assert "valid" in out

    code, out = _check(monkeypatch, capsys, "echo", token.replace("_", "\\_"))
    assert code == 1
    assert "\\" in out
    assert "without them it is valid" in out

    code, out = _check(monkeypatch, capsys, "crowdsec", token)
    assert code == 1
    assert "another source" in out

    token_id = cli.get("/api/v1/sources/echo/tokens").json()[0]["id"]
    cli.delete(f"/api/v1/sources/echo/tokens/{token_id}", headers=csrf_header(cli))
    code, out = _check(monkeypatch, capsys, "echo", token)
    assert code == 1
    assert "revoked" in out


def test_source_token_cli_does_not_reconcile_the_yaml(
    cli: TestClient, capsys: pytest.CaptureFixture[str]
) -> None:
    """Run with a config that lists no sources, it must not retire the server's sources."""
    assert main(["source-token", "create", "echo", "--name", "cli"]) == 0
    out = capsys.readouterr()
    assert out.out.strip().startswith("tbi_")
    assert "plain text" in out.err  # copy hint on stderr, token alone on stdout
    statuses = dict(
        run_sql(runtime_of(cli).settings, text("SELECT config_ref, status FROM source"))
    )
    assert "retired" not in statuses.values()
