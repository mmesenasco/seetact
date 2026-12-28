from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from teufelsberg.__main__ import main

from .conftest import VAULT_KEY


@pytest.fixture
def cli_env(tmp_path: Path, db_url: str, monkeypatch: pytest.MonkeyPatch) -> Path:
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", db_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)
    return tmp_path


def test_cli_end_to_end(cli_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["migrate"]) == 0
    pw = cli_env / "pw"
    pw.write_text("a-long-enough-password\n", encoding="utf-8")
    assert main(["create-admin", "--login", "ops", "--password-file", str(pw)]) == 0
    assert main(["create-admin", "--login", "ops", "--password-file", str(pw)]) == 1  # exists
    capsys.readouterr()
    assert main(["token", "create", "--name", "screen", "--scopes", "read", "--user", "ops"]) == 0
    token = capsys.readouterr().out.strip()
    assert token.startswith("tb_")
    assert main(["token", "list"]) == 0
    assert "screen  read  all sites  active" in capsys.readouterr().out
    # a site the owner has no role on, or that does not exist: refused
    args = ["token", "create", "--name", "x", "--scopes", "read", "--user", "ops"]
    assert main([*args, "--site", "nowhere"]) == 1
    assert "has no role on a site 'nowhere'" in capsys.readouterr().err
    assert main([*args, "--site", "default"]) == 0
    capsys.readouterr()
    assert main(["token", "list"]) == 0
    assert "x  read  default  active" in capsys.readouterr().out
    assert main(["verify"]) == 0


def test_cli_rejects_short_password(cli_env: Path) -> None:
    assert main(["migrate"]) == 0
    pw = cli_env / "pw"
    pw.write_text("short\n", encoding="utf-8")
    assert main(["create-admin", "--login", "ops", "--password-file", str(pw)]) == 1


def test_serve_with_invalid_config_exits_2_with_one_line(
    cli_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pw = cli_env / "pw"
    pw.write_text("short", encoding="utf-8")
    monkeypatch.setenv("TEUFELSBERG_ADMIN_LOGIN", "admin")
    monkeypatch.setenv("TEUFELSBERG_ADMIN_PASSWORD_FILE", str(pw))
    with pytest.raises(SystemExit) as exc:
        main(["serve"])
    assert exc.value.code == 2  # documented: configuration error, fix the config
    out = capsys.readouterr()
    (line,) = out.err.strip().splitlines()
    assert line.startswith("configuration error:")
    assert "Traceback" not in out.err + out.out
    events = [json.loads(x) for x in out.out.strip().splitlines()]
    assert events[-1]["event"] == "startup_failed"
    assert events[-1]["reason"] == "configuration"
