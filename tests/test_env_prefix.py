"""ADR 0042: environment variables take the SEETACT_ prefix; TEUFELSBERG_ is still read
until 1.0, a conflict between the two stops the start, and old names are reported."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from starlette.testclient import TestClient

import teufelsberg.config as config_module
from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.config import ConfigError, Settings, legacy_env_names, load_settings

from .conftest import csrf_header, login


def test_the_new_prefix_is_read(tmp_path: Path) -> None:
    key = tmp_path / "vault.key"
    key.write_text("ab" * 32 + "\n", encoding="utf-8")
    s = load_settings(
        None,
        {
            "SEETACT_DATA_DIR": str(tmp_path),
            "SEETACT_AUTH__SESSION_IDLE_MINUTES": "20",
            "SEETACT_SECRETS__VAULT_KEY_FILE": str(key),
        },
    )
    assert s.data_dir == tmp_path
    assert s.auth.session_idle_minutes == 20
    assert s.secrets.vault_key is not None
    assert s.secrets.vault_key.get_secret_value() == "ab" * 32
    assert s.legacy_env == ()


def test_the_old_prefix_still_works_and_is_reported(tmp_path: Path) -> None:
    s = load_settings(
        None,
        {"TEUFELSBERG_DATA_DIR": str(tmp_path), "SEETACT_AUTH__SESSION_IDLE_MINUTES": "20"},
    )
    assert s.data_dir == tmp_path  # mixed, one variable at a time
    assert s.auth.session_idle_minutes == 20
    assert s.legacy_env == ("TEUFELSBERG_DATA_DIR",)


def test_equal_values_under_both_prefixes_are_accepted(tmp_path: Path) -> None:
    s = load_settings(
        None, {"TEUFELSBERG_DATA_DIR": str(tmp_path), "SEETACT_DATA_DIR": str(tmp_path)}
    )
    assert s.data_dir == tmp_path


@pytest.mark.parametrize("secret", ["plain", "file"])
def test_a_conflict_stops_the_start_and_names_no_value(tmp_path: Path, secret: str) -> None:
    key_new = tmp_path / "new.key"
    key_new.write_text("cd" * 32, encoding="utf-8")
    env = {"SEETACT_DATA_DIR": str(tmp_path), "SEETACT_SECRETS__VAULT_KEY_FILE": str(key_new)}
    if secret == "plain":
        env["TEUFELSBERG_SECRETS__VAULT_KEY"] = "ab" * 32
    else:
        key_old = tmp_path / "old.key"
        key_old.write_text("ab" * 32, encoding="utf-8")
        env["TEUFELSBERG_SECRETS__VAULT_KEY_FILE"] = str(key_old)
    with pytest.raises(ConfigError) as exc:
        load_settings(None, env)
    message = str(exc.value)
    assert "secrets.vault_key" in message
    assert "SEETACT_" in message
    assert "TEUFELSBERG_" in message
    assert "ab" * 32 not in message
    assert "cd" * 32 not in message


def test_the_config_path_follows_the_same_rules(tmp_path: Path) -> None:
    a = tmp_path / "a.yaml"
    a.write_text("server:\n  port: 9001\n", encoding="utf-8")
    b = tmp_path / "b.yaml"
    b.write_text("server:\n  port: 9002\n", encoding="utf-8")
    env = {"SEETACT_DATA_DIR": str(tmp_path)}
    assert load_settings(None, {**env, "TEUFELSBERG_CONFIG": str(a)}).server.port == 9001
    assert load_settings(None, {**env, "SEETACT_CONFIG": str(b)}).server.port == 9002
    with pytest.raises(ConfigError, match="config"):
        load_settings(None, {**env, "TEUFELSBERG_CONFIG": str(a), "SEETACT_CONFIG": str(b)})


@pytest.mark.parametrize("prefix", ["SEETACT_", "TEUFELSBERG_"])
def test_a_plain_admin_password_is_refused_under_both(tmp_path: Path, prefix: str) -> None:
    with pytest.raises(ConfigError, match="SEETACT_ADMIN_PASSWORD_FILE"):
        load_settings(
            None, {"SEETACT_DATA_DIR": str(tmp_path), f"{prefix}ADMIN_PASSWORD": "x" * 20}
        )


def test_the_bootstrap_admin_from_the_new_names(tmp_path: Path) -> None:
    pw = tmp_path / "pw"
    pw.write_text("a-long-enough-password", encoding="utf-8")
    s = load_settings(
        None,
        {
            "SEETACT_DATA_DIR": str(tmp_path),
            "SEETACT_ADMIN_LOGIN": "admin",
            "SEETACT_ADMIN_PASSWORD_FILE": str(pw),
        },
    )
    assert s.bootstrap.admin_login == "admin"


def test_one_point_zero_refuses_the_old_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config_module, "__version__", "1.0.0")
    with pytest.raises(ConfigError, match="TEUFELSBERG_DATA_DIR"):
        load_settings(None, {"TEUFELSBERG_DATA_DIR": str(tmp_path)})
    assert load_settings(None, {"SEETACT_DATA_DIR": str(tmp_path)}).data_dir == tmp_path


def test_legacy_names_are_sorted_names_only() -> None:
    env = {"TEUFELSBERG_B": "secret", "SEETACT_A": "1", "TEUFELSBERG_A": "2", "PATH": "/bin"}
    assert legacy_env_names(env) == ("TEUFELSBERG_A", "TEUFELSBERG_B")


def test_config_env_prints_new_names_without_values(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", "do-not-print-me")
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", "/srv/data")
    assert main(["config", "env"]) == 0
    out = capsys.readouterr().out
    assert "TEUFELSBERG_SECRETS__VAULT_KEY -> SEETACT_SECRETS__VAULT_KEY" in out
    assert "TEUFELSBERG_DATA_DIR -> SEETACT_DATA_DIR" in out
    assert "do-not-print-me" not in out
    assert "/srv/data" not in out


def test_config_env_says_when_nothing_is_left(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for var in [v for v in __import__("os").environ if v.startswith("TEUFELSBERG_")]:
        monkeypatch.delenv(var)
    assert main(["config", "env"]) == 0
    assert "No TEUFELSBERG_ variables" in capsys.readouterr().out


def test_admins_see_the_old_names_on_the_settings_pages(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings()
    settings.note_legacy_env(("TEUFELSBERG_DATA_DIR",))
    with TestClient(create_app(settings)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        for path in ("/settings", "/settings/sources", "/settings/site"):
            page = c.get(path).text
            assert 'class="notice legacy-env"' in page, path
            assert "TEUFELSBERG_DATA_DIR" in page
            assert "SEETACT_DATA_DIR" in page
        assert "legacy-env" not in c.get("/").text  # only the settings pages


def test_no_notice_without_old_names(make_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(make_settings())) as c:
        login(c)
        assert "legacy-env" not in c.get("/settings").text
