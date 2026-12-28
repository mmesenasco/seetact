from __future__ import annotations

from pathlib import Path

import pytest

from teufelsberg.config import ConfigError, load_settings
from teufelsberg.logging import redact


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_when_nothing_is_configured(tmp_path: Path) -> None:
    s = load_settings(None, {"SEETACT_DATA_DIR": str(tmp_path)})
    assert s.data_dir == tmp_path
    assert s.database_url == f"sqlite+aiosqlite:///{tmp_path / 'teufelsberg.db'}"
    assert s.auth.cookie_secure is True
    assert [site.name for site in s.sites] == ["default"]
    assert s.retention.pseudonymize_after_days == 90
    assert s.retention.evidence_days == 730


def test_precedence_defaults_yaml_env_file(tmp_path: Path) -> None:
    cfg = write(tmp_path / "c.yaml", "server:\n  port: 9000\nauth:\n  session_idle_minutes: 10\n")
    key_file = write(tmp_path / "vault.key", "ab" * 32 + "\n")
    env = {
        "SEETACT_DATA_DIR": str(tmp_path),
        "SEETACT_AUTH__SESSION_IDLE_MINUTES": "20",  # env beats YAML
        "SEETACT_SECRETS__VAULT_KEY_FILE": str(key_file),
    }
    s = load_settings(cfg, env)
    assert s.server.port == 9000  # from YAML
    assert s.auth.session_idle_minutes == 20  # env overrides YAML
    assert s.secrets.vault_key is not None
    assert s.secrets.vault_key.get_secret_value() == "ab" * 32  # file content, stripped


def test_sites_from_yaml_with_networks(tmp_path: Path) -> None:
    cfg = write(
        tmp_path / "c.yaml",
        "sites:\n  - name: office\n    internal_networks: ['192.0.2.0/24']\n"
        "    protected_ranges: ['198.51.100.7/32']\n",
    )
    s = load_settings(cfg, {"SEETACT_DATA_DIR": str(tmp_path)})
    assert s.sites[0].name == "office"
    assert [str(n) for n in s.sites[0].internal_networks] == ["192.0.2.0/24"]


def test_invalid_network_is_rejected(tmp_path: Path) -> None:
    cfg = write(tmp_path / "c.yaml", "sites:\n  - name: x\n    internal_networks: ['not-a-cidr']\n")
    with pytest.raises(ConfigError):
        load_settings(cfg, {"SEETACT_DATA_DIR": str(tmp_path)})


def test_retention_validation(tmp_path: Path) -> None:
    cfg = write(
        tmp_path / "c.yaml",
        "retention:\n  pseudonymize_after_days: 800\n  evidence_days: 730\n",
    )
    with pytest.raises(ConfigError, match="pseudonymize_after_days"):
        load_settings(cfg, {"SEETACT_DATA_DIR": str(tmp_path)})


def test_admin_password_in_plain_env_is_refused(tmp_path: Path) -> None:
    env = {"SEETACT_DATA_DIR": str(tmp_path), "SEETACT_ADMIN_PASSWORD": "hunter2"}
    with pytest.raises(ConfigError, match="ADMIN_PASSWORD_FILE"):
        load_settings(None, env)


def test_admin_password_from_file(tmp_path: Path) -> None:
    pw = write(tmp_path / "pw", "s3cret-pass-long\n")
    env = {
        "SEETACT_DATA_DIR": str(tmp_path),
        "SEETACT_ADMIN_LOGIN": "boss",
        "SEETACT_ADMIN_PASSWORD_FILE": str(pw),
    }
    s = load_settings(None, env)
    assert s.bootstrap.admin_login == "boss"
    assert s.bootstrap.admin_password is not None
    assert s.bootstrap.admin_password.get_secret_value() == "s3cret-pass-long"


def _bootstrap_env(tmp_path: Path, password: str | None, login: str | None) -> dict[str, str]:
    env = {"SEETACT_DATA_DIR": str(tmp_path)}
    if login is not None:
        env["SEETACT_ADMIN_LOGIN"] = login
    if password is not None:
        env["SEETACT_ADMIN_PASSWORD_FILE"] = str(write(tmp_path / "pw", password))
    return env


def test_short_bootstrap_password_fails_at_config_time(tmp_path: Path) -> None:
    """Rejected before any DB work, in one line, without echoing the secret."""
    with pytest.raises(ConfigError) as exc:
        load_settings(None, _bootstrap_env(tmp_path, "short-pw", "admin"))
    message = str(exc.value)
    assert "12" in message
    assert "SEETACT_ADMIN_PASSWORD_FILE" in message
    assert "short-pw" not in message
    assert "\n" not in message


@pytest.mark.parametrize(("password", "login"), [("a-long-enough-password", None), (None, "admin")])
def test_bootstrap_login_and_password_go_together(
    tmp_path: Path, password: str | None, login: str | None
) -> None:
    with pytest.raises(ConfigError, match="together"):
        load_settings(None, _bootstrap_env(tmp_path, password, login))


def test_validation_errors_are_one_line_and_do_not_echo_values(tmp_path: Path) -> None:
    cfg = write(tmp_path / "c.yaml", "server:\n  port: not-a-port-SECRETISH\n")
    with pytest.raises(ConfigError) as exc:
        load_settings(cfg, {"SEETACT_DATA_DIR": str(tmp_path)})
    message = str(exc.value)
    assert "server.port" in message
    assert "SECRETISH" not in message
    assert "\n" not in message


def test_missing_secret_file_is_an_error(tmp_path: Path) -> None:
    env = {
        "SEETACT_DATA_DIR": str(tmp_path),
        "SEETACT_SECRETS__VAULT_KEY_FILE": str(tmp_path / "missing"),
    }
    with pytest.raises(ConfigError):
        load_settings(None, env)


def test_secrets_not_in_repr(tmp_path: Path) -> None:
    key_file = write(tmp_path / "k", "cd" * 32)
    env = {
        "SEETACT_DATA_DIR": str(tmp_path),
        "SEETACT_SECRETS__VAULT_KEY_FILE": str(key_file),
    }
    s = load_settings(None, env)
    assert "cd" * 32 not in repr(s)
    assert "cd" * 32 not in s.model_dump_json()


def test_log_redaction() -> None:
    event = {
        "event": "x",
        "password": "p",
        "api_token": "t",
        "nested": {"vault_key": "k", "ok": 1},
        "headers": {"authorization": "Bearer abc"},
    }
    out = redact(None, "info", event)
    assert out["password"] == "[redacted]"
    assert out["api_token"] == "[redacted]"
    assert out["nested"] == {"vault_key": "[redacted]", "ok": 1}
    assert out["headers"] == {"authorization": "[redacted]"}
    assert out["event"] == "x"
