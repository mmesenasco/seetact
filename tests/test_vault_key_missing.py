"""A missing vault key is said as such (lab notes, problem 10): when no key is configured
and the database already has one, seetact stops and says which setting to check, instead
of generating a new key that can never match."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from pydantic import SecretStr
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings


def test_no_key_configured_but_the_database_has_one(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings(secrets={"vault_key": None})
    generated = Path(settings.data_dir) / "secrets" / "vault.key"
    with TestClient(create_app(settings)) as c:  # first start: a key is made and recorded
        assert c.get("/readyz").status_code == 200
    key = generated.read_text(encoding="utf-8").strip()
    generated.unlink()  # the volume lost it, or the variable that named it was renamed

    with TestClient(create_app(settings)) as c:
        r = c.get("/readyz")
        assert r.status_code == 503
        assert "no vault key configured, but this database already has one" in r.json()["reason"]
    # the key made just now is removed again: it would only hide the right one
    assert not generated.exists()

    fixed = make_settings(secrets={"vault_key": SecretStr(key)})
    with TestClient(create_app(fixed)) as c:
        assert c.get("/readyz").status_code == 200


def test_a_first_start_still_makes_a_key(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(secrets={"vault_key": None})
    with TestClient(create_app(settings)) as c:
        assert c.get("/readyz").status_code == 200
    assert (Path(settings.data_dir) / "secrets" / "vault.key").exists()
