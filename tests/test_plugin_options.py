"""Plugin options are typed and validated (ADR 0020): typos stop startup in one line."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.collectors.crowdsec.plugin import CrowdSecCollector
from teufelsberg.collectors.opencanary.plugin import OpenCanaryCollector
from teufelsberg.config import ConfigError, Settings
from teufelsberg.ingest.sources import check_sources, validate_options
from teufelsberg.plugins.api import file_options

from .conftest import VAULT_KEY, login
from .ingest_support import runtime_of


def _crowdsec(make_settings: Callable[..., Settings], tmp_path: Path, **options: Any) -> Settings:
    return make_settings(
        sources=[{"name": "crowdsec", "plugin": "crowdsec", "options": options}],
    )


def _error(settings: Settings) -> str:
    with pytest.raises(ConfigError) as exc:
        check_sources(settings)
    message = str(exc.value)
    assert "\n" not in message
    return message


def test_unknown_option_is_an_error_naming_the_field(
    make_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    message = _error(_crowdsec(make_settings, tmp_path, lapi_ur="http://192.0.2.18:8080"))
    assert "crowdsec" in message
    assert "lapi_ur" in message
    assert "192.0.2.18" not in message  # names the field, never echoes the value


def test_wrong_type_is_an_error(make_settings: Callable[..., Settings], tmp_path: Path) -> None:
    key = tmp_path / "key"
    key.write_text("k" * 32, encoding="utf-8")
    message = _error(
        _crowdsec(
            make_settings,
            tmp_path,
            lapi_url="http://192.0.2.18:8080",
            bouncer_key_file=str(key),
            liveness_interval_s="fast",
        )
    )
    assert "liveness_interval_s" in message


def test_half_configured_liveness_is_an_error(
    make_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    message = _error(_crowdsec(make_settings, tmp_path, lapi_url="http://192.0.2.18:8080"))
    assert "bouncer_key_file" in message


def test_plugin_without_options_accepts_none(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings(
        sources=[{"name": "canary", "plugin": "opencanary", "options": {"anything": 1}}]
    )
    assert "anything" in _error(settings)


def test_unknown_plugin_is_an_error(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(sources=[{"name": "x", "plugin": "no-such-plugin"}])
    assert "no-such-plugin" in _error(settings)


def test_valid_options_get_defaults() -> None:
    options = validate_options(CrowdSecCollector, {})
    assert options["liveness_interval_s"] == 60
    assert validate_options(OpenCanaryCollector, {}) == {}


def test_file_options_follow_from_the_type() -> None:
    assert file_options(CrowdSecCollector.options_model) == {"bouncer_key_file"}
    assert file_options(OpenCanaryCollector.options_model) == set()


def test_runtime_sees_validated_options(ingest_client: TestClient) -> None:
    ctx = runtime_of(ingest_client).plugin_host.context("crowdsec")
    assert ctx.options["liveness_interval_s"] == 60


def test_plugins_endpoint_lists_schemas(ingest_client: TestClient) -> None:
    assert ingest_client.get("/api/v1/plugins").status_code == 401
    assert login(ingest_client) == 303
    plugins = {p["name"]: p for p in ingest_client.get("/api/v1/plugins").json()}
    crowdsec = plugins["crowdsec"]
    assert crowdsec["mode"] == "push"
    assert "lapi_url" in crowdsec["options_schema"]["properties"]
    assert crowdsec["file_options"] == ["bouncer_key_file"]
    assert plugins["opencanary"]["file_options"] == []


def test_serve_exits_2_on_a_bad_option(
    tmp_path: Path, db_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        "sources:\n  - name: canary\n    plugin: opencanary\n    options: {typo: 1}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("TEUFELSBERG_CONFIG", str(cfg))
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", db_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)
    with pytest.raises(SystemExit) as exc:
        main(["serve"])
    assert exc.value.code == 2
    (line,) = capsys.readouterr().err.strip().splitlines()
    assert "typo" in line
