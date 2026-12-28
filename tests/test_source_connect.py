"""One-step onboarding: connect = source + token + ready-to-paste setup."""

from __future__ import annotations

import io
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.collectors.crowdsec.plugin import CrowdSecCollector
from teufelsberg.collectors.opencanary.plugin import OpenCanaryCollector
from teufelsberg.config import ConfigError, Settings, load_settings
from teufelsberg.plugins.api import SetupStep, endpoint_url

from .conftest import VAULT_KEY, csrf_header, login
from .ingest_support import EchoCollector, push, runtime_of

TOKEN = "tbi_" + "A" * 43
URL = "http://192.0.2.50:8099/ingest/canary"


def _snippet(steps: list[SetupStep], kind: str = "file_snippet") -> str:
    return next(s.content for s in steps if s.kind == kind)


def test_endpoint_url() -> None:
    assert endpoint_url("http://192.0.2.50:8099/", "canary") == URL
    assert "<seetact-address>" in endpoint_url(None, "canary")


def test_public_url_is_validated(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="public_url"):
        load_settings(
            None, {"TEUFELSBERG_DATA_DIR": str(tmp_path), "TEUFELSBERG_SERVER__PUBLIC_URL": "nope"}
        )


def test_opencanary_setup_is_a_complete_handler() -> None:
    steps = OpenCanaryCollector().setup(URL, TOKEN, {})
    handler = json.loads("{" + _snippet(steps) + "}")["teufelsberg"]
    assert handler["url"] == URL
    assert handler["status_code"] == 202
    assert handler["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert handler["headers"]["Content-Type"] == "application/json"


def test_crowdsec_setup_is_a_complete_notification() -> None:
    steps = CrowdSecCollector().setup(URL, TOKEN, {})
    notification = yaml.safe_load(_snippet(steps))
    assert notification["url"] == URL
    assert notification["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert notification["format"].strip() == "{{.|toJson}}"
    assert any("cscli notifications test" in s.content for s in steps if s.kind == "command")
    assert any("profiles.yaml" in s.title for s in steps)


def test_default_setup_for_plugins_without_a_hook() -> None:
    steps = EchoCollector().setup(URL, TOKEN, {})
    assert "curl" in _snippet(steps, "command")
    assert TOKEN in _snippet(steps, "command")


@pytest.fixture
def admin(make_settings: Callable[..., Settings]) -> Any:
    settings = make_settings(server={"public_url": "http://192.0.2.50:8099"})
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_api_create_with_issue_token(admin: TestClient) -> None:
    response = admin.post(
        "/api/v1/sources", json={"name": "canary", "plugin": "opencanary", "issue_token": "c-1"}
    )
    assert response.status_code == 201
    body = response.json()
    token = body["token"]
    handler = json.loads("{" + _snippet([SetupStep(**s) for s in body["setup"]]) + "}")
    assert handler["teufelsberg"]["url"] == URL
    assert handler["teufelsberg"]["headers"]["Authorization"] == f"Bearer {token}"
    assert push(admin, "canary", {"logtype": 1001}, secret=token).status_code == 202
    # the definition never stores the token request
    assert "issue_token" not in admin.get("/api/v1/sources/canary").json()["definition"]


def test_new_token_comes_with_its_setup(admin: TestClient) -> None:
    admin.post("/api/v1/sources", json={"name": "canary", "plugin": "opencanary"})
    body = admin.post("/api/v1/sources/canary/tokens", json={"name": "c-2"}).json()
    assert body["token"] in json.dumps(body["setup"])


def test_cli_connect(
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
    cfg.write_text(
        "sites:\n  - name: default\nserver:\n  public_url: http://192.0.2.50:8099\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("TEUFELSBERG_CONFIG", str(cfg))
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(rt.settings.data_dir))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", rt.settings.database_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    args = ["source", "connect", "canary", "--plugin", "opencanary", "--allowed-ip", "192.0.2.9"]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert URL in out
    assert '"status_code": 202' in out
    token = out.split("Bearer ")[1].split('"')[0]
    assert token.startswith("tbi_")
    assert len(token) == 47

    # connecting an existing source issues a new token for it, nothing else
    assert main(["source", "connect", "canary", "--plugin", "opencanary"]) == 0
    second = capsys.readouterr().out.split("Bearer ")[1].split('"')[0]
    assert second != token
    assert main(["source", "connect", "canary", "--plugin", "crowdsec"]) == 1  # plugin differs

    # --wait watches the new token: nothing arrives here, so it times out with 1
    monkeypatch.setattr("teufelsberg.__main__.WATCH_POLL_S", 0.05)
    assert main(["source", "connect", "canary", "--plugin", "opencanary", "--wait", "0.2"]) == 1
    assert "waiting for the first push" in capsys.readouterr().out.lower()
